package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

const cleanupConfirmTTL = 5 * time.Minute

var (
	// ErrInvalidCleanupToken is returned when a confirm_token is missing, unknown, expired, replayed, or bound to another tenant/actor/plan.
	ErrInvalidCleanupToken = errors.New("engine: invalid, expired, or already-used cleanup confirm_token")
)

type cleanupConfirmRecord struct {
	tenantID  string
	actorID   string
	planHash  string
	expiresAt time.Time
}

// PlanTenantCleanup computes exact expired Parquet segments and expired SQLite metadata rows
// for tenantID without modifying any stored data. audit_logs is always preserved.
func (c *Coordinator) PlanTenantCleanup(ctx context.Context, tenantID string, now time.Time) (*model.CleanupPlan, error) {
	if c == nil || c.storage == nil || c.meta == nil {
		return nil, errors.New("engine: coordinator not initialized")
	}
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("engine: tenant_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	expiredSegs, l0Compactable, err := c.storage.ListExpiredTenantSegments(ctx, tenantID, now)
	if err != nil {
		return nil, err
	}

	segIDs := make([]string, 0, len(expiredSegs))
	var reclaimable int64
	for _, seg := range expiredSegs {
		segIDs = append(segIDs, seg.ID)
		reclaimable += seg.SizeBytes
	}
	sort.Strings(segIDs)

	ctrs, wafs, stories, sessions, err := c.meta.PreviewTenantSQLiteCleanup(ctx, tenantID, now.UnixNano())
	if err != nil {
		return nil, err
	}

	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%d|%d|%d|%d|%d|%d|%s",
		tenantID, len(segIDs), reclaimable, l0Compactable, ctrs, wafs, stories, strings.Join(segIDs, ","))
	planHash := hex.EncodeToString(h.Sum(nil))

	return &model.CleanupPlan{
		TenantID:              tenantID,
		ExpiredSegments:       len(segIDs),
		ExpiredSegmentIDs:     segIDs,
		ReclaimableBytes:      reclaimable,
		L0CompactableSegments: l0Compactable,
		ExpiredContainers:     ctrs,
		ExpiredWAFStats:       wafs,
		ExpiredClosedStories:  stories,
		ExpiredSessions:       sessions,
		AuditLogsPreserved:    true,
		PlanHash:              planHash,
	}, nil
}

// IssueCleanupConfirmToken creates a 5-minute single-use confirm_token bound to (tenantID, actorID, planHash).
func (c *Coordinator) IssueCleanupConfirmToken(tenantID, actorID, planHash string, now time.Time) (string, int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", 0, fmt.Errorf("engine: generate cleanup confirm token: %w", err)
	}
	tok := "sbx_cfm_" + hex.EncodeToString(raw)
	exp := now.Add(cleanupConfirmTTL)

	c.cleanupTokMu.Lock()
	defer c.cleanupTokMu.Unlock()
	if c.cleanupToks == nil {
		c.cleanupToks = make(map[string]cleanupConfirmRecord)
	}
	for k, rec := range c.cleanupToks {
		if now.After(rec.expiresAt) {
			delete(c.cleanupToks, k)
		}
	}
	if len(c.cleanupToks) >= 2048 {
		clear(c.cleanupToks)
	}
	c.cleanupToks[tok] = cleanupConfirmRecord{
		tenantID:  tenantID,
		actorID:   actorID,
		planHash:  planHash,
		expiresAt: exp,
	}
	return tok, exp.UnixNano(), nil
}

// RunTenantCleanup executes either a dry-run cleanup preview (issuing a 5m single-use confirm_token)
// or a confirmed maintenance pass (validating and consuming confirm_token atomically).
func (c *Coordinator) RunTenantCleanup(ctx context.Context, tenantID, actorID string, dryRun bool, confirmToken string, now time.Time) (*model.CleanupResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	plan, err := c.PlanTenantCleanup(ctx, tenantID, now)
	if err != nil {
		return nil, err
	}

	if dryRun {
		tok, expNS, err := c.IssueCleanupConfirmToken(tenantID, actorID, plan.PlanHash, now)
		if err != nil {
			return nil, err
		}
		plan.ConfirmToken = tok
		plan.ConfirmExpiresAt = expNS
		return &model.CleanupResult{
			DryRun:             true,
			Plan:               *plan,
			AuditLogsPreserved: true,
		}, nil
	}

	if err := c.consumeCleanupConfirmToken(confirmToken, tenantID, actorID, plan.PlanHash, now); err != nil {
		return nil, err
	}

	// Enforce retention BEFORE compaction so expired L0 segments are deleted outright
	// rather than merged with fresh L0 segments into a newer L1 segment that escapes retention.
	deletedSegs, freedBytes, err := c.storage.EnforceRetentionWithBytes(ctx, tenantID, now)
	if err != nil {
		return nil, err
	}
	compacted, err := c.storage.CompactOnce(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	ctrs, wafs, stories, sessions, err := c.meta.PruneTenantSQLiteState(ctx, tenantID, now.UnixNano())
	if err != nil {
		return nil, err
	}
	c.BumpCommandEpoch(tenantID)

	return &model.CleanupResult{
		DryRun:              false,
		Plan:                *plan,
		DeletedSegments:     deletedSegs,
		CompactedSegments:   compacted,
		FreedBytes:          freedBytes,
		PrunedContainers:    ctrs,
		PrunedWAFStats:      wafs,
		PrunedClosedStories: stories,
		PrunedSessions:      sessions,
		AuditLogsPreserved:  true,
	}, nil
}

func (c *Coordinator) consumeCleanupConfirmToken(token, tenantID, actorID, planHash string, now time.Time) error {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return fmt.Errorf("%w: confirm_token is required when dry_run is false", ErrInvalidCleanupToken)
	}
	c.cleanupTokMu.Lock()
	defer c.cleanupTokMu.Unlock()

	rec, ok := c.cleanupToks[tok]
	if !ok {
		return ErrInvalidCleanupToken
	}
	if now.After(rec.expiresAt) {
		delete(c.cleanupToks, tok)
		return fmt.Errorf("%w: token expired", ErrInvalidCleanupToken)
	}
	if rec.tenantID != tenantID || rec.actorID != actorID {
		return fmt.Errorf("%w: token bound to different tenant or actor", ErrInvalidCleanupToken)
	}
	if planHash != "" && rec.planHash != planHash {
		return fmt.Errorf("%w: cleanup plan changed since dry_run; re-run dry_run", ErrInvalidCleanupToken)
	}
	// Single-use consumption: delete immediately upon verification.
	delete(c.cleanupToks, tok)
	return nil
}

// ExpireCleanupTokenForTest forces an issued confirm_token's expiry to the past (for deterministic tests).
func (c *Coordinator) ExpireCleanupTokenForTest(token string) {
	c.cleanupTokMu.Lock()
	defer c.cleanupTokMu.Unlock()
	if rec, ok := c.cleanupToks[token]; ok {
		rec.expiresAt = time.Now().UTC().Add(-1 * time.Second)
		c.cleanupToks[token] = rec
	}
}
