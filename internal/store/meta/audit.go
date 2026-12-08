package meta

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/phr3nzy/siembox/internal/model"
)

// GenesisAuditHash is the canonical prev_hash for seq=1 in every tenant's SHA-256 audit chain.
const GenesisAuditHash = "0000000000000000000000000000000000000000000000000000000000000000"

var (
	reQueryToken   = regexp.MustCompile(`(?i)([?&](?:token|api_key|apikey|access_token|secret|password|key)=)([^&\s"'` + "`" + `]+)`)
	reSiemboxToken = regexp.MustCompile(`\bsbx_(?:adm|ing|qry|agt|dem|ses|cfm)_[A-Za-z0-9_-]{8,}\b`)
	reCloudToken   = regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b`)
	reBearerToken  = regexp.MustCompile(`(?i)\b(Bearer\s+)([A-Za-z0-9._~+/-]{12,}=*)`)
	reSlackHook    = regexp.MustCompile(`(https?://hooks\.slack\.com/services/[^/\s"']+/[^/\s"']+/)([^/\s"'?]+)`)
	reDiscordHook  = regexp.MustCompile(`(https?://(?:discord\.com|discordapp\.com)/api/webhooks/[^/\s"']+/)([^/\s"'?]+)`)
)

// ComputeAuditHash deterministically computes the v2 SHA-256 chain hash for an AuditLog record.
// This is a tamper-evident integrity chain over audit metadata (never password hashing).
// v2 covers TenantID, ID, ActorName, Role, and IP in addition to all v1 fields.
func ComputeAuditHash(e model.AuditLog) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(
		h,
		"v2\x00%s\x00%d\x00%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		e.PrevHash,
		e.Seq,
		e.Timestamp,
		e.TenantID,
		e.ID,
		e.ActorType,
		e.ActorID,
		e.ActorName,
		e.Role,
		e.Action,
		e.ResourceType,
		e.ResourceID,
		e.Status,
		e.IP,
		e.BeforeJSON,
		e.AfterJSON,
	)
	return "v2:" + hex.EncodeToString(h.Sum(nil))
}

func computeAuditHashV1(e model.AuditLog) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(
		h,
		"%s\x00%d\x00%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		e.PrevHash,
		e.Seq,
		e.Timestamp,
		e.ActorType,
		e.ActorID,
		e.Action,
		e.ResourceType,
		e.ResourceID,
		e.Status,
		e.BeforeJSON,
		e.AfterJSON,
	)
	return hex.EncodeToString(h.Sum(nil))
}

// ScrubAuditString redacts ?token= query parameters, Siembox tokens, bearer headers, and cloud/webhook secrets.
func ScrubAuditString(raw string) string {
	if raw == "" {
		return ""
	}
	s := reQueryToken.ReplaceAllString(raw, `${1}[REDACTED]`)
	s = reSiemboxToken.ReplaceAllString(s, `[REDACTED]`)
	s = reCloudToken.ReplaceAllString(s, `[REDACTED]`)
	s = reBearerToken.ReplaceAllString(s, `${1}[REDACTED]`)
	s = reSlackHook.ReplaceAllString(s, `${1}[REDACTED]`)
	s = reDiscordHook.ReplaceAllString(s, `${1}[REDACTED]`)
	return s
}

// ScrubAuditJSON recursively scrubs sensitive keys and secret patterns in a JSON payload before hashing.
func ScrubAuditJSON(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return ScrubAuditString(trimmed)
	}
	scrubbed := scrubJSONValue(parsed)
	out, err := json.Marshal(scrubbed)
	if err != nil {
		return ScrubAuditString(trimmed)
	}
	return string(out)
}

func scrubJSONValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			if isSensitiveAuditKey(k) {
				if s, ok := item.(string); ok && s == "" {
					out[k] = ""
				} else if item != nil {
					out[k] = "[REDACTED]"
				} else {
					out[k] = nil
				}
				continue
			}
			out[k] = scrubJSONValue(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = scrubJSONValue(item)
		}
		return out
	case string:
		return ScrubAuditString(val)
	default:
		return val
	}
}

func isSensitiveAuditKey(key string) bool {
	low := strings.ToLower(strings.TrimSpace(key))
	switch low {
	case "password", "password_hash", "secret", "secret_key", "secret_access_key",
		"secret_enc", "access_key", "access_key_id", "session_token", "token",
		"api_key", "plain_key", "key_hash", "authorization", "confirm_token",
		"r2_secret_key", "r2_access_key", "s3_secret_key", "s3_access_key",
		"s3_session_token", "encryption_key", "webhook_secret":
		return true
	}
	return strings.Contains(low, "password") ||
		strings.Contains(low, "secret") ||
		strings.Contains(low, "access_key") ||
		strings.HasSuffix(low, "_token") ||
		strings.HasSuffix(low, "_api_key")
}

// AppendAuditLog atomically scrubs secrets, assigns the next monotonic per-tenant seq,
// links prev_hash -> entry_hash via SHA-256, and appends to the forever-immutable audit_logs table.
func (s *Store) AppendAuditLog(ctx context.Context, entry model.AuditLog) (*model.AuditLog, error) {
	entry.TenantID = strings.TrimSpace(entry.TenantID)
	entry.ActorType = strings.ToLower(strings.TrimSpace(entry.ActorType))
	entry.Action = strings.TrimSpace(entry.Action)
	if entry.TenantID == "" || entry.Action == "" {
		return nil, errors.New("meta: audit tenant_id and action are required")
	}
	if entry.ActorType == "" {
		entry.ActorType = "system"
	}
	if entry.Status == "" {
		entry.Status = "ok"
	}
	if entry.ID == "" {
		entry.ID = uuid.NewString()
	}
	if entry.Timestamp <= 0 {
		entry.Timestamp = time.Now().UTC().UnixNano()
	}

	// Scrub sensitive values before computing the immutable chain hash.
	entry.ActorID = ScrubAuditString(entry.ActorID)
	entry.ActorName = ScrubAuditString(entry.ActorName)
	entry.ResourceID = ScrubAuditString(entry.ResourceID)
	entry.BeforeJSON = ScrubAuditJSON(entry.BeforeJSON)
	entry.AfterJSON = ScrubAuditJSON(entry.AfterJSON)

	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var (
			lastSeq  int64
			lastHash string
		)
		row := tx.QueryRowContext(ctx,
			`SELECT seq, entry_hash FROM audit_logs WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1`,
			entry.TenantID,
		)
		if err := row.Scan(&lastSeq, &lastHash); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				entry.Seq = 1
				entry.PrevHash = GenesisAuditHash
			} else {
				return err
			}
		} else {
			entry.Seq = lastSeq + 1
			entry.PrevHash = lastHash
		}

		entry.EntryHash = ComputeAuditHash(entry)

		_, err := tx.ExecContext(ctx, `
			INSERT INTO audit_logs (
				id, tenant_id, seq, timestamp, actor_type, actor_id, actor_name, role,
				action, resource_type, resource_id, status, ip, before_json, after_json,
				prev_hash, entry_hash
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			entry.ID, entry.TenantID, entry.Seq, entry.Timestamp,
			entry.ActorType, entry.ActorID, entry.ActorName, entry.Role,
			entry.Action, entry.ResourceType, entry.ResourceID, entry.Status, entry.IP,
			entry.BeforeJSON, entry.AfterJSON, entry.PrevHash, entry.EntryHash,
		)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &entry, nil
}

// ListAuditLogs lists immutable audit log records for tenantID ordered newest-first (seq DESC).
func (s *Store) ListAuditLogs(ctx context.Context, tenantID string, filter model.AuditFilter) ([]model.AuditLog, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}

	var (
		sb   strings.Builder
		args []any
	)
	sb.WriteString(`SELECT id, tenant_id, seq, timestamp, actor_type, actor_id, actor_name, role,
		action, resource_type, resource_id, status, ip, before_json, after_json, prev_hash, entry_hash
		FROM audit_logs WHERE tenant_id = ?`)
	args = append(args, tenantID)

	if v := strings.ToLower(strings.TrimSpace(filter.ActorType)); v != "" {
		sb.WriteString(` AND actor_type = ?`)
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.ActorID); v != "" {
		sb.WriteString(` AND actor_id = ?`)
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.Action); v != "" {
		sb.WriteString(` AND action = ?`)
		args = append(args, v)
	}
	if v := strings.TrimSpace(filter.ResourceType); v != "" {
		sb.WriteString(` AND resource_type = ?`)
		args = append(args, v)
	}
	if v := strings.ToLower(strings.TrimSpace(filter.Status)); v != "" {
		sb.WriteString(` AND status = ?`)
		args = append(args, v)
	}
	if filter.MinTS > 0 {
		sb.WriteString(` AND timestamp >= ?`)
		args = append(args, filter.MinTS)
	}
	if filter.MaxTS > 0 {
		sb.WriteString(` AND timestamp <= ?`)
		args = append(args, filter.MaxTS)
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 10000 {
		limit = 10000
	}
	sb.WriteString(` ORDER BY seq DESC LIMIT ?`)
	args = append(args, limit)

	rows, err := s.readDB.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.AuditLog
	for rows.Next() {
		var rec model.AuditLog
		if err := rows.Scan(
			&rec.ID, &rec.TenantID, &rec.Seq, &rec.Timestamp,
			&rec.ActorType, &rec.ActorID, &rec.ActorName, &rec.Role,
			&rec.Action, &rec.ResourceType, &rec.ResourceID, &rec.Status, &rec.IP,
			&rec.BeforeJSON, &rec.AfterJSON, &rec.PrevHash, &rec.EntryHash,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// VerifyAuditChain recomputes the entire per-tenant SHA-256 chain starting from genesis seq=1.
func (s *Store) VerifyAuditChain(ctx context.Context, tenantID string) (*model.AuditVerifyResult, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	rows, err := s.queryRead(ctx, `
		SELECT id, tenant_id, seq, timestamp, actor_type, actor_id, actor_name, role,
		       action, resource_type, resource_id, status, ip, before_json, after_json,
		       prev_hash, entry_hash
		FROM audit_logs
		WHERE tenant_id = ?
		ORDER BY seq ASC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var (
		expectedSeq  int64 = 1
		expectedPrev       = GenesisAuditHash
		checked            = 0
	)
	for rows.Next() {
		var rec model.AuditLog
		if err := rows.Scan(
			&rec.ID, &rec.TenantID, &rec.Seq, &rec.Timestamp,
			&rec.ActorType, &rec.ActorID, &rec.ActorName, &rec.Role,
			&rec.Action, &rec.ResourceType, &rec.ResourceID, &rec.Status, &rec.IP,
			&rec.BeforeJSON, &rec.AfterJSON, &rec.PrevHash, &rec.EntryHash,
		); err != nil {
			return nil, err
		}
		checked++
		if rec.Seq != expectedSeq {
			return &model.AuditVerifyResult{
				Valid:          false,
				CheckedEntries: checked,
				BrokenAtSeq:    expectedSeq,
				Reason:         fmt.Sprintf("sequence gap or reorder: expected seq %d, got %d", expectedSeq, rec.Seq),
			}, nil
		}
		if rec.PrevHash != expectedPrev {
			return &model.AuditVerifyResult{
				Valid:          false,
				CheckedEntries: checked,
				BrokenAtSeq:    rec.Seq,
				Reason:         "prev_hash link mismatch",
			}, nil
		}
		wantHash := computeAuditHashV1(rec)
		if strings.HasPrefix(rec.EntryHash, "v2:") {
			wantHash = ComputeAuditHash(rec)
		}
		if rec.EntryHash != wantHash {
			return &model.AuditVerifyResult{
				Valid:          false,
				CheckedEntries: checked,
				BrokenAtSeq:    rec.Seq,
				Reason:         "entry_hash tamper detected",
			}, nil
		}
		expectedSeq++
		expectedPrev = rec.EntryHash
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &model.AuditVerifyResult{
		Valid:          true,
		CheckedEntries: checked,
		BrokenAtSeq:    0,
	}, nil
}

// CountAuditLogs returns total immutable audit log rows for tenantID.
func (s *Store) CountAuditLogs(ctx context.Context, tenantID string) (int64, error) {
	var n int64
	if err := s.queryRowRead(ctx, `SELECT COUNT(*) FROM audit_logs WHERE tenant_id = ?`, strings.TrimSpace(tenantID)).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}
