package siem

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

// RuleInfo describes an active or disabled built-in or custom tenant SIEM rule.
type RuleInfo struct {
	ID              string   `json:"id"`
	TenantID        string   `json:"tenant_id,omitempty"`
	Title           string   `json:"title"`
	Description     string   `json:"description,omitempty"`
	Severity        string   `json:"severity"`
	Status          string   `json:"status"`
	Builtin         bool     `json:"builtin"`
	Enabled         bool     `json:"enabled"`
	CorrelationType string   `json:"correlation_type"`
	MITRETactics    []string `json:"mitre_tactics,omitempty"`
	MITRETechniques []string `json:"mitre_techniques,omitempty"`
	YAMLBody        string   `json:"yaml_body"`
	CreatedAt       int64    `json:"created_at,omitempty"`
	UpdatedAt       int64    `json:"updated_at,omitempty"`
}

// ReplayResult reports validation and execution results for the SIEM Replay Sandbox.
type ReplayResult struct {
	Valid        bool                   `json:"valid"`
	MatchedCount int                    `json:"matched_count"`
	Signals      []model.SecuritySignal `json:"signals"`
	Diagnostics  []string               `json:"diagnostics,omitempty"`
}

type compiledTenantRule struct {
	record   model.RuleRecord
	compiled *CompiledRule
}

type tenantRuntime struct {
	mu                 sync.Mutex
	correlators        map[string]*ruleCorrelator
	hasActiveSequences atomic.Bool
}

func (tr *tenantRuntime) refreshActiveSequencesLocked() {
	for _, rc := range tr.correlators {
		if rc.corrType == CorrelationSequence && rc.activeKeyCount() > 0 {
			tr.hasActiveSequences.Store(true)
			return
		}
	}
	tr.hasActiveSequences.Store(false)
}

func (tr *tenantRuntime) getOrCreate(rule *CompiledRule, maxKeys int) *ruleCorrelator {
	if tr.correlators == nil {
		tr.correlators = make(map[string]*ruleCorrelator)
	}
	rc, ok := tr.correlators[rule.ID]
	if !ok || rc.corrType != rule.Correlation.Type {
		rc = newRuleCorrelator(rule.Correlation.Type, maxKeys)
		tr.correlators[rule.ID] = rc
	}
	return rc
}

// Engine evaluates streaming Sigma and cross-signal correlation rules, MITRE coverage, Entity Risk, Cases, and Webhooks.
type Engine struct {
	meta    *meta.Store
	cfg     *config.Config
	webhook *WebhookDispatcher

	mu            sync.RWMutex
	nowFn         func() time.Time
	builtinRules  []*CompiledRule
	tenantLoaded  map[string]bool
	tenantRules   map[string]map[string]compiledTenantRule
	tenantBundles map[string]*tenantRuleBundle
	runtimes      map[string]*tenantRuntime
	webhooks      map[string][]WebhookTarget
}

// New constructs a SIEM Engine using the default SSRF-safe WebhookDispatcher.
func New(metaStore *meta.Store, cfg *config.Config) (*Engine, error) {
	return NewEngine(metaStore, cfg, nil)
}

// NewEngine constructs a SIEM Engine backed by metaStore, cfg, and optional webhook dispatcher.
func NewEngine(metaStore *meta.Store, cfg *config.Config, webhook *WebhookDispatcher) (*Engine, error) {
	if metaStore == nil {
		return nil, errors.New("siem: meta store is required")
	}
	if cfg == nil {
		cfg = config.Default()
	}
	if webhook == nil {
		webhook = NewSafeWebhookClient(cfg.AllowPrivateWebhooks, 5*time.Second)
	}
	return &Engine{
		meta:          metaStore,
		cfg:           cfg,
		webhook:       webhook,
		nowFn:         time.Now,
		tenantLoaded:  make(map[string]bool),
		tenantRules:   make(map[string]map[string]compiledTenantRule),
		tenantBundles: make(map[string]*tenantRuleBundle),
		runtimes:      make(map[string]*tenantRuntime),
		webhooks:      make(map[string][]WebhookTarget),
	}, nil
}

// SetClock overrides the wall-clock source (used for deterministic EntityRisk decay tests).
func (e *Engine) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	e.mu.Lock()
	e.nowFn = fn
	e.mu.Unlock()
}

func (e *Engine) now() time.Time {
	e.mu.RLock()
	fn := e.nowFn
	e.mu.RUnlock()
	return fn()
}

// RegisterWebhook attaches an outbound alert webhook endpoint for tenantID.
func (e *Engine) RegisterWebhook(tenantID string, target WebhookTarget) {
	if tenantID == "" || target.URL == "" {
		return
	}
	e.mu.Lock()
	e.webhooks[tenantID] = append(e.webhooks[tenantID], target)
	e.mu.Unlock()
}

// LoadBuiltinRules compiles and activates all embedded rules from rules/builtin/*.yml.
func (e *Engine) LoadBuiltinRules() error {
	pack, err := LoadBuiltinRulePack()
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.builtinRules = pack
	clear(e.tenantBundles)
	e.mu.Unlock()
	return nil
}

// UpsertTenantRule validates, compiles, persists, and activates (or disables) a tenant YAML rule.
func (e *Engine) UpsertTenantRule(ctx context.Context, tenantID string, yamlBytes []byte, enabled bool) (*RuleInfo, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("siem: tenant_id is required")
	}
	compiled, err := CompileRule(yamlBytes)
	if err != nil {
		return nil, err
	}
	if err := e.ensureTenantRulesLoaded(ctx, tenantID); err != nil {
		return nil, err
	}

	nowNS := e.now().UnixNano()
	rec := model.RuleRecord{
		ID:        compiled.ID,
		TenantID:  tenantID,
		Name:      compiled.Title,
		YAMLBody:  string(yamlBytes),
		Enabled:   enabled,
		CreatedAt: nowNS,
		UpdatedAt: nowNS,
	}
	if err := e.meta.UpsertRule(ctx, rec); err != nil {
		return nil, err
	}

	e.mu.Lock()
	if e.tenantRules[tenantID] == nil {
		e.tenantRules[tenantID] = make(map[string]compiledTenantRule)
	}
	e.tenantRules[tenantID][compiled.ID] = compiledTenantRule{
		record:   rec,
		compiled: compiled,
	}
	delete(e.tenantBundles, tenantID)
	if rt := e.runtimes[tenantID]; rt != nil {
		rt.mu.Lock()
		delete(rt.correlators, compiled.ID)
		rt.refreshActiveSequencesLocked()
		rt.mu.Unlock()
	}
	e.mu.Unlock()

	info := toRuleInfo(compiled, tenantID, false, enabled, rec.CreatedAt, rec.UpdatedAt)
	return &info, nil
}

// DeleteTenantRule removes a persisted custom rule (and its correlation state) for tenantID.
func (e *Engine) DeleteTenantRule(ctx context.Context, tenantID, ruleID string) error {
	if err := e.meta.DeleteRule(ctx, tenantID, ruleID); err != nil {
		return err
	}
	e.mu.Lock()
	if m := e.tenantRules[tenantID]; m != nil {
		delete(m, ruleID)
	}
	delete(e.tenantBundles, tenantID)
	if rt := e.runtimes[tenantID]; rt != nil {
		rt.mu.Lock()
		delete(rt.correlators, ruleID)
		rt.refreshActiveSequencesLocked()
		rt.mu.Unlock()
	}
	e.mu.Unlock()
	return nil
}

// ListRules returns all built-in rules merged with tenant-specific overrides/additions.
func (e *Engine) ListRules(ctx context.Context, tenantID string) ([]RuleInfo, error) {
	if err := e.ensureTenantRulesLoaded(ctx, tenantID); err != nil {
		return nil, err
	}

	e.mu.RLock()
	builtins := append([]*CompiledRule(nil), e.builtinRules...)
	customMap := make(map[string]compiledTenantRule, len(e.tenantRules[tenantID]))
	for id, tr := range e.tenantRules[tenantID] {
		customMap[id] = tr
	}
	e.mu.RUnlock()

	var out []RuleInfo
	overridden := make(map[string]bool)
	for _, b := range builtins {
		if custom, ok := customMap[b.ID]; ok {
			overridden[b.ID] = true
			out = append(out, toRuleInfo(custom.compiled, tenantID, false, custom.record.Enabled, custom.record.CreatedAt, custom.record.UpdatedAt))
			continue
		}
		out = append(out, toRuleInfo(b, tenantID, true, true, 0, 0))
	}

	var extraIDs []string
	for id := range customMap {
		if !overridden[id] {
			extraIDs = append(extraIDs, id)
		}
	}
	sort.Strings(extraIDs)
	for _, id := range extraIDs {
		custom := customMap[id]
		out = append(out, toRuleInfo(custom.compiled, tenantID, false, custom.record.Enabled, custom.record.CreatedAt, custom.record.UpdatedAt))
	}
	return out, nil
}

// ActiveGroupKeys returns the current bounded LRU correlation key count for (tenantID, ruleID).
func (e *Engine) ActiveGroupKeys(tenantID, ruleID string) int {
	e.mu.RLock()
	rt := e.runtimes[tenantID]
	e.mu.RUnlock()
	if rt == nil {
		return 0
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rc, ok := rt.correlators[ruleID]; ok {
		return rc.activeKeyCount()
	}
	return 0
}

// TenantRuntimeStats returns enabled/total rule counts and active stateful correlation group keys for tenantID
// without allocating full RuleInfo slices or YAML copies.
func (e *Engine) TenantRuntimeStats(ctx context.Context, tenantID string) (enabledRules int, totalRules int, correlationKeys int, err error) {
	if e == nil || strings.TrimSpace(tenantID) == "" {
		return 0, 0, 0, nil
	}
	if err := e.ensureTenantRulesLoaded(ctx, tenantID); err != nil {
		return 0, 0, 0, err
	}

	e.mu.RLock()
	customMap := e.tenantRules[tenantID]
	var overridden int
	for _, b := range e.builtinRules {
		totalRules++
		if custom, ok := customMap[b.ID]; ok {
			overridden++
			if custom.record.Enabled {
				enabledRules++
			}
			continue
		}
		enabledRules++
	}
	if len(customMap) > overridden {
		for id, custom := range customMap {
			isBuiltin := false
			for _, b := range e.builtinRules {
				if b.ID == id {
					isBuiltin = true
					break
				}
			}
			if !isBuiltin {
				totalRules++
				if custom.record.Enabled {
					enabledRules++
				}
			}
		}
	}
	rt := e.runtimes[tenantID]
	e.mu.RUnlock()

	if rt != nil {
		rt.mu.Lock()
		for _, rc := range rt.correlators {
			correlationKeys += rc.activeKeyCount()
		}
		rt.mu.Unlock()
	}
	return enabledRules, totalRules, correlationKeys, nil
}

// RestoreCheckpoints reloads persisted SQLite correlation windows for tenantID (or all tenants when tenantID == "").
func (e *Engine) RestoreCheckpoints(ctx context.Context, tenantID string) error {
	if strings.TrimSpace(tenantID) == "" {
		tenants, err := e.meta.ListTenants(ctx)
		if err != nil {
			return err
		}
		for _, t := range tenants {
			if err := e.RestoreCheckpoints(ctx, t.ID); err != nil {
				return err
			}
		}
		return nil
	}

	bundle, rt, maxKeys, _, _, err := e.prepareEvalContext(ctx, tenantID)
	if err != nil {
		return err
	}
	rules := bundle.allRules
	rawMap, err := e.meta.LoadRuleCheckpoints(ctx, tenantID)
	if err != nil {
		return err
	}
	if len(rawMap) == 0 {
		return nil
	}

	ruleByID := make(map[string]*CompiledRule, len(rules))
	for _, r := range rules {
		ruleByID[r.ID] = r
	}

	rt.mu.Lock()
	defer rt.mu.Unlock()
	for ruleID, blob := range rawMap {
		r, ok := ruleByID[ruleID]
		if !ok || r.Correlation.Type == CorrelationStateless {
			continue
		}
		rc := rt.getOrCreate(r, maxKeys)
		if err := rc.restoreCheckpoint(blob); err != nil {
			return fmt.Errorf("siem: restore checkpoint %s/%s: %w", tenantID, ruleID, err)
		}
	}
	rt.refreshActiveSequencesLocked()
	return nil
}

// Checkpoint snapshots bounded correlation state for tenantID (or all active tenants if tenantID == "") to SQLite.
func (e *Engine) Checkpoint(ctx context.Context, tenantID string) error {
	if strings.TrimSpace(tenantID) == "" {
		return e.CheckpointAll(ctx)
	}

	e.mu.RLock()
	rt := e.runtimes[tenantID]
	e.mu.RUnlock()
	if rt == nil {
		return nil
	}

	type snap struct {
		ruleID string
		blob   []byte
	}
	var snaps []snap

	rt.mu.Lock()
	for ruleID, rc := range rt.correlators {
		if rc.corrType == CorrelationStateless {
			continue
		}
		blob, err := rc.marshalCheckpoint()
		if err != nil {
			rt.mu.Unlock()
			return err
		}
		if len(blob) > 0 {
			snaps = append(snaps, snap{ruleID: ruleID, blob: blob})
		}
	}
	rt.mu.Unlock()

	nowNS := e.now().UnixNano()
	for _, s := range snaps {
		if err := e.meta.SaveRuleCheckpoint(ctx, tenantID, s.ruleID, s.blob, nowNS); err != nil {
			return err
		}
	}
	return nil
}

// CheckpointAll snapshots correlation state across every active tenant runtime.
func (e *Engine) CheckpointAll(ctx context.Context) error {
	e.mu.RLock()
	tenants := make([]string, 0, len(e.runtimes))
	for tid := range e.runtimes {
		tenants = append(tenants, tid)
	}
	e.mu.RUnlock()

	for _, tid := range tenants {
		if err := e.Checkpoint(ctx, tid); err != nil {
			return err
		}
	}
	return nil
}

// ProcessLogs evaluates all active built-in and tenant rules against a batch of normalized LogRecords.
func (e *Engine) ProcessLogs(ctx context.Context, tenantID string, rows []model.LogRecord) ([]model.SecuritySignal, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("siem: tenant_id is required")
	}
	if len(rows) == 0 {
		return nil, nil
	}
	bundle, rt, maxKeys, hooks, nowTime, err := e.prepareEvalContext(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if bundle == nil || bundle.logIdx == nil || len(bundle.logIdx.rules) == 0 {
		return nil, nil
	}
	nowNS := nowTime.UnixNano()
	hasActiveSeq := rt.hasActiveSequences.Load()

	var pending []pendingSignal
	var stateful []statefulCandidate
	var view logEventView
	var curRec *model.LogRecord

	onStateless := func(rule *CompiledRule, sig model.SecuritySignal) {
		pending = append(pending, pendingSignal{rule: rule, sig: sig})
	}
	onStateful := func(rule *CompiledRule) {
		if rule.Correlation.Type == CorrelationSequence {
			hasActiveSeq = true
		}
		recCopy := *curRec
		recCopy.TenantID = tenantID
		v := logEventView{rec: &recCopy, tenantID: tenantID}
		stateful = append(stateful, statefulCandidate{ev: v, rule: rule})
	}

	for i := range rows {
		curRec = &rows[i]
		bundle.logIdx.evalLog(
			curRec,
			&view,
			tenantID,
			hasActiveSeq,
			nowNS,
			onStateless,
			onStateful,
		)
	}

	return e.finalizeBatch(ctx, tenantID, rt, maxKeys, hooks, nowNS, pending, stateful)
}

// ProcessSpans evaluates all active built-in and tenant rules against a batch of normalized SpanRecords.
func (e *Engine) ProcessSpans(ctx context.Context, tenantID string, rows []model.SpanRecord) ([]model.SecuritySignal, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("siem: tenant_id is required")
	}
	if len(rows) == 0 {
		return nil, nil
	}
	bundle, rt, maxKeys, hooks, nowTime, err := e.prepareEvalContext(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if bundle == nil || bundle.spanIdx == nil || len(bundle.spanIdx.rules) == 0 {
		return nil, nil
	}
	nowNS := nowTime.UnixNano()
	hasActiveSeq := rt.hasActiveSequences.Load()
	rules := bundle.spanIdx.rules

	var pending []pendingSignal
	var stateful []statefulCandidate

	for i := range rows {
		view := spanEventView{rec: &rows[i], tenantID: tenantID}
		for _, rule := range rules {
			switch rule.Correlation.Type {
			case CorrelationStateless, "":
				if hit := evaluateRuleOnEvent(rule, nil, view, nowNS); hit != nil {
					pending = append(pending, pendingSignal{
						rule: rule,
						sig:  buildSecuritySignal(tenantID, rule, hit),
					})
				}
			case CorrelationSequence:
				if hasActiveSeq || (len(rule.Correlation.Steps) > 0 && rule.Correlation.Steps[0].Match(view)) {
					hasActiveSeq = true
					recCopy := rows[i]
					recCopy.TenantID = tenantID
					stateful = append(stateful, statefulCandidate{ev: spanEventView{rec: &recCopy, tenantID: tenantID}, rule: rule})
				}
			default:
				if rule.matchesEvent(view) {
					recCopy := rows[i]
					recCopy.TenantID = tenantID
					stateful = append(stateful, statefulCandidate{ev: spanEventView{rec: &recCopy, tenantID: tenantID}, rule: rule})
				}
			}
		}
	}

	return e.finalizeBatch(ctx, tenantID, rt, maxKeys, hooks, nowNS, pending, stateful)
}

type pendingSignal struct {
	rule *CompiledRule
	sig  model.SecuritySignal
}

type statefulCandidate struct {
	ev   eventAccessor
	rule *CompiledRule
}

func (e *Engine) finalizeBatch(
	ctx context.Context,
	tenantID string,
	rt *tenantRuntime,
	maxKeys int,
	hooks []WebhookTarget,
	nowNS int64,
	pending []pendingSignal,
	stateful []statefulCandidate,
) ([]model.SecuritySignal, error) {
	// Phase 2: Acquire rt.mu ONLY for events/rules that actually touch stateful correlation state.
	if len(stateful) > 0 {
		rt.mu.Lock()
		for _, item := range stateful {
			rc := rt.getOrCreate(item.rule, maxKeys)
			var hit *rawSignalMatch
			switch item.rule.Correlation.Type {
			case CorrelationThreshold, CorrelationFirstSeen, CorrelationAnomaly:
				hit = evaluateMatchedStatefulRuleOnEvent(item.rule, rc, item.ev, nowNS)
			default:
				hit = evaluateRuleOnEvent(item.rule, rc, item.ev, nowNS)
			}
			if hit != nil {
				pending = append(pending, pendingSignal{
					rule: item.rule,
					sig:  buildSecuritySignal(tenantID, item.rule, hit),
				})
			}
		}
		rt.refreshActiveSequencesLocked()
		rt.mu.Unlock()
	}

	if len(pending) == 0 {
		return nil, nil
	}

	emitted := make([]model.SecuritySignal, 0, len(pending))
	seenBatchDedup := make(map[string]int64, len(pending))

	for _, item := range pending {
		sig := item.sig
		suppNS := int64(item.rule.Suppression)
		if suppNS > 0 {
			if prevTS, dup := seenBatchDedup[sig.DedupKey]; dup && sig.Timestamp-prevTS <= suppNS {
				continue
			}
			dupSig, err := e.meta.FindOpenDuplicateSignal(ctx, tenantID, sig.DedupKey, sig.Timestamp-suppNS)
			if err != nil {
				return emitted, err
			}
			if dupSig != nil {
				seenBatchDedup[sig.DedupKey] = dupSig.Timestamp
				continue
			}
		}
		seenBatchDedup[sig.DedupKey] = sig.Timestamp

		if err := e.meta.InsertSignal(ctx, sig); err != nil {
			return emitted, err
		}
		if err := e.applySignalEntityRisk(ctx, sig, nowNS); err != nil {
			return emitted, err
		}
		for _, wh := range hooks {
			if severityRank(sig.Severity) >= severityRank(wh.MinSeverity) {
				_ = e.webhook.SendSignal(ctx, wh.URL, wh.Secret, sig)
			}
		}
		emitted = append(emitted, sig)
	}

	return emitted, nil
}

// Replay evaluates a draft YAML rule against historical/synthetic logs and spans in isolation without mutating live state.
func (e *Engine) Replay(ctx context.Context, yamlRule []byte, logs []model.LogRecord, spans []model.SpanRecord) (*ReplayResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rule, err := CompileRule(yamlRule)
	if err != nil {
		return &ReplayResult{
			Valid:        false,
			MatchedCount: 0,
			Signals:      []model.SecuritySignal{},
			Diagnostics:  []string{err.Error()},
		}, nil
	}

	type replayItem struct {
		ts    int64
		order int
		ev    eventAccessor
	}
	merged := make([]replayItem, 0, len(logs)+len(spans))
	order := 0
	for i := range spans {
		merged = append(merged, replayItem{ts: spans[i].Timestamp, order: order, ev: spanEventView{rec: &spans[i], tenantID: spans[i].TenantID}})
		order++
	}
	for i := range logs {
		merged = append(merged, replayItem{ts: logs[i].Timestamp, order: order, ev: logEventView{rec: &logs[i], tenantID: logs[i].TenantID}})
		order++
	}
	sort.SliceStable(merged, func(i, j int) bool {
		if merged[i].ts != merged[j].ts {
			return merged[i].ts < merged[j].ts
		}
		return merged[i].order < merged[j].order
	})

	maxKeys := defaultMaxGroupKeys
	if e != nil && e.cfg != nil && e.cfg.RuleMaxGroupKeys > 0 {
		maxKeys = e.cfg.RuleMaxGroupKeys
	}
	rc := newRuleCorrelator(rule.Correlation.Type, maxKeys)
	nowNS := time.Now().UnixNano()
	if e != nil {
		nowNS = e.now().UnixNano()
	}

	signals := make([]model.SecuritySignal, 0)
	for _, item := range merged {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if hit := evaluateRuleOnEvent(rule, rc, item.ev, nowNS); hit != nil {
			signals = append(signals, buildSecuritySignal("replay", rule, hit))
		}
	}

	corrType := string(rule.Correlation.Type)
	if corrType == "" {
		corrType = string(CorrelationStateless)
	}
	diags := []string{
		fmt.Sprintf("compiled rule %q (%s, severity=%s)", rule.ID, corrType, rule.Level),
		fmt.Sprintf("evaluated %d logs and %d spans -> %d signal(s) (raw hits=%d, partial sequences=%d)",
			len(logs), len(spans), len(signals), rc.rawHits, rc.partialSeqs),
	}

	return &ReplayResult{
		Valid:        true,
		MatchedCount: len(signals),
		Signals:      signals,
		Diagnostics:  diags,
	}, nil
}

// MITREMatrix computes the MITRE ATT&CK Enterprise coverage and active signal counts for tenantID.
func (e *Engine) MITREMatrix(ctx context.Context, tenantID string) (*MITRECoverage, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("siem: tenant_id is required")
	}
	bundle, _, _, _, _, err := e.prepareEvalContext(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	signals, err := e.meta.ListSignals(ctx, tenantID, model.SignalFilter{Limit: 5000})
	if err != nil {
		return nil, err
	}
	return buildMITRECoverage(tenantID, bundle.allRules, signals), nil
}

// TopRiskyEntities returns the highest-risk entities for tenantID after applying live 24h exponential half-life decay.
func (e *Engine) TopRiskyEntities(ctx context.Context, tenantID string, limit int) ([]model.EntityRisk, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("siem: tenant_id is required")
	}
	if limit <= 0 {
		limit = 50
	}
	fetchLimit := limit * 4
	if fetchLimit < 100 {
		fetchLimit = 100
	}
	raw, err := e.meta.ListTopEntityRisks(ctx, tenantID, fetchLimit)
	if err != nil {
		return nil, err
	}

	nowNS := e.now().UnixNano()
	for i := range raw {
		baseTS := raw[i].UpdatedAt
		if baseTS == 0 {
			baseTS = raw[i].LastSeenTS
		}
		raw[i].Score = DecayScore(raw[i].Score, baseTS, nowNS)
	}

	sort.Slice(raw, func(i, j int) bool {
		if raw[i].Score != raw[j].Score {
			return raw[i].Score > raw[j].Score
		}
		if raw[i].LastSeenTS != raw[j].LastSeenTS {
			return raw[i].LastSeenTS > raw[j].LastSeenTS
		}
		return raw[i].EntityID < raw[j].EntityID
	})

	if len(raw) > limit {
		raw = raw[:limit]
	}
	return raw, nil
}

// CreateCaseFromSignals groups related security signals, aggregating their log sequences, trace IDs, and peak severity.
func (e *Engine) CreateCaseFromSignals(
	ctx context.Context,
	tenantID, title, description string,
	signalIDs []string,
	iocTags []string,
) (*model.Case, error) {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(title) == "" {
		return nil, errors.New("siem: tenant_id and case title are required")
	}

	allSigs, err := e.meta.ListSignals(ctx, tenantID, model.SignalFilter{Limit: 5000})
	if err != nil {
		return nil, err
	}
	sigByID := make(map[string]model.SecuritySignal, len(allSigs))
	for _, s := range allSigs {
		sigByID[s.ID] = s
	}

	var (
		linkedIDs []string
		logSeqs   []uint64
		traceIDs  []string
		peakSev   = "low"
	)
	for _, id := range signalIDs {
		sig, ok := sigByID[id]
		if !ok {
			return nil, fmt.Errorf("siem: signal %q not found for tenant %q: %w", id, tenantID, meta.ErrNotFound)
		}
		linkedIDs = appendUniqueStr(linkedIDs, sig.ID)
		for _, seq := range sig.MatchedLogSeqs {
			logSeqs = appendUniqueUint64(logSeqs, seq)
		}
		for _, tr := range sig.MatchedTraceIDs {
			traceIDs = appendUniqueStr(traceIDs, tr)
		}
		if severityRank(sig.Severity) > severityRank(peakSev) {
			peakSev = sig.Severity
		}
	}
	if len(linkedIDs) == 0 {
		peakSev = "medium"
	}

	nowNS := e.now().UnixNano()
	c := model.Case{
		ID:          uuid.NewString(),
		TenantID:    tenantID,
		Title:       strings.TrimSpace(title),
		Description: strings.TrimSpace(description),
		Severity:    peakSev,
		Status:      model.CaseStatusOpen,
		SignalIDs:   linkedIDs,
		LogSeqs:     logSeqs,
		TraceIDs:    traceIDs,
		IOCTags:     iocTags,
		CreatedAt:   nowNS,
		UpdatedAt:   nowNS,
	}
	if err := e.meta.CreateCase(ctx, c); err != nil {
		return nil, err
	}

	for _, sid := range linkedIDs {
		_ = e.meta.UpdateSignalStatus(ctx, tenantID, sid, model.SignalStatusEscalated)
	}

	_ = e.meta.AddCaseComment(ctx, model.CaseComment{
		ID:        uuid.NewString(),
		CaseID:    c.ID,
		TenantID:  tenantID,
		Author:    "system",
		Body:      fmt.Sprintf("Case created with %d linked signal(s), %d trace(s), and %d log event(s)", len(linkedIDs), len(traceIDs), len(logSeqs)),
		Kind:      "audit",
		CreatedAt: nowNS,
	})

	return &c, nil
}

// AddCaseComment appends an immutable analyst comment to an existing Case.
func (e *Engine) AddCaseComment(ctx context.Context, tenantID, caseID, author, body string) (*model.CaseComment, error) {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(caseID) == "" || strings.TrimSpace(body) == "" {
		return nil, errors.New("siem: tenant_id, case_id, and comment body are required")
	}
	if strings.TrimSpace(author) == "" {
		author = "analyst"
	}
	if _, err := e.meta.GetCase(ctx, tenantID, caseID); err != nil {
		return nil, err
	}
	cmt := model.CaseComment{
		ID:        uuid.NewString(),
		CaseID:    caseID,
		TenantID:  tenantID,
		Author:    strings.TrimSpace(author),
		Body:      strings.TrimSpace(body),
		Kind:      "comment",
		CreatedAt: e.now().UnixNano(),
	}
	if err := e.meta.AddCaseComment(ctx, cmt); err != nil {
		return nil, err
	}
	return &cmt, nil
}

// UpdateCaseStatus transitions a Case lifecycle status and records an audit timeline entry.
func (e *Engine) UpdateCaseStatus(ctx context.Context, tenantID, caseID, actor, status string) error {
	switch status {
	case model.CaseStatusOpen, model.CaseStatusInvestigating, model.CaseStatusResolved, model.CaseStatusFalsePositive:
	default:
		return fmt.Errorf("siem: invalid case status %q", status)
	}
	if err := e.meta.UpdateCaseStatus(ctx, tenantID, caseID, status); err != nil {
		return err
	}
	if strings.TrimSpace(actor) == "" {
		actor = "analyst"
	}
	return e.meta.AddCaseComment(ctx, model.CaseComment{
		ID:        uuid.NewString(),
		CaseID:    caseID,
		TenantID:  tenantID,
		Author:    actor,
		Body:      fmt.Sprintf("Status changed to %s", status),
		Kind:      "audit",
		CreatedAt: e.now().UnixNano(),
	})
}

// GetCase retrieves a tenant Case together with its ordered comment/audit timeline.
func (e *Engine) GetCase(ctx context.Context, tenantID, caseID string) (*model.Case, []model.CaseComment, error) {
	c, err := e.meta.GetCase(ctx, tenantID, caseID)
	if err != nil {
		return nil, nil, err
	}
	cmts, err := e.meta.ListCaseComments(ctx, tenantID, caseID)
	if err != nil {
		return nil, nil, err
	}
	return c, cmts, nil
}

// ListCases lists all cases for tenantID ordered by most recently updated.
func (e *Engine) ListCases(ctx context.Context, tenantID string) ([]model.Case, error) {
	return e.meta.ListCases(ctx, tenantID)
}

// RecordExternalSignal persists an externally generated signal (such as a behavioral anomaly)
// into SQLite and updates Entity Risk scores.
func (e *Engine) RecordExternalSignal(ctx context.Context, sig model.SecuritySignal) (model.SecuritySignal, error) {
	if e == nil || e.meta == nil {
		return sig, errors.New("siem: engine not initialized")
	}
	if sig.ID == "" {
		sig.ID = uuid.NewString()
	}
	if sig.Timestamp <= 0 {
		sig.Timestamp = e.now().UnixNano()
	}
	if sig.Status == "" {
		sig.Status = model.SignalStatusOpen
	}
	if err := e.meta.InsertSignal(ctx, sig); err != nil {
		return sig, err
	}
	_ = e.applySignalEntityRisk(ctx, sig, e.now().UnixNano())
	return sig, nil
}

// UpdateSignalStatus transitions a SecuritySignal status (open, triaging, benign, escalated).
// Marking a behavioral anomaly signal benign automatically trusts its baseline key.
func (e *Engine) UpdateSignalStatus(ctx context.Context, tenantID, signalID, status string) error {
	switch status {
	case model.SignalStatusOpen, model.SignalStatusTriaging, model.SignalStatusBenign, model.SignalStatusEscalated:
	default:
		return fmt.Errorf("siem: invalid signal status %q", status)
	}
	if err := e.meta.UpdateSignalStatus(ctx, tenantID, signalID, status); err != nil {
		return err
	}
	if status == model.SignalStatusBenign {
		if sig, err := e.meta.GetSignal(ctx, tenantID, signalID); err == nil && sig != nil && sig.Attrs != nil {
			if sig.Attrs["signal_origin"] == "behavioral_anomaly" {
				scope := sig.Attrs["baseline_scope"]
				kind := sig.Attrs["baseline_kind"]
				val := sig.Attrs["baseline_value"]
				if scope != "" && kind != "" && val != "" {
					_, _ = e.meta.TrustBaseline(ctx, tenantID, scope, kind, val, e.now().UnixNano())
				}
			}
		}
	}
	return nil
}

// ListSignals queries persisted SecuritySignals for tenantID.
func (e *Engine) ListSignals(ctx context.Context, tenantID string, filter model.SignalFilter) ([]model.SecuritySignal, error) {
	return e.meta.ListSignals(ctx, tenantID, filter)
}

// --- Internal Helpers ---

func (e *Engine) ensureTenantRulesLoaded(ctx context.Context, tenantID string) error {
	e.mu.RLock()
	loaded := e.tenantLoaded[tenantID]
	e.mu.RUnlock()
	if loaded {
		return nil
	}

	recs, err := e.meta.ListRules(ctx, tenantID)
	if err != nil {
		return err
	}
	compiledMap := make(map[string]compiledTenantRule, len(recs))
	for _, r := range recs {
		c, err := CompileRule([]byte(r.YAMLBody))
		if err != nil {
			continue
		}
		compiledMap[r.ID] = compiledTenantRule{record: r, compiled: c}
	}

	e.mu.Lock()
	if !e.tenantLoaded[tenantID] {
		e.tenantRules[tenantID] = compiledMap
		e.tenantLoaded[tenantID] = true
		delete(e.tenantBundles, tenantID)
	}
	e.mu.Unlock()
	return nil
}

func (e *Engine) prepareEvalContext(ctx context.Context, tenantID string) (*tenantRuleBundle, *tenantRuntime, int, []WebhookTarget, time.Time, error) {
	if err := e.ensureTenantRulesLoaded(ctx, tenantID); err != nil {
		return nil, nil, 0, nil, time.Time{}, err
	}

	e.mu.RLock()
	rt := e.runtimes[tenantID]
	bundle := e.tenantBundles[tenantID]
	if rt != nil && bundle != nil {
		maxKeys := defaultMaxGroupKeys
		if e.cfg != nil && e.cfg.RuleMaxGroupKeys > 0 {
			maxKeys = e.cfg.RuleMaxGroupKeys
		}
		var hooks []WebhookTarget
		if hs := e.webhooks[tenantID]; len(hs) > 0 {
			hooks = append([]WebhookTarget(nil), hs...)
		}
		now := e.nowFn()
		e.mu.RUnlock()
		return bundle, rt, maxKeys, hooks, now, nil
	}
	e.mu.RUnlock()

	e.mu.Lock()
	defer e.mu.Unlock()

	rt = e.runtimes[tenantID]
	if rt == nil {
		rt = &tenantRuntime{correlators: make(map[string]*ruleCorrelator)}
		e.runtimes[tenantID] = rt
	}

	bundle = e.tenantBundles[tenantID]
	if bundle == nil {
		customMap := e.tenantRules[tenantID]
		active := make([]*CompiledRule, 0, len(e.builtinRules)+len(customMap))
		overridden := make(map[string]bool, len(customMap))

		for _, b := range e.builtinRules {
			if custom, ok := customMap[b.ID]; ok {
				overridden[b.ID] = true
				if custom.record.Enabled {
					active = append(active, custom.compiled)
				}
				continue
			}
			active = append(active, b)
		}

		if len(customMap) > len(overridden) {
			extraIDs := make([]string, 0, len(customMap)-len(overridden))
			for id, custom := range customMap {
				if !overridden[id] && custom.record.Enabled {
					extraIDs = append(extraIDs, id)
				}
			}
			sort.Strings(extraIDs)
			for _, id := range extraIDs {
				active = append(active, customMap[id].compiled)
			}
		}
		bundle = buildTenantRuleBundle(active)
		e.tenantBundles[tenantID] = bundle
	}

	maxKeys := defaultMaxGroupKeys
	if e.cfg != nil && e.cfg.RuleMaxGroupKeys > 0 {
		maxKeys = e.cfg.RuleMaxGroupKeys
	}
	var hooks []WebhookTarget
	if hs := e.webhooks[tenantID]; len(hs) > 0 {
		hooks = append([]WebhookTarget(nil), hs...)
	}
	return bundle, rt, maxKeys, hooks, e.nowFn(), nil
}

func (e *Engine) applySignalEntityRisk(ctx context.Context, sig model.SecuritySignal, nowNS int64) error {
	if sig.EntityType == "" || sig.EntityID == "" {
		return nil
	}
	evalTS := sig.Timestamp
	if nowNS > evalTS {
		evalTS = nowNS
	}

	existing, err := e.meta.GetEntityRisk(ctx, sig.TenantID, sig.EntityType, sig.EntityID)
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return err
	}

	delta := SeverityWeight(sig.Severity)
	if existing == nil {
		score := math.Min(maxEntityRiskScore, delta)
		return e.meta.UpsertEntityRisk(ctx, model.EntityRisk{
			TenantID:    sig.TenantID,
			EntityType:  sig.EntityType,
			EntityID:    sig.EntityID,
			Score:       score,
			SignalCount: 1,
			LastSeenTS:  sig.Timestamp,
			RecentRules: []string{sig.RuleID},
			UpdatedAt:   evalTS,
		})
	}

	baseTS := existing.UpdatedAt
	if baseTS == 0 {
		baseTS = existing.LastSeenTS
	}
	if evalTS < baseTS {
		evalTS = baseTS
	}
	decayed := DecayScore(existing.Score, baseTS, evalTS)
	newScore := math.Min(maxEntityRiskScore, decayed+delta)
	lastSeen := existing.LastSeenTS
	if sig.Timestamp > lastSeen {
		lastSeen = sig.Timestamp
	}

	return e.meta.UpsertEntityRisk(ctx, model.EntityRisk{
		TenantID:    sig.TenantID,
		EntityType:  sig.EntityType,
		EntityID:    sig.EntityID,
		Score:       newScore,
		SignalCount: existing.SignalCount + 1,
		LastSeenTS:  lastSeen,
		RecentRules: prependRecentRule(existing.RecentRules, sig.RuleID),
		UpdatedAt:   evalTS,
	})
}

func buildSecuritySignal(tenantID string, rule *CompiledRule, hit *rawSignalMatch) model.SecuritySignal {
	dedupKey := rule.ID + ":" + firstNonEmpty(hit.GroupKey, hit.EntityID, "global")
	return model.SecuritySignal{
		ID:              uuid.NewString(),
		TenantID:        tenantID,
		Timestamp:       hit.Timestamp,
		RuleID:          rule.ID,
		RuleTitle:       rule.Title,
		Severity:        rule.Level,
		DedupKey:        dedupKey,
		Status:          model.SignalStatusOpen,
		MITRETactics:    append([]string(nil), rule.MITRETactics...),
		MITRETechniques: append([]string(nil), rule.MITRETechniques...),
		EntityType:      hit.EntityType,
		EntityID:        hit.EntityID,
		Summary:         hit.Summary,
		MatchedLogSeqs:  hit.MatchedLogSeqs,
		MatchedTraceIDs: hit.MatchedTraceIDs,
		Attrs:           hit.Attrs,
	}
}

func toRuleInfo(r *CompiledRule, tenantID string, builtin, enabled bool, createdAt, updatedAt int64) RuleInfo {
	corrType := string(r.Correlation.Type)
	if corrType == "" {
		corrType = string(CorrelationStateless)
	}
	return RuleInfo{
		ID:              r.ID,
		TenantID:        tenantID,
		Title:           r.Title,
		Description:     r.Description,
		Severity:        r.Level,
		Status:          r.Status,
		Builtin:         builtin,
		Enabled:         enabled,
		CorrelationType: corrType,
		MITRETactics:    append([]string(nil), r.MITRETactics...),
		MITRETechniques: append([]string(nil), r.MITRETechniques...),
		YAMLBody:        r.RawYAML,
		CreatedAt:       createdAt,
		UpdatedAt:       updatedAt,
	}
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "":
		return 0
	case "low", "informational", "info":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical", "crit":
		return 4
	default:
		return 2
	}
}
