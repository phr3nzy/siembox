package siem

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

const (
	StoryClusterWindow      = 30 * time.Minute
	StorySuppressDuration   = 24 * time.Hour
	maxStoryTimelineEntries = 64
	maxStoryLinkedIDs       = 64
)

var killChainTacticOrder = map[string]int{
	"TA0043": 1,  // Reconnaissance
	"TA0042": 2,  // Resource Development
	"TA0001": 3,  // Initial Access
	"TA0002": 4,  // Execution
	"TA0003": 5,  // Persistence
	"TA0004": 6,  // Privilege Escalation
	"TA0005": 7,  // Defense Evasion
	"TA0006": 8,  // Credential Access
	"TA0007": 9,  // Discovery
	"TA0008": 10, // Lateral Movement
	"TA0009": 11, // Collection
	"TA0011": 12, // Command and Control
	"TA0010": 13, // Exfiltration
	"TA0040": 14, // Impact
}

// StoryCorrelator clusters streaming SIEM signals, behavioral anomalies, WAF hits, and linked
// scan findings into deduplicated kill-chain AttackStories with suppression and idempotent Case promotion.
type StoryCorrelator struct {
	meta *meta.Store

	mu    sync.Mutex
	nowFn func() time.Time
}

// NewStoryCorrelator creates a StoryCorrelator backed by metaStore.
func NewStoryCorrelator(metaStore *meta.Store) *StoryCorrelator {
	return &StoryCorrelator{
		meta:  metaStore,
		nowFn: func() time.Time { return time.Now().UTC() },
	}
}

// SetClock overrides wall-clock time for deterministic testing.
func (c *StoryCorrelator) SetClock(fn func() time.Time) {
	if c == nil || fn == nil {
		return
	}
	c.mu.Lock()
	c.nowFn = fn
	c.mu.Unlock()
}

func (c *StoryCorrelator) now() time.Time {
	c.mu.Lock()
	fn := c.nowFn
	c.mu.Unlock()
	return fn()
}

// IngestSignal evaluates a SecuritySignal, fusing it into an active AttackStory or spawning a new one.
// Returns (story, isNewOrEscalated, error). Static ci_security_scan signals are excluded and return (nil, false, nil).
func (c *StoryCorrelator) IngestSignal(
	ctx context.Context,
	sig model.SecuritySignal,
	linkedFindings []model.ScanFinding,
	wafEvents []model.StoryEvent,
	downstreamDatastores []string,
) (*model.AttackStory, bool, error) {
	if c == nil || c.meta == nil || strings.TrimSpace(sig.TenantID) == "" {
		return nil, false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Exclude static CI scan notifications from spawning or escalating live runtime Attack Stories.
	if isStaticCIScanSignal(sig) {
		return nil, false, nil
	}
	isAnomaly := sig.Attrs != nil && sig.Attrs["signal_origin"] == "behavioral_anomaly"
	if !isAnomaly && severityRank(sig.Severity) < severityRank("medium") {
		return nil, false, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	sigTS := sig.Timestamp
	if sigTS <= 0 {
		sigTS = c.nowFn().UnixNano()
	}

	incomingActor := extractSignalExternalActor(sig)
	incomingSvc := extractSignalService(sig)
	incomingAsset := extractSignalAsset(sig)

	windowStart := sigTS - StoryClusterWindow.Nanoseconds()
	activeStories, err := c.meta.ListActiveStoriesWindow(ctx, sig.TenantID, windowStart)
	if err != nil {
		return nil, false, err
	}

	var matched *model.AttackStory
	// Pass 1: Shared trace_id across services (highest fidelity multi-hop chain fusion).
	if len(sig.MatchedTraceIDs) > 0 {
		for i := range activeStories {
			if hasAnyOverlap(activeStories[i].TraceIDs, sig.MatchedTraceIDs) {
				matched = &activeStories[i]
				break
			}
		}
	}

	// Pass 2: Same non-empty external actor.
	if matched == nil && incomingActor != "" {
		for i := range activeStories {
			if activeStories[i].PrimaryActor != "" && strings.EqualFold(activeStories[i].PrimaryActor, incomingActor) {
				matched = &activeStories[i]
				break
			}
		}
	}

	// Pass 3: Actor-less host/service anomaly targeting a service/asset already inside an active story.
	// Hard Guard: NEVER merge two signals with two distinct non-empty external actors!
	if matched == nil && incomingActor == "" && (incomingSvc != "" || incomingAsset != "") {
		for i := range activeStories {
			st := &activeStories[i]
			if (incomingSvc != "" && sliceContainsFold(st.AffectedServices, incomingSvc)) ||
				(incomingAsset != "" && sliceContainsFold(st.AffectedAssets, incomingAsset)) {
				matched = st
				break
			}
		}
	}

	if matched != nil {
		prevRank := severityRank(matched.Severity)
		mergeSignalIntoStory(matched, sig, incomingActor, incomingSvc, incomingAsset, linkedFindings, wafEvents, downstreamDatastores, sigTS)
		if err := c.meta.UpsertAttackStory(ctx, *matched); err != nil {
			return nil, false, err
		}
		escalated := severityRank(matched.Severity) > prevRank
		return matched, escalated, nil
	}

	// No active story matched -> compute deterministic cluster_key and check 24h false_positive suppression.
	clusterKey := buildStoryClusterKey(incomingActor, incomingSvc, incomingAsset, sig.RuleID)
	suppressed, err := c.meta.IsStoryClusterSuppressed(ctx, sig.TenantID, clusterKey, sigTS)
	if err != nil {
		return nil, false, err
	}
	if suppressed {
		return nil, false, nil
	}

	title := buildStoryTitle(sig, incomingActor, incomingSvc)
	newStory := model.AttackStory{
		ID:               uuid.NewString(),
		TenantID:         sig.TenantID,
		ClusterKey:       clusterKey,
		Title:            title,
		Severity:         normalizeStorySeverity(sig.Severity),
		Status:           model.StoryStatusOpen,
		PrimaryActor:     incomingActor,
		AffectedServices: []string{},
		AffectedAssets:   []string{},
		MITRETactics:     []string{},
		MITRETechniques:  []string{},
		SignalIDs:        []string{},
		TraceIDs:         []string{},
		FindingIDs:       []string{},
		Timeline:         []model.StoryEvent{},
		FirstSeenTS:      sigTS,
		LastSeenTS:       sigTS,
	}
	mergeSignalIntoStory(&newStory, sig, incomingActor, incomingSvc, incomingAsset, linkedFindings, wafEvents, downstreamDatastores, sigTS)

	if err := c.meta.UpsertAttackStory(ctx, newStory); err != nil {
		return nil, false, err
	}
	return &newStory, true, nil
}

// UpdateStatus transitions an AttackStory status.
// Marking false_positive sets a 24h cluster suppression window, marks constituent open signals benign,
// and explicitly trusts constituent behavioral anomaly baselines.
// Marking contained closes the story without suppression so renewed attacks open a fresh story.
func (c *StoryCorrelator) UpdateStatus(ctx context.Context, tenantID, storyID, status string) (*model.AttackStory, error) {
	if c == nil || c.meta == nil {
		return nil, errors.New("siem: story correlator not initialized")
	}
	status = strings.ToLower(strings.TrimSpace(status))
	if !model.ValidStoryStatus(status) {
		return nil, fmt.Errorf("siem: invalid attack story status %q", status)
	}
	story, err := c.meta.GetAttackStory(ctx, tenantID, storyID)
	if err != nil {
		return nil, err
	}

	nowNS := c.now().UnixNano()
	var suppressedUntil int64
	if status == model.StoryStatusFalsePositive {
		suppressedUntil = nowNS + StorySuppressDuration.Nanoseconds()
	}

	if err := c.meta.UpdateAttackStoryStatus(ctx, tenantID, storyID, status, suppressedUntil); err != nil {
		return nil, err
	}

	if status == model.StoryStatusFalsePositive {
		for _, sid := range story.SignalIDs {
			sig, sErr := c.meta.GetSignal(ctx, tenantID, sid)
			if sErr != nil || sig == nil {
				continue
			}
			if sig.Status == model.SignalStatusOpen || sig.Status == model.SignalStatusTriaging {
				_ = c.meta.UpdateSignalStatus(ctx, tenantID, sid, model.SignalStatusBenign)
			}
			if sig.Attrs != nil && sig.Attrs["signal_origin"] == "behavioral_anomaly" {
				scope := sig.Attrs["baseline_scope"]
				kind := sig.Attrs["baseline_kind"]
				val := sig.Attrs["baseline_value"]
				if scope != "" && kind != "" && val != "" {
					_, _ = c.meta.TrustBaseline(ctx, tenantID, scope, kind, val, nowNS)
				}
			}
		}
	}

	story.Status = status
	story.SuppressedUntil = suppressedUntil
	return story, nil
}

// PromoteToCase idempotently promotes an AttackStory to a full SIEM Case with all signals, traces, and kill-chain sitrep.
func (c *StoryCorrelator) PromoteToCase(ctx context.Context, tenantID, storyID, assignee string) (*model.Case, error) {
	if c == nil || c.meta == nil {
		return nil, errors.New("siem: story correlator not initialized")
	}
	story, err := c.meta.GetAttackStory(ctx, tenantID, storyID)
	if err != nil {
		return nil, err
	}
	if story.CaseID != "" {
		if existing, cErr := c.meta.GetCase(ctx, tenantID, story.CaseID); cErr == nil && existing != nil {
			return existing, nil
		}
	}

	nowNS := c.now().UnixNano()
	var logSeqs []uint64
	for _, sid := range story.SignalIDs {
		if sig, sErr := c.meta.GetSignal(ctx, tenantID, sid); sErr == nil && sig != nil {
			for _, seq := range sig.MatchedLogSeqs {
				logSeqs = appendUniqueUint64(logSeqs, seq)
			}
		}
	}

	var iocs []string
	if story.PrimaryActor != "" {
		iocs = append(iocs, story.PrimaryActor)
	}
	iocs = append(iocs, story.MITRETechniques...)

	desc := buildCaseMarkdownFromStory(story)
	newCase := model.Case{
		ID:          uuid.NewString(),
		TenantID:    tenantID,
		Title:       story.Title,
		Description: desc,
		Severity:    story.Severity,
		Status:      model.CaseStatusOpen,
		Assignee:    strings.TrimSpace(assignee),
		SignalIDs:   append([]string(nil), story.SignalIDs...),
		LogSeqs:     logSeqs,
		TraceIDs:    append([]string(nil), story.TraceIDs...),
		IOCTags:     iocs,
		CreatedAt:   nowNS,
		UpdatedAt:   nowNS,
	}
	if err := c.meta.CreateCase(ctx, newCase); err != nil {
		return nil, err
	}

	for _, sid := range story.SignalIDs {
		_ = c.meta.UpdateSignalStatus(ctx, tenantID, sid, model.SignalStatusEscalated)
	}
	_ = c.meta.AddCaseComment(ctx, model.CaseComment{
		ID:        uuid.NewString(),
		CaseID:    newCase.ID,
		TenantID:  tenantID,
		Author:    "virtual-commander",
		Body:      fmt.Sprintf("Promoted from Attack Story %s (%d signals, %d traces, %d findings)", story.ID, len(story.SignalIDs), len(story.TraceIDs), len(story.FindingIDs)),
		Kind:      "audit",
		CreatedAt: nowNS,
	})
	if err := c.meta.SetAttackStoryCaseID(ctx, tenantID, story.ID, newCase.ID); err != nil {
		return nil, err
	}
	return &newCase, nil
}

// --- Internal helpers ---

func isStaticCIScanSignal(sig model.SecuritySignal) bool {
	if sig.Attrs != nil && strings.EqualFold(sig.Attrs["activity_name"], "ci_security_scan") {
		return true
	}
	return false
}

func extractSignalExternalActor(sig model.SecuritySignal) string {
	if sig.Attrs != nil {
		if ip := strings.TrimSpace(sig.Attrs["src_ip"]); ip != "" {
			return "ip:" + ip
		}
	}
	if sig.EntityType == "ip" && strings.TrimSpace(sig.EntityID) != "" {
		return "ip:" + strings.TrimSpace(sig.EntityID)
	}
	if sig.EntityType == "user" && strings.TrimSpace(sig.EntityID) != "" {
		return "user:" + strings.TrimSpace(sig.EntityID)
	}
	if sig.Attrs != nil {
		if u := firstNonEmptyMap(sig.Attrs, "user.name", "actor_id"); u != "" {
			return "user:" + u
		}
	}
	return ""
}

func extractSignalService(sig model.SecuritySignal) string {
	if sig.Attrs != nil {
		if s := firstNonEmptyMap(sig.Attrs, "service", "baseline_scope"); s != "" {
			return s
		}
	}
	if sig.EntityType == "service" && strings.TrimSpace(sig.EntityID) != "" {
		return strings.TrimSpace(sig.EntityID)
	}
	return ""
}

func extractSignalAsset(sig model.SecuritySignal) string {
	if sig.Attrs != nil {
		if a := firstNonEmptyMap(sig.Attrs, "container_id", "host"); a != "" {
			return a
		}
	}
	if sig.EntityType == "host" && strings.TrimSpace(sig.EntityID) != "" {
		return strings.TrimSpace(sig.EntityID)
	}
	return ""
}

func buildStoryClusterKey(actor, svc, asset, ruleID string) string {
	if actor != "" {
		return strings.ToLower(actor + "|" + svc)
	}
	target := svc
	if target == "" {
		target = asset
	}
	return strings.ToLower(ruleID + "|" + target)
}

func buildStoryTitle(sig model.SecuritySignal, actor, svc string) string {
	base := strings.TrimSpace(sig.RuleTitle)
	if base == "" {
		base = sig.RuleID
	}
	if svc != "" && !strings.Contains(strings.ToLower(base), strings.ToLower(svc)) {
		return fmt.Sprintf("%s on %s", base, svc)
	}
	if actor != "" && !strings.Contains(strings.ToLower(base), strings.ToLower(actor)) {
		return fmt.Sprintf("%s (%s)", base, actor)
	}
	return base
}

func normalizeStorySeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	default:
		return "low"
	}
}

func mergeSignalIntoStory(
	st *model.AttackStory,
	sig model.SecuritySignal,
	actor, svc, asset string,
	linkedFindings []model.ScanFinding,
	wafEvents []model.StoryEvent,
	downstreamDatastores []string,
	sigTS int64,
) {
	if severityRank(sig.Severity) > severityRank(st.Severity) {
		st.Severity = normalizeStorySeverity(sig.Severity)
	}
	if st.PrimaryActor == "" && actor != "" {
		st.PrimaryActor = actor
	}
	if sigTS < st.FirstSeenTS || st.FirstSeenTS == 0 {
		st.FirstSeenTS = sigTS
	}
	if sigTS > st.LastSeenTS {
		st.LastSeenTS = sigTS
	}
	if svc != "" {
		st.AffectedServices = appendUniqueStr(st.AffectedServices, svc)
	}
	if asset != "" {
		st.AffectedAssets = appendUniqueStr(st.AffectedAssets, asset)
	}
	for _, ds := range downstreamDatastores {
		if strings.TrimSpace(ds) != "" {
			st.AffectedAssets = appendUniqueStr(st.AffectedAssets, ds)
		}
	}
	for _, t := range sig.MITRETactics {
		st.MITRETactics = appendUniqueStr(st.MITRETactics, t)
	}
	sortMITRETacticsKillChain(st.MITRETactics)
	for _, tech := range sig.MITRETechniques {
		st.MITRETechniques = appendUniqueStr(st.MITRETechniques, tech)
	}
	if sig.ID != "" {
		if !sliceContainsExact(st.SignalIDs, sig.ID) {
			st.SignalIDs = appendBoundedUniqueStr(st.SignalIDs, sig.ID, maxStoryLinkedIDs)
			st.SignalCount++
		}
		if st.SignalCount < len(st.SignalIDs) {
			st.SignalCount = len(st.SignalIDs)
		}
	}
	for _, tr := range sig.MatchedTraceIDs {
		st.TraceIDs = appendBoundedUniqueStr(st.TraceIDs, tr, maxStoryLinkedIDs)
	}

	kind := "signal"
	if sig.Attrs != nil && sig.Attrs["signal_origin"] == "behavioral_anomaly" {
		if sig.RuleID == RuleAnomalyUnscannedDrift {
			kind = "drift"
		} else {
			kind = "anomaly"
		}
	}
	traceID := ""
	if len(sig.MatchedTraceIDs) > 0 {
		traceID = sig.MatchedTraceIDs[0]
	}
	spanID := ""
	if sig.Attrs != nil {
		spanID = sig.Attrs["span_id"]
	}
	st.Timeline = appendStoryEventDedup(st.Timeline, model.StoryEvent{
		Timestamp: sigTS,
		Kind:      kind,
		Label:     firstNonEmptyStr(sig.RuleTitle, sig.RuleID),
		Detail:    sig.Summary,
		Service:   svc,
		Entity:    firstNonEmptyStr(actor, sig.EntityID),
		TraceID:   traceID,
		SpanID:    spanID,
	})

	for _, we := range wafEvents {
		st.Timeline = appendStoryEventDedup(st.Timeline, we)
	}

	for _, f := range linkedFindings {
		if f.ID != "" {
			st.FindingIDs = appendBoundedUniqueStr(st.FindingIDs, f.ID, maxStoryLinkedIDs)
		}
		st.Timeline = appendStoryEventDedup(st.Timeline, model.StoryEvent{
			Timestamp: firstNonZeroInt64(f.LastSeenTS, sigTS),
			Kind:      "finding",
			Label:     fmt.Sprintf("[%s] %s", strings.ToUpper(f.Category), f.Title),
			Detail:    firstNonEmptyStr(f.EndpointURL, f.ResourceID, f.FilePath),
			Service:   firstNonEmptyStr(f.Service, svc),
			FindingID: f.ID,
			FilePath:  f.FilePath,
			StartLine: f.StartLine,
		})
	}

	sort.SliceStable(st.Timeline, func(i, j int) bool {
		if st.Timeline[i].Timestamp != st.Timeline[j].Timestamp {
			return st.Timeline[i].Timestamp < st.Timeline[j].Timestamp
		}
		return st.Timeline[i].Label < st.Timeline[j].Label
	})
	if len(st.Timeline) > maxStoryTimelineEntries {
		st.Timeline = st.Timeline[len(st.Timeline)-maxStoryTimelineEntries:]
	}
}

func appendStoryEventDedup(list []model.StoryEvent, ev model.StoryEvent) []model.StoryEvent {
	for _, existing := range list {
		if existing.Kind == ev.Kind && existing.Label == ev.Label && existing.TraceID == ev.TraceID && existing.FindingID == ev.FindingID && existing.Service == ev.Service {
			return list
		}
	}
	return append(list, ev)
}

func sortMITRETacticsKillChain(tactics []string) {
	sort.Slice(tactics, func(i, j int) bool {
		oi, oki := killChainTacticOrder[tactics[i]]
		oj, okj := killChainTacticOrder[tactics[j]]
		if oki && okj && oi != oj {
			return oi < oj
		}
		if oki != okj {
			return oki
		}
		return tactics[i] < tactics[j]
	})
}

func hasAnyOverlap(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for _, x := range a {
		for _, y := range b {
			if x != "" && x == y {
				return true
			}
		}
	}
	return false
}

func sliceContainsExact(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func appendBoundedUniqueStr(list []string, val string, maxLen int) []string {
	val = strings.TrimSpace(val)
	if val != "" && !sliceContainsExact(list, val) {
		list = append(list, val)
	}
	if maxLen > 0 && len(list) > maxLen {
		list = list[len(list)-maxLen:]
	}
	return list
}

func sliceContainsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func firstNonZeroInt64(a, b int64) int64 {
	if a > 0 {
		return a
	}
	return b
}

func buildCaseMarkdownFromStory(st *model.AttackStory) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### Attack Story Sitrep\n\n")
	fmt.Fprintf(&b, "- **Story ID:** `%s`\n", st.ID)
	fmt.Fprintf(&b, "- **Severity:** `%s`\n", strings.ToUpper(st.Severity))
	if st.PrimaryActor != "" {
		fmt.Fprintf(&b, "- **Primary Actor:** `%s`\n", st.PrimaryActor)
	}
	if len(st.AffectedServices) > 0 {
		fmt.Fprintf(&b, "- **Affected Services:** %s\n", strings.Join(st.AffectedServices, ", "))
	}
	if len(st.MITRETactics) > 0 {
		fmt.Fprintf(&b, "- **MITRE Kill Chain:** %s\n", strings.Join(st.MITRETactics, " -> "))
	}
	if len(st.Timeline) > 0 {
		fmt.Fprintf(&b, "\n### Kill-Chain Timeline\n\n")
		for _, ev := range st.Timeline {
			ts := time.Unix(0, ev.Timestamp).UTC().Format(time.RFC3339)
			fmt.Fprintf(&b, "- `%s` **[%s]** %s", ts, strings.ToUpper(ev.Kind), ev.Label)
			if ev.Service != "" {
				fmt.Fprintf(&b, " (`%s`)", ev.Service)
			}
			if ev.FilePath != "" {
				fmt.Fprintf(&b, " — `%s:%d`", ev.FilePath, ev.StartLine)
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}
