package siem_test

import (
	"context"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siem"
)

func TestStoryClusteringFusesTraceAndAnomaliesNeverMergesDistinctActors(t *testing.T) {
	ctx := context.Background()
	st := openAnomalyMeta(t)
	now := time.Date(2026, 11, 30, 11, 0, 0, 0, time.UTC)

	corr := siem.NewStoryCorrelator(st)
	corr.SetClock(func() time.Time { return now })

	// 1. Three signals across web (ip:198.51.100.140, TA0001), api (user:usr_compromised_09, TA0004),
	// and redis (host:redis-prod-01, TA0040) sharing trace_id="tr-chain-1" -> MUST fuse into 1 story!
	sig1 := model.SecuritySignal{
		ID:              "sig-1",
		TenantID:        "t1",
		Timestamp:       now.UnixNano(),
		RuleID:          "siembox-builtin-023-nextjs-middleware-ssrf",
		RuleTitle:       "Next.js Middleware Authorization Bypass",
		Severity:        "high",
		Status:          model.SignalStatusOpen,
		MITRETactics:    []string{"TA0001"},
		MITRETechniques: []string{"T1190"},
		EntityType:      "ip",
		EntityID:        "198.51.100.140",
		MatchedTraceIDs: []string{"tr-chain-1"},
		Attrs:           map[string]string{"service": "b2b-platform-web", "src_ip": "198.51.100.140"},
	}
	_ = st.InsertSignal(ctx, sig1)
	story1, escalated, err := corr.IngestSignal(ctx, sig1, []model.ScanFinding{
		{ID: "fnd-sqli", RuleID: "ts.raw-sql", Title: "SQL Injection", Severity: "critical", FilePath: "apps/b2b-platform-api/src/orders.ts", StartLine: 142},
	}, []model.StoryEvent{
		{Timestamp: now.Add(-5 * time.Second).UnixNano(), Kind: "waf", Label: "AWS WAF BLOCK", Service: "aws-waf", Entity: "198.51.100.140"},
	}, []string{"rds-postgres"})
	if err != nil || story1 == nil || !escalated {
		t.Fatalf("IngestSignal sig1: story=%+v esc=%v err=%v", story1, escalated, err)
	}

	sig2 := model.SecuritySignal{
		ID:              "sig-2",
		TenantID:        "t1",
		Timestamp:       now.Add(5 * time.Second).UnixNano(),
		RuleID:          "siembox-builtin-034-app-admin-role-escalation",
		RuleTitle:       "Merchant Member Role Escalated to ADMIN",
		Severity:        "critical",
		Status:          model.SignalStatusOpen,
		MITRETactics:    []string{"TA0004"},
		MITRETechniques: []string{"T1078"},
		EntityType:      "user",
		EntityID:        "usr_compromised_09",
		MatchedTraceIDs: []string{"tr-chain-1"},
		Attrs:           map[string]string{"service": "b2b-platform-api", "user.name": "usr_compromised_09"},
	}
	_ = st.InsertSignal(ctx, sig2)
	story2, escalated2, err := corr.IngestSignal(ctx, sig2, nil, nil, nil)
	if err != nil || story2 == nil || story2.ID != story1.ID || !escalated2 {
		t.Fatalf("expected sig2 to fuse into story1 and escalate high->critical, got story2=%+v esc=%v err=%v", story2, escalated2, err)
	}

	sig3 := model.SecuritySignal{
		ID:              "sig-3",
		TenantID:        "t1",
		Timestamp:       now.Add(10 * time.Second).UnixNano(),
		RuleID:          "siembox-builtin-033-redis-config-lua-flush",
		RuleTitle:       "Redis CONFIG SET Persistence Attempt",
		Severity:        "high",
		Status:          model.SignalStatusOpen,
		MITRETactics:    []string{"TA0040"},
		MITRETechniques: []string{"T1485"},
		EntityType:      "host",
		EntityID:        "redis-prod-01",
		MatchedTraceIDs: []string{"tr-chain-1"},
		Attrs:           map[string]string{"service": "elasticache-redis", "host": "redis-prod-01"},
	}
	_ = st.InsertSignal(ctx, sig3)
	story3, _, err := corr.IngestSignal(ctx, sig3, nil, nil, nil)
	if err != nil || story3 == nil || story3.ID != story1.ID {
		t.Fatalf("expected sig3 to fuse into story1, got %+v (err=%v)", story3, err)
	}

	// 2. Actor-less behavioral anomaly (egress_first_seen, TA0011) on b2b-platform-api -> MUST attach to story1!
	sigAnom := model.SecuritySignal{
		ID:              "sig-anom-1",
		TenantID:        "t1",
		Timestamp:       now.Add(20 * time.Second).UnixNano(),
		RuleID:          siem.RuleAnomalyEgressFirstSeen,
		RuleTitle:       "First-Seen Outbound Egress (b2b-platform-api -> 45.155.205.42)",
		Severity:        "high",
		Status:          model.SignalStatusOpen,
		MITRETactics:    []string{"TA0011"},
		MITRETechniques: []string{"T1071"},
		EntityType:      "service",
		EntityID:        "b2b-platform-api",
		Attrs: map[string]string{
			"signal_origin":  "behavioral_anomaly",
			"service":        "b2b-platform-api",
			"baseline_scope": "b2b-platform-api",
			"baseline_kind":  model.BaselineKindEgressDest,
			"baseline_value": "45.155.205.42",
		},
	}
	_ = st.InsertSignal(ctx, sigAnom)
	storyAnom, _, err := corr.IngestSignal(ctx, sigAnom, nil, nil, nil)
	if err != nil || storyAnom == nil || storyAnom.ID != story1.ID {
		t.Fatalf("expected actor-less anomaly on b2b-platform-api to attach to story1, got %+v (err=%v)", storyAnom, err)
	}
	if storyAnom.SignalCount != 4 || len(storyAnom.AffectedServices) < 3 {
		t.Fatalf("expected 4 fused signals across >=3 services, got count=%d services=%+v", storyAnom.SignalCount, storyAnom.AffectedServices)
	}

	// Verify kill-chain MITRE ordering: TA0001 -> TA0004 -> TA0011 -> TA0040
	wantOrder := []string{"TA0001", "TA0004", "TA0011", "TA0040"}
	if len(storyAnom.MITRETactics) != len(wantOrder) {
		t.Fatalf("expected tactics %v, got %v", wantOrder, storyAnom.MITRETactics)
	}
	for i := range wantOrder {
		if storyAnom.MITRETactics[i] != wantOrder[i] {
			t.Fatalf("MITRE kill-chain order mismatch at %d: want %v, got %v", i, wantOrder, storyAnom.MITRETactics)
		}
	}

	// 3. Static ci_security_scan signal -> MUST be excluded (0 stories spawned or touched).
	sigCI := model.SecuritySignal{
		ID:        "sig-ci-1",
		TenantID:  "t1",
		Timestamp: now.Add(30 * time.Second).UnixNano(),
		RuleID:    "siembox-builtin-031-supply-chain-digest-mismatch",
		RuleTitle: "CI Scan Gate Failed",
		Severity:  "critical",
		Status:    model.SignalStatusOpen,
		Attrs:     map[string]string{"activity_name": "ci_security_scan", "service": "b2b-platform-api"},
	}
	ciStory, ciEsc, err := corr.IngestSignal(ctx, sigCI, nil, nil, nil)
	if err != nil || ciStory != nil || ciEsc {
		t.Fatalf("expected static ci_security_scan to be excluded, got story=%+v esc=%v err=%v", ciStory, ciEsc, err)
	}

	// 4. Distinct external attacker IP (203.0.113.99) hitting the same b2b-platform-web -> MUST create separate 2nd story!
	sigOther := model.SecuritySignal{
		ID:              "sig-other-ip",
		TenantID:        "t1",
		Timestamp:       now.Add(40 * time.Second).UnixNano(),
		RuleID:          "siembox-builtin-023-nextjs-middleware-ssrf",
		RuleTitle:       "Unrelated Scanner Probing Next.js",
		Severity:        "high",
		Status:          model.SignalStatusOpen,
		MITRETactics:    []string{"TA0001"},
		MITRETechniques: []string{"T1190"},
		EntityType:      "ip",
		EntityID:        "203.0.113.99",
		MatchedTraceIDs: []string{"tr-unrelated-2"},
		Attrs:           map[string]string{"service": "b2b-platform-web", "src_ip": "203.0.113.99"},
	}
	_ = st.InsertSignal(ctx, sigOther)
	storyOther, _, err := corr.IngestSignal(ctx, sigOther, nil, nil, nil)
	if err != nil || storyOther == nil || storyOther.ID == story1.ID {
		t.Fatalf("HARD GUARD VIOLATION: distinct external attacker IP merged into story1! story1=%s storyOther=%+v err=%v", story1.ID, storyOther, err)
	}
}

func TestStoryFalsePositiveSuppressionContainedReopenAndIdempotentPromote(t *testing.T) {
	ctx := context.Background()
	st := openAnomalyMeta(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	corr := siem.NewStoryCorrelator(st)
	corr.SetClock(func() time.Time { return now })

	// Seed an anomalous baseline & behavioral anomaly signal.
	_, _ = st.UpsertBaseline(ctx, model.TenantBaseline{
		TenantID: "t1", ScopeKey: "api-svc", Kind: model.BaselineKindEgressDest, Value: "cdn.benign.test",
		State: model.BaselineStateAnomalous, FirstSeenTS: now.UnixNano(), LastSeenTS: now.UnixNano(),
	})
	anomSig := model.SecuritySignal{
		ID:        "sig-fp-1",
		TenantID:  "t1",
		Timestamp: now.UnixNano(),
		RuleID:    siem.RuleAnomalyEgressFirstSeen,
		RuleTitle: "First-Seen Egress",
		Severity:  "high",
		Status:    model.SignalStatusOpen,
		Attrs: map[string]string{
			"signal_origin":  "behavioral_anomaly",
			"service":        "api-svc",
			"baseline_scope": "api-svc",
			"baseline_kind":  model.BaselineKindEgressDest,
			"baseline_value": "cdn.benign.test",
		},
	}
	_ = st.InsertSignal(ctx, anomSig)
	storyFP, _, err := corr.IngestSignal(ctx, anomSig, nil, nil, nil)
	if err != nil || storyFP == nil {
		t.Fatalf("create storyFP: %+v err=%v", storyFP, err)
	}

	// Mark false_positive -> suppresses cluster for 24h, marks signal benign, trusts baseline!
	updated, err := corr.UpdateStatus(ctx, "t1", storyFP.ID, model.StoryStatusFalsePositive)
	if err != nil || updated.Status != model.StoryStatusFalsePositive || updated.SuppressedUntil <= now.UnixNano() {
		t.Fatalf("UpdateStatus false_positive: %+v err=%v", updated, err)
	}
	sigAfter, _ := st.GetSignal(ctx, "t1", "sig-fp-1")
	if sigAfter == nil || sigAfter.Status != model.SignalStatusBenign {
		t.Fatalf("expected constituent signal marked benign, got %+v", sigAfter)
	}
	baseAfter, _ := st.GetBaseline(ctx, "t1", "api-svc", model.BaselineKindEgressDest, "cdn.benign.test")
	if baseAfter == nil || baseAfter.State != model.BaselineStateTrusted {
		t.Fatalf("expected constituent anomaly baseline trusted, got %+v", baseAfter)
	}
	// Duplicate signal within 24h must be suppressed!
	anomSig2 := anomSig
	anomSig2.ID = "sig-fp-2"
	anomSig2.Timestamp = now.Add(2 * time.Hour).UnixNano()
	if dupStory, _, err := corr.IngestSignal(ctx, anomSig2, nil, nil, nil); err != nil || dupStory != nil {
		t.Fatalf("expected false_positive cluster suppression for 24h, got %+v (err=%v)", dupStory, err)
	}

	// Another story marked 'contained' -> renewed attack opens a fresh story (NO suppression).
	sigReal := model.SecuritySignal{
		ID:              "sig-real-1",
		TenantID:        "t1",
		Timestamp:       now.UnixNano(),
		RuleID:          "siembox-builtin-006-web-sqli-lfi-ssrf-span",
		RuleTitle:       "SQL Injection",
		Severity:        "critical",
		Status:          model.SignalStatusOpen,
		EntityType:      "ip",
		EntityID:        "198.51.100.55",
		MatchedTraceIDs: []string{"tr-real-1"},
		Attrs:           map[string]string{"service": "orders-api", "src_ip": "198.51.100.55"},
	}
	_ = st.InsertSignal(ctx, sigReal)
	storyReal, _, err := corr.IngestSignal(ctx, sigReal, nil, nil, nil)
	if err != nil || storyReal == nil {
		t.Fatalf("create storyReal: %+v err=%v", storyReal, err)
	}

	// Idempotent PromoteToCase: calling twice returns exact same Case ID!
	case1, err := corr.PromoteToCase(ctx, "t1", storyReal.ID, "commander@acme.io")
	if err != nil || case1 == nil || case1.ID == "" {
		t.Fatalf("PromoteToCase (1): %+v err=%v", case1, err)
	}
	case2, err := corr.PromoteToCase(ctx, "t1", storyReal.ID, "commander@acme.io")
	if err != nil || case2 == nil || case2.ID != case1.ID {
		t.Fatalf("PromoteToCase (2) not idempotent: case1=%+v case2=%+v err=%v", case1, case2, err)
	}

	// Mark contained, then ingest renewed attack -> must open fresh story ID!
	if _, err := corr.UpdateStatus(ctx, "t1", storyReal.ID, model.StoryStatusContained); err != nil {
		t.Fatalf("UpdateStatus contained: %v", err)
	}
	sigRenewed := sigReal
	sigRenewed.ID = "sig-real-2"
	sigRenewed.Timestamp = now.Add(5 * time.Minute).UnixNano()
	_ = st.InsertSignal(ctx, sigRenewed)
	storyFresh, _, err := corr.IngestSignal(ctx, sigRenewed, nil, nil, nil)
	if err != nil || storyFresh == nil || storyFresh.ID == storyReal.ID {
		t.Fatalf("expected renewed attack after contained to open a fresh story, got %+v (old=%s err=%v)", storyFresh, storyReal.ID, err)
	}
}

func TestStoryLinkedIDsBoundedWhileSignalCountAccurate(t *testing.T) {
	ctx := context.Background()
	st := openAnomalyMeta(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	corr := siem.NewStoryCorrelator(st)
	corr.SetClock(func() time.Time { return now })

	var lastStory *model.AttackStory
	for i := 0; i < 100; i++ {
		sig := model.SecuritySignal{
			ID:              "sig-burst-" + time.Duration(i).String(),
			TenantID:        "t1",
			Timestamp:       now.Add(time.Duration(i) * time.Second).UnixNano(),
			RuleID:          "siembox-builtin-006-web-sqli-lfi-ssrf-span",
			RuleTitle:       "SQLi Burst",
			Severity:        "critical",
			Status:          model.SignalStatusOpen,
			EntityType:      "ip",
			EntityID:        "198.51.100.88",
			MatchedTraceIDs: []string{"trace-burst-" + time.Duration(i).String()},
			Attrs:           map[string]string{"service": "api-gateway", "src_ip": "198.51.100.88"},
		}
		var err error
		lastStory, _, err = corr.IngestSignal(ctx, sig, nil, nil, nil)
		if err != nil || lastStory == nil {
			t.Fatalf("IngestSignal %d failed: %+v err=%v", i, lastStory, err)
		}
	}
	if lastStory.SignalCount != 100 {
		t.Fatalf("expected SignalCount=100, got %d", lastStory.SignalCount)
	}
	if len(lastStory.SignalIDs) > 64 || len(lastStory.TraceIDs) > 64 {
		t.Fatalf("expected bounded SignalIDs/TraceIDs (<=64), got signal_ids=%d trace_ids=%d", len(lastStory.SignalIDs), len(lastStory.TraceIDs))
	}
}
