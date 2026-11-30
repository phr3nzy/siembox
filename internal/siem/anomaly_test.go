package siem_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siem"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

func openAnomalyMeta(t *testing.T) *meta.Store {
	t.Helper()
	st, err := meta.Open(filepath.Join(t.TempDir(), "meta.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestEgressAndTLSIssuerUnblessedUntilTrusted(t *testing.T) {
	ctx := context.Background()
	st := openAnomalyMeta(t)

	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	det := siem.NewAnomalyDetector(st, 50, 10*time.Minute)
	det.SetClock(func() time.Time { return now })

	// 1. Feed 50 warm-up events for b2b-platform-api (0 alerts must fire during warm-up).
	for i := 0; i < 50; i++ {
		sigs := det.ObserveSpan(ctx, "t1", model.SpanRecord{
			Timestamp: now.UnixNano(),
			Service:   "b2b-platform-api",
			Kind:      "CLIENT",
			Attrs: map[string]string{
				"net.peer.name": "payments.vendor.com",
				"tls.issuer":    "CN=DigiCert Global G2",
			},
		})
		if len(sigs) != 0 {
			t.Fatalf("warmup event %d emitted unexpected anomaly: %+v", i, sigs)
		}
		// Also teach upstream-a with Let's Encrypt to prove cross-upstream CA swap detection.
		if sigs := det.ObserveSpan(ctx, "t1", model.SpanRecord{
			Timestamp: now.UnixNano(),
			Service:   "b2b-platform-api",
			Kind:      "CLIENT",
			Attrs: map[string]string{
				"net.peer.name": "upstream-a.example.com",
				"tls.issuer":    "CN=Let's Encrypt R10",
			},
		}); len(sigs) != 0 {
			t.Fatalf("warmup upstream-a event %d emitted unexpected anomaly: %+v", i, sigs)
		}
	}

	// 2. Post-warmup: novel egress (45.155.205.42) + rogue TLS CA on payments.vendor.com must fire!
	now = now.Add(time.Minute)
	sigs := det.ObserveSpan(ctx, "t1", model.SpanRecord{
		Timestamp: now.UnixNano(),
		Service:   "b2b-platform-api",
		Kind:      "CLIENT",
		Attrs: map[string]string{
			"net.peer.name": "45.155.205.42",
			"dst_ip":        "45.155.205.42",
		},
	})
	if len(sigs) != 1 || sigs[0].RuleID != "siembox-anomaly-egress-first-seen" {
		t.Fatalf("expected egress first-seen anomaly, got %+v", sigs)
	}
	if sigs[0].Attrs["signal_origin"] != "behavioral_anomaly" || sigs[0].Attrs["baseline_scope"] != "b2b-platform-api" {
		t.Fatalf("unexpected anomaly attrs: %+v", sigs[0].Attrs)
	}

	tlsSigs := det.ObserveSpan(ctx, "t1", model.SpanRecord{
		Timestamp: now.UnixNano(),
		Service:   "b2b-platform-api",
		Kind:      "CLIENT",
		Attrs: map[string]string{
			"net.peer.name": "payments.vendor.com",
			"tls.issuer":    "CN=Rogue-CA",
		},
	})
	if len(tlsSigs) != 1 || tlsSigs[0].RuleID != "siembox-anomaly-tls-issuer-change" || tlsSigs[0].Severity != "critical" {
		t.Fatalf("expected critical tls issuer anomaly, got %+v", tlsSigs)
	}

	// Cross-upstream CA substitution: Let's Encrypt is trusted on upstream-a, but MUST alert on payments.vendor.com!
	crossSigs := det.ObserveSpan(ctx, "t1", model.SpanRecord{
		Timestamp: now.UnixNano(),
		Service:   "b2b-platform-api",
		Kind:      "CLIENT",
		Attrs: map[string]string{
			"net.peer.name": "payments.vendor.com",
			"tls.issuer":    "CN=Let's Encrypt R10",
		},
	})
	if len(crossSigs) != 1 || crossSigs[0].RuleID != "siembox-anomaly-tls-issuer-change" {
		t.Fatalf("expected CA substitution alert on payments.vendor.com even though Let's Encrypt was seen on upstream-a, got %+v", crossSigs)
	}

	// 3. Within 1h cooldown: must suppress re-alert while incrementing hit_count and staying unblessed ('anomalous').
	now = now.Add(15 * time.Minute)
	if sup := det.ObserveSpan(ctx, "t1", model.SpanRecord{
		Timestamp: now.UnixNano(),
		Service:   "b2b-platform-api",
		Kind:      "CLIENT",
		Attrs:     map[string]string{"dst_ip": "45.155.205.42"},
	}); len(sup) != 0 {
		t.Fatalf("expected 1h cooldown suppression, got %+v", sup)
	}
	bRow, err := st.GetBaseline(ctx, "t1", "b2b-platform-api", model.BaselineKindEgressDest, "45.155.205.42")
	if err != nil || bRow.State != model.BaselineStateAnomalous || bRow.HitCount < 2 {
		t.Fatalf("expected unblessed anomalous row with hit_count>=2, got %+v (err=%v)", bRow, err)
	}

	// 4. After 1h cooldown: still unblessed -> MUST re-alert!
	now = now.Add(50 * time.Minute)
	refired := det.ObserveSpan(ctx, "t1", model.SpanRecord{
		Timestamp: now.UnixNano(),
		Service:   "b2b-platform-api",
		Kind:      "CLIENT",
		Attrs:     map[string]string{"dst_ip": "45.155.205.42"},
	})
	if len(refired) != 1 || refired[0].RuleID != "siembox-anomaly-egress-first-seen" {
		t.Fatalf("expected unblessed anomaly to re-fire after 1h cooldown, got %+v", refired)
	}

	// 5. Explicitly trust baseline -> state='trusted' -> never alerts again even after 2h!
	if _, err := st.TrustBaseline(ctx, "t1", "b2b-platform-api", model.BaselineKindEgressDest, "45.155.205.42", now.UnixNano()); err != nil {
		t.Fatalf("TrustBaseline: %v", err)
	}
	now = now.Add(2 * time.Hour)
	afterTrust := det.ObserveSpan(ctx, "t1", model.SpanRecord{
		Timestamp: now.UnixNano(),
		Service:   "b2b-platform-api",
		Kind:      "CLIENT",
		Attrs:     map[string]string{"dst_ip": "45.155.205.42"},
	})
	if len(afterTrust) != 0 {
		t.Fatalf("expected 0 alerts after explicit TrustBaseline, got %+v", afterTrust)
	}
}

func TestImageDriftBypassesWarmupAndWAFPenetrationFires(t *testing.T) {
	ctx := context.Background()
	st := openAnomalyMeta(t)

	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	det := siem.NewAnomalyDetector(st, 50, 10*time.Minute)
	det.SetClock(func() time.Time { return now })

	gatePass := false
	gateFail := true
	_, _ = st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Timestamp:    now.Add(-2 * time.Hour).UnixNano(),
		Scanner:      "trivy",
		Format:       "trivy",
		ArtifactType: "container",
		Service:      "fresh-svc",
		Environment:  "prod",
		Branch:       "main",
		ImageDigest:  "sha256:oldpassed",
	}, nil, false, &gatePass)
	_, _ = st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Timestamp:    now.Add(-1 * time.Hour).UnixNano(),
		Scanner:      "trivy",
		Format:       "trivy",
		ArtifactType: "container",
		Service:      "fresh-svc",
		Environment:  "prod",
		Branch:       "main",
		ImageDigest:  "sha256:latestpassed",
	}, nil, false, &gatePass)
	_, _ = st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Timestamp:    now.Add(-90 * time.Minute).UnixNano(),
		Scanner:      "trivy",
		Format:       "trivy",
		ArtifactType: "container",
		Service:      "fresh-svc",
		Environment:  "prod",
		Branch:       "main",
		ImageDigest:  "sha256:gatefailed",
	}, nil, false, &gateFail)

	// Brand-new service with 0 warmup events:
	// 1) Verified digest -> 0 alerts
	if sigs := det.ObserveSpan(ctx, "t1", model.SpanRecord{
		Timestamp: now.UnixNano(),
		Service:   "fresh-svc",
		Attrs:     map[string]string{"deployment.environment": "prod", "container.image.digest": "sha256:latestpassed"},
	}); len(sigs) != 0 {
		t.Fatalf("verified digest should not alert: %+v", sigs)
	}
	// 2) Unscanned, gate-failed, and stale rolled-back digests MUST alert immediately bypassing warm-up!
	for _, badDigest := range []string{"sha256:unknown999", "sha256:gatefailed", "sha256:oldpassed"} {
		sigs := det.ObserveSpan(ctx, "t1", model.SpanRecord{
			Timestamp: now.UnixNano(),
			Service:   "fresh-svc",
			Attrs:     map[string]string{"deployment.environment": "prod", "container.image.digest": badDigest},
		})
		if len(sigs) != 1 || sigs[0].RuleID != "siembox-anomaly-unscanned-image-drift" {
			t.Fatalf("expected immediate image drift alert for %s, got %+v", badDigest, sigs)
		}
	}

	// 3) WAF-to-Origin penetration: WAF BLOCK followed within 10m by ERROR span from same src_ip fires critical alert!
	det.ObserveLog(ctx, "t1", model.LogRecord{
		Timestamp: now.UnixNano(),
		Service:   "aws-waf",
		Attrs: map[string]string{
			"src_ip":         "198.51.100.88",
			"waf.action":     "BLOCK",
			"aws.waf.action": "BLOCK",
		},
	})
	now = now.Add(3 * time.Minute)
	penSigs := det.ObserveSpan(ctx, "t1", model.SpanRecord{
		Timestamp:  now.UnixNano(),
		TraceID:    "tr-waf-pen-1",
		Service:    "b2b-platform-api",
		Operation:  "POST /api/v1/orders",
		Kind:       "SERVER",
		StatusCode: "ERROR",
		Attrs: map[string]string{
			"src_ip":           "198.51.100.88",
			"http.status_code": "500",
		},
	})
	if len(penSigs) != 1 || penSigs[0].RuleID != "siembox-anomaly-waf-to-origin-penetration" || penSigs[0].Severity != "critical" {
		t.Fatalf("expected critical WAF-to-origin penetration signal, got %+v", penSigs)
	}

	// 4) Egress anomaly MUST escalate to critical when service has an active SIEM signal in trailing 24h!
	_, _ = st.UpsertBaseline(ctx, model.TenantBaseline{
		TenantID: "t1", ScopeKey: "siem-hit-svc", Kind: model.BaselineKindEgressDest, Value: "known.example.com",
		State: model.BaselineStateBaseline, FirstSeenTS: now.Add(-2 * time.Hour).UnixNano(), LastSeenTS: now.UnixNano(), HitCount: 60,
	})
	_ = st.InsertSignal(ctx, model.SecuritySignal{
		ID:        "sig-active-svc-1",
		TenantID:  "t1",
		Timestamp: now.Add(-5 * time.Minute).UnixNano(),
		RuleID:    "siembox-builtin-001",
		RuleTitle: "Active Exploit Attempt",
		Severity:  "high",
		Status:    model.SignalStatusOpen,
		Attrs:     map[string]string{"service": "siem-hit-svc"},
	})
	escSigs := det.ObserveLog(ctx, "t1", model.LogRecord{
		Timestamp: now.UnixNano(),
		Service:   "siem-hit-svc",
		Attrs:     map[string]string{"dst_host": "c2.evil-egress.test"},
	})
	if len(escSigs) != 1 || escSigs[0].Severity != "critical" {
		t.Fatalf("expected critical escalation for egress anomaly on service with active SIEM signal, got %+v", escSigs)
	}
}
