package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/api"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/pkg/sdk"
)

func TestCISecurityScansIngestReconcileRuntimeCorrelationAndSiQL(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(t.TempDir(), "data")
	cfg.SingleOrg = true
	cfg.DemoWorkspace = true

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	if err := coord.Start(ctx); err != nil {
		t.Fatalf("coord.Start: %v", err)
	}
	t.Cleanup(func() { _ = coord.Close() })

	srv := httptest.NewServer(api.NewServer(coord, cfg).Handler())
	t.Cleanup(srv.Close)

	boot := coord.BootstrapResult()
	if boot == nil || boot.AdminAPIKey == "" || boot.IngestAPIKey == "" {
		t.Fatalf("missing single-org bootstrap keys")
	}

	ingestCli := sdk.New(srv.URL, boot.IngestAPIKey, sdk.WithGzip(true))
	adminCli := sdk.New(srv.URL, boot.AdminAPIKey)

	// 1. Verify Demo Workspace already seeded Trivy + Semgrep + Gitleaks findings (including 1 auto-resolved!)
	reqDemoSum, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/scans/summary", nil)
	reqDemoSum.Header.Set("X-Siembox-Demo", "1")
	respDemoSum, err := http.DefaultClient.Do(reqDemoSum)
	if err != nil {
		t.Fatalf("GET demo scans/summary: %v", err)
	}
	defer respDemoSum.Body.Close()
	if respDemoSum.StatusCode != http.StatusOK {
		t.Fatalf("demo scans/summary status=%d", respDemoSum.StatusCode)
	}
	var demoSummary model.ScanSummary
	if err := json.NewDecoder(respDemoSum.Body).Decode(&demoSummary); err != nil {
		t.Fatalf("decode demo summary: %v", err)
	}
	if demoSummary.OpenFindings < 5 || demoSummary.ResolvedTotal < 1 || demoSummary.RuntimeExposedCount < 1 {
		t.Fatalf("expected demo workspace scans + resolved + runtime correlation, got %+v", demoSummary)
	}

	// Demo Workspace must block mutating PATCH /api/v1/scans/findings/{id} with 403
	reqDemoMut, _ := http.NewRequest(http.MethodPatch, srv.URL+"/api/v1/scans/findings/any-id", bytes.NewBufferString(`{"status":"resolved"}`))
	reqDemoMut.Header.Set("X-Siembox-Demo", "1")
	reqDemoMut.Header.Set("Content-Type", "application/json")
	respDemoMut, err := http.DefaultClient.Do(reqDemoMut)
	if err != nil {
		t.Fatalf("PATCH demo finding: %v", err)
	}
	respDemoMut.Body.Close()
	if respDemoMut.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on demo workspace finding PATCH, got %d", respDemoMut.StatusCode)
	}

	// 2. Emit active runtime span for "orders-api" in default tenant so runtime correlation lights up
	nowNS := time.Now().UTC().UnixNano()
	if err := adminCli.SendSpans(ctx, []model.SpanRecord{{
		Timestamp:    nowNS,
		EndTimestamp: nowNS + 15_000_000,
		DurationNS:   15_000_000,
		TraceID:      "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:       "00f067aa0ba902b7",
		Service:      "orders-api",
		Operation:    "POST /v1/orders",
		Kind:         "SERVER",
		StatusCode:   "OK",
	}}); err != nil {
		t.Fatalf("SendSpans: %v", err)
	}

	// 3. Commit 1: Upload Semgrep report with 2 findings on orders-api
	semgrep1 := []byte(`{
		"version": "1.104.0",
		"results": [
			{
				"check_id": "ts.sqli.raw-query",
				"path": "src/orders.repo.ts",
				"start": {"line": 22},
				"end": {"line": 24},
				"extra": {"message": "SQL injection risk", "severity": "ERROR", "fingerprint": "requires login", "metadata": {"impact": "HIGH", "likelihood": "HIGH"}}
			},
			{
				"check_id": "ts.crypto.weak-hash",
				"path": "src/hash.ts",
				"start": {"line": 9},
				"end": {"line": 9},
				"extra": {"message": "MD5 used for checksum", "severity": "WARNING", "fingerprint": "requires login", "metadata": {}}
			}
		]
	}`)
	up1, err := ingestCli.UploadScan(ctx, model.ScanIngestMetadata{
		Repo:      "acme/orders",
		Branch:    "main",
		CommitSHA: "1111aaaa",
		Service:   "orders-api",
		Target:    "sast",
	}, semgrep1)
	if err != nil {
		t.Fatalf("UploadScan commit 1: %v", err)
	}
	if up1.NewFindings != 2 || up1.CriticalCount != 1 || up1.MediumCount != 1 {
		t.Fatalf("unexpected commit 1 upload stats: %+v", up1)
	}

	findings1, err := adminCli.ListFindings(ctx, model.FindingFilter{Repo: "acme/orders", Status: "open"})
	if err != nil || len(findings1) != 2 {
		t.Fatalf("expected 2 open findings, got %d (err=%v)", len(findings1), err)
	}
	var sqliID, md5ID string
	for _, f := range findings1 {
		if !f.RuntimeExposed {
			t.Fatalf("expected finding on active service orders-api to be RuntimeExposed: %+v", f)
		}
		if f.RuleID == "ts.sqli.raw-query" {
			sqliID = f.ID
		} else {
			md5ID = f.ID
		}
	}

	// 4. Mark md5 finding as accepted_risk via PATCH
	patchReq, _ := http.NewRequest(http.MethodPatch, srv.URL+"/api/v1/scans/findings/"+md5ID, bytes.NewBufferString(`{"status":"accepted_risk"}`))
	patchReq.Header.Set("Authorization", "Bearer "+boot.AdminAPIKey)
	patchReq.Header.Set("Content-Type", "application/json")
	patchResp, err := http.DefaultClient.Do(patchReq)
	if err != nil || patchResp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH accepted_risk failed: status=%v err=%v", patchResp, err)
	}
	patchResp.Body.Close()

	// 5. Commit 2: sqli is fixed (absent), md5 still present -> sqli auto-resolves, md5 stays accepted_risk!
	semgrep2 := []byte(`{
		"version": "1.104.0",
		"results": [
			{
				"check_id": "ts.crypto.weak-hash",
				"path": "src/hash.ts",
				"start": {"line": 9},
				"end": {"line": 9},
				"extra": {"message": "MD5 used for checksum", "severity": "WARNING", "fingerprint": "requires login", "metadata": {}}
			}
		]
	}`)
	up2, err := ingestCli.UploadScan(ctx, model.ScanIngestMetadata{
		Repo:      "acme/orders",
		Branch:    "main",
		CommitSHA: "2222bbbb",
		Service:   "orders-api",
		Target:    "sast",
	}, semgrep2)
	if err != nil {
		t.Fatalf("UploadScan commit 2: %v", err)
	}
	if up2.ResolvedFindings != 1 || up2.MediumCount != 0 {
		t.Fatalf("expected 1 auto-resolved finding and 0 active medium (accepted_risk suppressed), got %+v", up2)
	}

	resolvedList, err := adminCli.ListFindings(ctx, model.FindingFilter{Repo: "acme/orders", Status: "resolved"})
	if err != nil || len(resolvedList) != 1 || resolvedList[0].ID != sqliID {
		t.Fatalf("expected sqli finding to be resolved, got %+v (err=%v)", resolvedList, err)
	}

	// 6. Commit 3: regression re-introduces sqli -> reopens automatically!
	up3, err := ingestCli.UploadScan(ctx, model.ScanIngestMetadata{
		Repo:      "acme/orders",
		Branch:    "main",
		CommitSHA: "3333cccc",
		Service:   "orders-api",
		Target:    "sast",
	}, semgrep1)
	if err != nil {
		t.Fatalf("UploadScan commit 3: %v", err)
	}
	if up3.NewFindings != 1 || up3.CriticalCount != 1 {
		t.Fatalf("expected regressed sqli finding to reopen as 1 new critical, got %+v", up3)
	}

	// 7. Upload Gitleaks secret report -> triggers built-in SIEM rule 031 (ci_security_scan secret_count >= 1)!
	gitleaksRaw := []byte(`[{"RuleID":"aws-access-token","Description":"AWS key","StartLine":3,"EndLine":3,"Match":"AKIAIOSFODNN7EXAMPLE","Secret":"AKIAIOSFODNN7EXAMPLE","File":"config.js"}]`)
	if _, err := ingestCli.UploadScan(ctx, model.ScanIngestMetadata{
		Repo:    "acme/orders",
		Branch:  "main",
		Service: "orders-api",
		Target:  "secrets",
	}, gitleaksRaw); err != nil {
		t.Fatalf("UploadScan gitleaks: %v", err)
	}

	// Verify SiQL queries over `findings` AND `signals`!
	qRes, err := adminCli.Query(ctx, `findings | where repo == "acme/orders" and status == "open" | stats count() as cnt by scanner | sort by cnt desc`)
	if err != nil {
		t.Fatalf("SiQL findings query failed: %v", err)
	}
	if len(qRes.Rows) != 2 {
		t.Fatalf("expected 2 scanner groups (semgrep, gitleaks) in SiQL findings stats, got %+v", qRes.Rows)
	}

	sigRes, err := adminCli.Query(ctx, `signals | where rule_id == "siembox-builtin-031-supply-chain-digest-mismatch"`)
	if err != nil {
		t.Fatalf("SiQL signals query failed: %v", err)
	}
	if len(sigRes.Rows) == 0 {
		t.Fatalf("expected SIEM rule 031 to fire on Gitleaks CI secret detection")
	}
}
