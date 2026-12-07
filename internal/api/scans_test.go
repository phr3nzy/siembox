package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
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

	// 8. Regression: Triage secret finding as false_positive -> subsequent scan MUST report gate_failed=false!
	secFindings, err := adminCli.ListFindings(ctx, model.FindingFilter{Repo: "acme/orders", Scanner: "gitleaks", Status: "open"})
	if err != nil || len(secFindings) != 1 {
		t.Fatalf("expected 1 open gitleaks finding, got %+v (err=%v)", secFindings, err)
	}
	fpPatch, _ := http.NewRequest(http.MethodPatch, srv.URL+"/api/v1/scans/findings/"+secFindings[0].ID, bytes.NewBufferString(`{"status":"false_positive"}`))
	fpPatch.Header.Set("Authorization", "Bearer "+boot.AdminAPIKey)
	fpPatch.Header.Set("Content-Type", "application/json")
	fpPatchResp, err := http.DefaultClient.Do(fpPatch)
	if err != nil || fpPatchResp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH false_positive failed: status=%v err=%v", fpPatchResp, err)
	}
	fpPatchResp.Body.Close()

	upSuppressed, err := ingestCli.UploadScan(ctx, model.ScanIngestMetadata{
		Repo:    "acme/orders",
		Branch:  "main",
		Service: "orders-api",
		Target:  "secrets",
	}, gitleaksRaw)
	if err != nil {
		t.Fatalf("re-upload suppressed gitleaks: %v", err)
	}
	if upSuppressed.SecretCount != 0 || upSuppressed.GateFailed {
		t.Fatalf("suppressed false_positive secret must NOT trip GateFailed or SecretCount: %+v", upSuppressed)
	}

	// 9. Regression: SiQL `findings` query with narrow Last-15m Explorer window MUST still return open posture findings
	// discovered hours/days earlier, AND support `runtime_exposed == true`!
	oldScanTime := time.Now().UTC().Add(-48 * time.Hour).UnixNano()
	if _, err := coord.Meta().RecordScanRun(ctx, "default", model.ScanRun{
		Timestamp: oldScanTime,
		Scanner:   "trivy",
		Format:    "trivy",
		Repo:      "acme/legacy",
		Branch:    "main",
		Service:   "orders-api",
		Target:    "repo",
	}, []model.ScanFinding{{
		Fingerprint: "legacy-open-fp-001",
		Scanner:     "trivy",
		Category:    model.FindingCategorySCA,
		RuleID:      "CVE-2024-99999",
		Title:       "48h old open vulnerability",
		Severity:    "high",
		Service:     "orders-api",
	}}, true); err != nil {
		t.Fatalf("RecordScanRun 48h old: %v", err)
	}

	narrowReqBody, _ := json.Marshal(model.QueryRequest{
		Query:   `findings | where repo == "acme/legacy" and status == "open" and runtime_exposed == true`,
		StartNS: time.Now().UTC().Add(-15 * time.Minute).UnixNano(),
		EndNS:   time.Now().UTC().UnixNano(),
		Limit:   50,
	})
	qReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/query", bytes.NewReader(narrowReqBody))
	qReq.Header.Set("Authorization", "Bearer "+boot.AdminAPIKey)
	qReq.Header.Set("Content-Type", "application/json")
	qResp, err := http.DefaultClient.Do(qReq)
	if err != nil || qResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/query narrow window failed: status=%v err=%v", qResp, err)
	}
	var narrowRes model.QueryResult
	_ = json.NewDecoder(qResp.Body).Decode(&narrowRes)
	qResp.Body.Close()
	if len(narrowRes.Rows) != 1 {
		t.Fatalf("expected 48h-old open finding to appear in Last-15m Explorer posture query with runtime_exposed==true, got %d rows", len(narrowRes.Rows))
	}

	// 10. Regression: Multipart form-data upload (`curl -F file=@... -F repo=...`)
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("repo", "acme/multipart-svc")
	_ = mw.WriteField("branch", "main")
	_ = mw.WriteField("service", "orders-api")
	fw, _ := mw.CreateFormFile("file", "semgrep.json")
	_, _ = fw.Write([]byte(`{"version":"1.104.0","results":[{"check_id":"js.eval","path":"index.js","start":{"line":3},"end":{"line":3},"extra":{"message":"eval used","severity":"ERROR","fingerprint":"requires login","metadata":{}}}]}`))
	_ = mw.Close()

	mpReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/ingest/scan", &mpBuf)
	mpReq.Header.Set("Authorization", "Bearer "+boot.IngestAPIKey)
	mpReq.Header.Set("Content-Type", mw.FormDataContentType())
	mpResp, err := http.DefaultClient.Do(mpReq)
	if err != nil || mpResp.StatusCode != http.StatusOK {
		t.Fatalf("multipart scan upload failed: status=%v err=%v", mpResp, err)
	}
	mpResp.Body.Close()
	mpFindings, err := adminCli.ListFindings(ctx, model.FindingFilter{Repo: "acme/multipart-svc", Status: "open"})
	if err != nil || len(mpFindings) != 1 || !mpFindings[0].RuntimeExposed {
		t.Fatalf("expected 1 runtime-exposed finding from multipart upload, got %+v (err=%v)", mpFindings, err)
	}
}

func TestConcurrentLargeTrivyContainerScanStress(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(t.TempDir(), "stress-data")
	cfg.SingleOrg = true

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	if err := coord.Start(ctx); err != nil {
		t.Fatalf("coord.Start: %v", err)
	}
	t.Cleanup(func() { _ = coord.Close() })

	// Build a large Trivy container report with 1,500 OS package CVEs (~1.2 MiB each) across 4 concurrent workers
	const workers = 4
	const vulnsPerReport = 1500
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for w := 0; w < workers; w++ {
		workerID := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			var sb bytes.Buffer
			fmt.Fprintf(&sb, `{"SchemaVersion":2,"ArtifactName":"123456.dkr.ecr.eu-west-1.amazonaws.com/svc-%d@sha256:abcdef%d","ArtifactType":"container_image","Results":[{"Target":"debian 12","Class":"os-pkgs","Vulnerabilities":[`, workerID, workerID)
			for i := 0; i < vulnsPerReport; i++ {
				if i > 0 {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, `{"VulnerabilityID":"CVE-2025-%05d","PkgName":"libpkg-%d","InstalledVersion":"1.0.%d","FixedVersion":"1.1.%d","Severity":"HIGH","Title":"Synthetic stress CVE %d","Description":"%s"}`,
					i+1, i%200, i%10, i%10, i+1, "Detailed advisory payload padding for realistic multi-megabyte container CVE scan stress testing in SQLite WAL.")
			}
			sb.WriteString(`]}]}`)

			res, err := coord.IngestScan(ctx, "default", model.ScanIngestMetadata{
				Repo:    "acme/platform",
				Branch:  "main",
				Service: fmt.Sprintf("svc-%d", workerID),
			}, sb.Bytes())
			if err != nil {
				errCh <- err
				return
			}
			if len(res.Findings) != vulnsPerReport {
				errCh <- fmt.Errorf("worker %d: got %d findings, want %d", workerID, len(res.Findings), vulnsPerReport)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent scan stress error: %v", err)
	}

	// Verify summary accurately aggregates all 6,000 open findings (exceeding the old 5,000-row cap!)
	if err := coord.IngestSpans(ctx, "default", []model.SpanRecord{
		{Timestamp: time.Now().UnixNano(), TraceID: "0102030405060708090a0b0c0d0e0f10", SpanID: "0102030405060708", Service: "svc-0", Operation: "GET /health", StatusCode: "OK"},
		{Timestamp: time.Now().UnixNano(), TraceID: "0102030405060708090a0b0c0d0e0f11", SpanID: "0102030405060709", Service: "svc-3", Operation: "GET /health", StatusCode: "OK"},
	}); err != nil {
		t.Fatalf("IngestSpans: %v", err)
	}

	srv := httptest.NewServer(api.NewServer(coord, cfg).Handler())
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/scans/summary", nil)
	req.Header.Set("Authorization", "Bearer "+coord.BootstrapResult().AdminAPIKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/scans/summary: status=%v err=%v", resp, err)
	}
	var sum model.ScanSummary
	_ = json.NewDecoder(resp.Body).Decode(&sum)
	resp.Body.Close()
	if sum.OpenFindings != workers*vulnsPerReport {
		t.Fatalf("expected %d open findings, got %d", workers*vulnsPerReport, sum.OpenFindings)
	}
	if sum.RuntimeExposedCount != 2*vulnsPerReport {
		t.Fatalf("expected %d runtime_exposed_count across svc-0 and svc-3 without 5000-row cap, got %d", 2*vulnsPerReport, sum.RuntimeExposedCount)
	}
}

func TestScanCrossTargetRepoDedupAndBranchPaginationAPI(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(t.TempDir(), "data")
	cfg.SingleOrg = true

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
	ingestCli := sdk.New(srv.URL, boot.IngestAPIKey)

	trivyMisconfig := []byte(`{
		"SchemaVersion": 2,
		"ArtifactName": ".",
		"ArtifactType": "filesystem",
		"Results": [{
			"Target": "deploy/docker/Dockerfile",
			"Class": "config",
			"Type": "dockerfile",
			"Misconfigurations": [{
				"ID": "DS002",
				"Title": "Image user should not be 'root'",
				"Description": "Specify at least 1 USER command in Dockerfile",
				"Severity": "HIGH",
				"Status": "FAIL",
				"CauseMetadata": { "StartLine": 1, "EndLine": 1 }
			}]
		}]
	}`)

	if _, err := ingestCli.UploadScan(ctx, model.ScanIngestMetadata{
		Repo:   "acme/repo",
		Branch: "main",
		Target: "fs",
	}, trivyMisconfig); err != nil {
		t.Fatalf("UploadScan target=fs: %v", err)
	}
	if _, err := ingestCli.UploadScan(ctx, model.ScanIngestMetadata{
		Repo:   "acme/repo",
		Branch: "main",
		Target: "deploy-config",
	}, trivyMisconfig); err != nil {
		t.Fatalf("UploadScan target=deploy-config: %v", err)
	}

	// Same repo finding on a secondary feature branch must stay isolated from default-branch posture.
	if _, err := ingestCli.UploadScan(ctx, model.ScanIngestMetadata{
		Repo:   "acme/repo",
		Branch: "feat/other",
		Target: "fs",
	}, trivyMisconfig); err != nil {
		t.Fatalf("UploadScan branch=feat/other: %v", err)
	}

	getJSON := func(path string, dst any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+boot.AdminAPIKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d", path, resp.StatusCode)
		}
		if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
	}

	var defSum model.ScanSummary
	getJSON("/api/v1/scans/summary", &defSum)
	if defSum.BranchScope != "default" || defSum.OpenFindings != 1 {
		t.Fatalf("expected branch_scope=default & open_findings=1 after cross-target dedup, got %+v", defSum)
	}
	if defSum.DefaultBranches["acme/repo"] != "main" {
		t.Fatalf("expected default branch main for acme/repo, got %+v", defSum.DefaultBranches)
	}
	if len(defSum.Branches) != 2 {
		t.Fatalf("expected 2 branches listed, got %+v", defSum.Branches)
	}

	var allSum model.ScanSummary
	getJSON("/api/v1/scans/summary?branch=all", &allSum)
	if allSum.BranchScope != "all" || allSum.OpenFindings != 2 {
		t.Fatalf("expected branch_scope=all & open_findings=2 across main+feat/other, got %+v", allSum)
	}

	var page0, page1 struct {
		Findings []model.ScanFinding `json:"findings"`
		Total    int                 `json:"total"`
	}
	getJSON("/api/v1/scans/findings?branch=all&limit=1&offset=0", &page0)
	getJSON("/api/v1/scans/findings?branch=all&limit=1&offset=1", &page1)
	if page0.Total != 2 || page1.Total != 2 {
		t.Fatalf("expected total=2 on paginated responses, got page0=%d page1=%d", page0.Total, page1.Total)
	}
	if len(page0.Findings) != 1 || len(page1.Findings) != 1 || page0.Findings[0].ID == page1.Findings[0].ID {
		t.Fatalf("expected distinct single-item pages, got %+v and %+v", page0.Findings, page1.Findings)
	}
}
