package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/tenant"
)

func TestLoginRateLimitPerAccountAndPerIPAndXFFSafety(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.SingleOrg = true
	coord, srv, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	tenID := coord.BootstrapResult().Tenant.ID
	_, err := coord.Tenants().CreateUser(ctx, tenID, "victim@acme.io", "StrongPass123!", model.RoleAdmin)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// 1. Spoofing X-Forwarded-For MUST NOT bypass per-(tenant, email) or per-IP rate limiting when no trusted proxy is configured.
	gotAccount429 := false
	for i := 0; i < 15; i++ {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/login", strings.NewReader(`{"email":"victim@acme.io","password":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "198.51.100."+string(rune('1'+i%9)))
		resp, _ := http.DefaultClient.Do(req)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			if resp.Header.Get("Retry-After") == "" {
				t.Fatalf("expected Retry-After header on 429 login response")
			}
			gotAccount429 = true
			break
		}
	}
	if !gotAccount429 {
		t.Fatalf("expected 429 rate limit on repeated per-(tenant,email) login attempts")
	}

	// 2. Per-IP limit across distinct emails still triggers 429 from same peer IP even with spoofed X-Forwarded-For.
	gotIP429 := false
	for i := 0; i < 25; i++ {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/login", strings.NewReader(`{"email":"user`+string(rune('a'+i%20))+`@acme.io","password":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "203.0.113."+string(rune('1'+i%9)))
		resp, _ := http.DefaultClient.Do(req)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			if resp.Header.Get("Retry-After") == "" {
				t.Fatalf("expected Retry-After header on 429 IP rate limit")
			}
			gotIP429 = true
			break
		}
	}
	if !gotIP429 {
		t.Fatalf("expected 429 per-IP rate limit across distinct emails when XFF is untrusted")
	}

	// 3. When 127.0.0.1/32 IS explicitly trusted, distinct X-Forwarded-For client IPs have independent buckets.
	if err := srv.SetTrustedProxies([]string{"127.0.0.1/32", "::1/128"}); err != nil {
		t.Fatalf("SetTrustedProxies: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/login", strings.NewReader(`{"email":"other@acme.io","password":"wrong"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.250")
	resp, _ := http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		t.Fatalf("expected trusted-proxy client IP 203.0.113.250 to have fresh bucket, got 429")
	}
}

func TestMultiTenantPrometheusAndSettingsIsolationAndRollback(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.MetricsToken = "prom-secret-123"
	cfg.S3Endpoint = "https://r2.example.com"
	cfg.S3Bucket = "platform-bucket"
	cfg.S3Prefix = "prod/"
	cfg.S3Region = "auto"
	cfg.S3AccessKey = "AKPLATFORM"
	cfg.S3SecretKey = "SKPLATFORM"
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	tenA, _ := coord.Tenants().CreateTenant(ctx, "alpha-org", "Alpha")
	tenB, _ := coord.Tenants().CreateTenant(ctx, "beta-org", "Beta")
	admA, _, _ := coord.Tenants().CreateAPIKey(ctx, tenA.ID, "a-adm", tenant.ScopeAdmin)
	_, _ = coord.Tenants().CreateUser(ctx, tenA.ID, "viewer@alpha.io", "ViewerPass123!", model.RoleViewer)
	_, _ = coord.Tenants().CreateUser(ctx, tenA.ID, "op@alpha.io", "OperPass123!", model.RoleOperator)

	login := func(slug, email, pw string) string {
		r, b := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
			"tenant_slug": slug,
			"email":       email,
			"password":    pw,
		})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", email, r.StatusCode, b)
		}
		var out struct{ Token string `json:"token"` }
		_ = json.Unmarshal(b, &out)
		return out.Token
	}
	viewerTok := login("alpha-org", "viewer@alpha.io", "ViewerPass123!")
	opTok := login("alpha-org", "op@alpha.io", "OperPass123!")

	// 1. Non-default tenant admin on /api/v1/prometheus/metrics MUST ONLY see alpha-org, never beta-org or siembox_tenants_total!
	rProm, bProm := doJSON(t, http.MethodGet, ts.URL+"/api/v1/prometheus/metrics", admA, nil)
	if rProm.StatusCode != http.StatusOK {
		t.Fatalf("tenant admin /prometheus/metrics status=%d", rProm.StatusCode)
	}
	promText := string(bProm)
	if !strings.Contains(promText, `tenant="alpha-org"`) {
		t.Fatalf("expected alpha-org metrics, got:\n%s", promText)
	}
	if strings.Contains(promText, `tenant="beta-org"`) || strings.Contains(promText, "siembox_tenants_total") {
		t.Fatalf("ISOLATION LEAK: non-platform admin saw beta-org or global tenant count:\n%s", promText)
	}
	_ = tenB

	// 2. MetricsToken still sees both tenants and siembox_tenants_total.
	rPlat, bPlat := doJSON(t, http.MethodGet, ts.URL+"/api/v1/prometheus/metrics", cfg.MetricsToken, nil)
	if rPlat.StatusCode != http.StatusOK || !strings.Contains(string(bPlat), `tenant="beta-org"`) || !strings.Contains(string(bPlat), "siembox_tenants_total") {
		t.Fatalf("platform metrics token expected all tenants, got status=%d body=%s", rPlat.StatusCode, bPlat)
	}

	// 3. GET /api/v1/settings omits instance_settings for non-admin principals (viewer/operator), exposes redacted for admin.
	for name, tok := range map[string]string{"viewer": viewerTok, "operator": opTok} {
		rSet, bSet := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings", tok, nil)
		if rSet.StatusCode != http.StatusOK {
			t.Fatalf("%s GET /settings status=%d", name, rSet.StatusCode)
		}
		var out map[string]any
		_ = json.Unmarshal(bSet, &out)
		if _, exists := out["instance_settings"]; exists {
			t.Fatalf("ISOLATION LEAK: %s received instance_settings: %s", name, bSet)
		}
	}
	rAdmSet, bAdmSet := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings", admA, nil)
	if rAdmSet.StatusCode != http.StatusOK || !strings.Contains(string(bAdmSet), `"instance_settings"`) || strings.Contains(string(bAdmSet), "SKPLATFORM") {
		t.Fatalf("admin GET /settings expected redacted instance_settings, got %d %s", rAdmSet.StatusCode, bAdmSet)
	}

	// 4. Demo principal also omits instance_settings, and PATCH /settings rolls back instance_settings on SwitchStorageBackend failure.
	dir2 := t.TempDir()
	cfg2 := newTestConfig(dir2)
	cfg2.SingleOrg = true
	cfg2.DemoWorkspace = true
	cfg2.S3Bucket = "orig-bucket"
	coord2, _, ts2 := startTestServer(t, cfg2)
	defer func() {
		ts2.Close()
		_ = coord2.Close()
	}()
	rDemoSet, bDemoSet := doJSON(t, http.MethodGet, ts2.URL+"/api/v1/settings", "", nil)
	if rDemoSet.StatusCode != http.StatusOK || strings.Contains(string(bDemoSet), `"instance_settings"`) {
		t.Fatalf("demo GET /settings must omit instance_settings, got %d %s", rDemoSet.StatusCode, bDemoSet)
	}

	// Invalid S3 config (missing bucket/keys) triggers SwitchStorageBackend error -> SQLite instance_settings must roll back cleanly.
	rFailSwitch, _ := doJSON(t, http.MethodPatch, ts2.URL+"/api/v1/settings", coord2.BootstrapResult().AdminAPIKey, map[string]any{
		"storage_backend": "r2",
		"s3_endpoint":     "https://r2.example.com",
		"s3_bucket":       "",
	})
	if rFailSwitch.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid storage switch, got %d", rFailSwitch.StatusCode)
	}
	if _, err := coord2.Meta().GetInstanceSettings(ctx); err == nil {
		t.Fatalf("expected failed storage switchover to roll back newly inserted instance_settings row")
	}
}

func TestSecurityHeadersTokenRestrictionDemoBypassReadyzAndMiscAuthz(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.SingleOrg = true
	cfg.DemoWorkspace = true
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	boot := coord.BootstrapResult()
	tenID := boot.Tenant.ID

	// 1. Security headers on API, 404, and SPA responses.
	for _, path := range []string{"/api/v1/auth/status", "/api/v1/does-not-exist", "/"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		for _, hdr := range []string{
			"X-Content-Type-Options",
			"X-Frame-Options",
			"Referrer-Policy",
			"Permissions-Policy",
			"Content-Security-Policy",
		} {
			if resp.Header.Get(hdr) == "" {
				t.Fatalf("missing security header %s on %s", hdr, path)
			}
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Frame-Options") != "DENY" {
			t.Fatalf("unexpected header values on %s: nosniff=%q frame=%q", path, resp.Header.Get("X-Content-Type-Options"), resp.Header.Get("X-Frame-Options"))
		}
	}

	// 2. ?token= query auth MUST be rejected on non-tail endpoints (even with valid AdminAPIKey), and X-Siembox-Demo: 1 MUST NOT bypass /prometheus/metrics.
	rQryProm, _ := http.Get(ts.URL + "/api/v1/prometheus/metrics?token=" + boot.AdminAPIKey)
	_ = rQryProm.Body.Close()
	if rQryProm.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when ?token= passed to /prometheus/metrics, got %d", rQryProm.StatusCode)
	}
	reqDemoBypass, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/prometheus/metrics", nil)
	reqDemoBypass.Header.Set("X-Siembox-Demo", "1")
	rDemoBypass, _ := http.DefaultClient.Do(reqDemoBypass)
	_ = rDemoBypass.Body.Close()
	if rDemoBypass.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for X-Siembox-Demo: 1 on /prometheus/metrics, got %d", rDemoBypass.StatusCode)
	}

	// 3. /readyz checks SQLite connectivity.
	rReady, bReady := doJSON(t, http.MethodGet, ts.URL+"/readyz", "", nil)
	if rReady.StatusCode != http.StatusOK || !strings.Contains(string(bReady), "ready") {
		t.Fatalf("/readyz expected 200 ready, got %d %s", rReady.StatusCode, bReady)
	}

	// 4. POST /api/v1/siem/replay requires CanOperate() and enforces 1,000 event cap.
	_, _ = coord.Tenants().CreateUser(ctx, tenID, "analyst@acme.io", "AnalystPass123!", model.RoleAnalyst)
	_, _ = coord.Tenants().CreateUser(ctx, tenID, "oper@acme.io", "OperatorPass123!", model.RoleOperator)
	login := func(email, pw string) string {
		r, b := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{"email": email, "password": pw})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", email, r.StatusCode, b)
		}
		var out struct{ Token string `json:"token"` }
		_ = json.Unmarshal(b, &out)
		return out.Token
	}
	analystTok := login("analyst@acme.io", "AnalystPass123!")
	operTok := login("oper@acme.io", "OperatorPass123!")

	rRepAnalyst, _ := doJSON(t, http.MethodPost, ts.URL+"/api/v1/siem/replay", analystTok, map[string]any{"yaml_body": "title: x"})
	if rRepAnalyst.StatusCode != http.StatusForbidden {
		t.Fatalf("analyst on POST /siem/replay expected 403, got %d", rRepAnalyst.StatusCode)
	}
	tooManyLogs := make([]model.LogRecord, 1001)
	rRepCap, _ := doJSON(t, http.MethodPost, ts.URL+"/api/v1/siem/replay", operTok, map[string]any{
		"yaml_body": "title: t\nid: r1\nlevel: low\nlogsource:\n  product: linux\ndetection:\n  sel:\n    body|contains: foo\n  condition: sel\n",
		"logs":      tooManyLogs,
	})
	if rRepCap.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /siem/replay >1000 events expected 400, got %d", rRepCap.StatusCode)
	}

	// 5. Case comment Author derives strictly from p.Email (ignoring spoofed body.author) and records audit log.
	rCase, bCase := doJSON(t, http.MethodPost, ts.URL+"/api/v1/siem/cases", analystTok, map[string]any{
		"title":    "Test Case",
		"severity": "high",
	})
	if rCase.StatusCode != http.StatusCreated {
		t.Fatalf("create case: %d %s", rCase.StatusCode, bCase)
	}
	var caseOut struct {
		Case model.Case `json:"case"`
	}
	_ = json.Unmarshal(bCase, &caseOut)

	rCmt, bCmt := doJSON(t, http.MethodPost, ts.URL+"/api/v1/siem/cases/"+caseOut.Case.ID+"/comments", analystTok, map[string]any{
		"author": "spoofed-owner@evil.io",
		"body":   "Investigating now",
	})
	if rCmt.StatusCode != http.StatusCreated {
		t.Fatalf("add case comment: %d %s", rCmt.StatusCode, bCmt)
	}
	var cmtOut struct {
		Comment model.CaseComment `json:"comment"`
	}
	_ = json.Unmarshal(bCmt, &cmtOut)
	if cmtOut.Comment.Author != "analyst@acme.io" {
		t.Fatalf("expected comment author strictly from principal email 'analyst@acme.io', got %q", cmtOut.Comment.Author)
	}
	cmtAudits, _ := coord.Meta().ListAuditLogs(ctx, tenID, model.AuditFilter{Action: "case.comment", Limit: 5})
	if len(cmtAudits) == 0 {
		t.Fatalf("expected case.comment audit log entry")
	}

	// 6. POST /api/v1/command/stories/{id}/promote rejects malformed JSON with 400.
	reqBadProm, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/command/stories/st-1/promote", strings.NewReader("{bad-json"))
	reqBadProm.Header.Set("Content-Type", "application/json")
	reqBadProm.Header.Set("Authorization", "Bearer "+analystTok)
	rBadProm, _ := http.DefaultClient.Do(reqBadProm)
	_ = rBadProm.Body.Close()
	if rBadProm.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed JSON on story promote expected 400, got %d", rBadProm.StatusCode)
	}

	// 7. GET /api/v1/metrics/series does NOT fabricate p50/p95/p99 when no quantile buckets exist.
	_ = coord.IngestMetrics(ctx, tenID, []model.MetricPoint{{
		TenantID: tenID,
		Name:     "http.latency",
		Kind:     "gauge",
		Service:  "api",
		Value:    120.0,
	}})
	rMet, bMet := doJSON(t, http.MethodGet, ts.URL+"/api/v1/metrics/series?name=http.latency", boot.AdminAPIKey, nil)
	if rMet.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics/series: %d %s", rMet.StatusCode, bMet)
	}
	bodyStr := string(bMet)
	if strings.Contains(bodyStr, `"p50"`) || strings.Contains(bodyStr, `"p95"`) || strings.Contains(bodyStr, `"p99"`) {
		t.Fatalf("expected metrics/series to omit fabricated quantiles, got: %s", bodyStr)
	}

	// Also ensure non-demo authMiddleware rejects ?token= on /api/v1/overview.
	dir3 := t.TempDir()
	cfg3 := newTestConfig(dir3)
	cfg3.DemoWorkspace = false
	coord3, _, ts3 := startTestServer(t, cfg3)
	defer func() {
		ts3.Close()
		_ = coord3.Close()
	}()
	ten3, _ := coord3.Tenants().CreateTenant(ctx, "tok-org", "Tok Org")
	adm3, _, _ := coord3.Tenants().CreateAPIKey(ctx, ten3.ID, "adm3", tenant.ScopeAdmin)
	rOvQry, err := http.Get(ts3.URL + "/api/v1/overview?token=" + adm3)
	if err != nil {
		t.Fatalf("GET /overview?token=: %v", err)
	}
	_, _ = io.ReadAll(rOvQry.Body)
	_ = rOvQry.Body.Close()
	if rOvQry.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when ?token= used on /api/v1/overview, got %d", rOvQry.StatusCode)
	}
}
