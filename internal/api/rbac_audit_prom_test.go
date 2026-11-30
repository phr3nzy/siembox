package api_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/crypto"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siem"
	"github.com/phr3nzy/siembox/internal/tenant"
	_ "modernc.org/sqlite"
)

func TestRBACPrivilegeBoundaryAndSiQLAuditGate(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.SingleOrg = true
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	boot := coord.BootstrapResult()
	tenID := boot.Tenant.ID

	// Before any human owner exists, bootstrap ScopeAdmin holds BootstrapOwner privilege and can create the first owner.
	resp, body := doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/users", boot.AdminAPIKey, map[string]string{
		"email":    "owner@acme.io",
		"password": "OwnerPassword123!",
		"role":     model.RoleOwner,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("bootstrap admin key creating first owner: status=%d body=%s", resp.StatusCode, body)
	}
	var ownerCreated struct {
		User model.User `json:"user"`
	}
	_ = json.Unmarshal(body, &ownerCreated)

	// Once an owner exists, ScopeAdmin API key automatically loses BootstrapOwner and cannot create another owner or mint ScopeAdmin!
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/users", boot.AdminAPIKey, map[string]string{
		"email":    "rogue-owner@acme.io",
		"password": "Password123!",
		"role":     model.RoleOwner,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for ScopeAdmin key creating second owner once owner exists, got %d", resp.StatusCode)
	}

	// Helper to login and obtain session token.
	loginUser := func(email, pw string) string {
		t.Helper()
		r, b := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
			"email":    email,
			"password": pw,
		})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: status=%d body=%s", email, r.StatusCode, b)
		}
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(b, &out)
		return out.Token
	}

	ownerTok := loginUser("owner@acme.io", "OwnerPassword123!")

	// Owner creates users across all remaining 4 RBAC roles.
	createRoleUser := func(email, role string) (string, string) {
		t.Helper()
		r, b := doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/users", ownerTok, map[string]string{
			"email":    email,
			"password": "RolePassword123!",
			"role":     role,
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("owner creating %s: status=%d body=%s", role, r.StatusCode, b)
		}
		var out struct {
			User model.User `json:"user"`
		}
		_ = json.Unmarshal(b, &out)
		return out.User.ID, loginUser(email, "RolePassword123!")
	}

	_, adminTok := createRoleUser("admin@acme.io", model.RoleAdmin)
	_, operatorTok := createRoleUser("operator@acme.io", model.RoleOperator)
	analystID, analystTok := createRoleUser("analyst@acme.io", model.RoleAnalyst)
	viewerID, viewerTok := createRoleUser("viewer@acme.io", model.RoleViewer)

	queryKey, _, err := coord.Tenants().CreateAPIKey(ctx, tenID, "qry-only", tenant.ScopeQuery)
	if err != nil {
		t.Fatalf("CreateAPIKey query: %v", err)
	}
	agentKey, _, err := coord.Tenants().CreateAPIKey(ctx, tenID, "agt-only", tenant.ScopeAgent)
	if err != nil {
		t.Fatalf("CreateAPIKey agent: %v", err)
	}

	// 1. Admin privilege-escalation boundaries (Review Focus #3):
	// Admin MUST get 403 creating owner, creating admin, editing owner, promoting viewer->owner, deleting owner, or minting ScopeAdmin key!
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/users", adminTok, map[string]string{
		"email": "esc-owner@acme.io", "password": "Password123!", "role": model.RoleOwner,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin creating owner must be 403, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodPatch, ts.URL+"/api/v1/admin/users/"+ownerCreated.User.ID, adminTok, map[string]any{
		"role": model.RoleViewer,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin editing owner must be 403, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodPatch, ts.URL+"/api/v1/admin/users/"+viewerID, adminTok, map[string]any{
		"role": model.RoleOwner,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin promoting viewer to owner must be 403, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/admin/users/"+ownerCreated.User.ID, adminTok, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin deleting owner must be 403, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/keys", adminTok, map[string]string{
		"name": "escalated-admin-key", "scope": string(model.ScopeAdmin),
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin minting ScopeAdmin key must be 403, got %d", resp.StatusCode)
	}

	// Admin CAN mint ScopeQuery / ScopeIngest keys and edit lower roles (viewer -> analyst).
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/keys", adminTok, map[string]string{
		"name": "valid-query-key", "scope": string(model.ScopeQuery),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("admin minting ScopeQuery key must succeed (201), got %d", resp.StatusCode)
	}

	// Owner cannot delete or demote themselves when they are the last active owner!
	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/admin/users/"+ownerCreated.User.ID, ownerTok, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("deleting last active owner must return 409, got %d", resp.StatusCode)
	}

	// 2. SiQL `audit` source & `/api/v1/admin/audit` authorization gate (Review Focus #3):
	// viewer, operator, and ScopeQuery MUST get 403 on SiQL `audit` and REST `/admin/audit`!
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"viewer", viewerTok},
		{"operator", operatorTok},
		{"ScopeQuery", queryKey},
	} {
		r1, b1 := doJSON(t, http.MethodPost, ts.URL+"/api/v1/query", tc.token, map[string]string{
			"query": "audit | limit 10",
		})
		if r1.StatusCode != http.StatusForbidden {
			t.Fatalf("%s on SiQL audit expected 403, got %d body=%s", tc.name, r1.StatusCode, b1)
		}
		r2, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/audit", tc.token, nil)
		if r2.StatusCode != http.StatusForbidden {
			t.Fatalf("%s on GET /admin/audit expected 403, got %d", tc.name, r2.StatusCode)
		}
	}

	// owner, admin, and analyst MUST succeed on SiQL `audit` and `/admin/audit` + `/admin/audit/verify`!
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"owner", ownerTok},
		{"admin", adminTok},
		{"analyst", analystTok},
	} {
		r1, b1 := doJSON(t, http.MethodPost, ts.URL+"/api/v1/query", tc.token, map[string]string{
			"query": `audit | where action == "user.create" | sort by seq desc | limit 10`,
		})
		if r1.StatusCode != http.StatusOK {
			t.Fatalf("%s on SiQL audit expected 200, got %d body=%s", tc.name, r1.StatusCode, b1)
		}
		var qRes model.QueryResult
		if err := json.Unmarshal(b1, &qRes); err != nil || len(qRes.Rows) == 0 {
			t.Fatalf("%s SiQL audit returned empty/invalid rows: %s (%v)", tc.name, b1, err)
		}
		r2, b2 := doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/audit/verify", tc.token, nil)
		if r2.StatusCode != http.StatusOK {
			t.Fatalf("%s on /admin/audit/verify expected 200, got %d body=%s", tc.name, r2.StatusCode, b2)
		}
		var vRes model.AuditVerifyResult
		if err := json.Unmarshal(b2, &vRes); err != nil || !vRes.Valid || vRes.CheckedEntries == 0 {
			t.Fatalf("%s audit verify invalid: %s (%v)", tc.name, b2, err)
		}
	}

	// 3. Role capability boundaries (operator vs analyst vs viewer):
	// Operator CAN manage asset mappings, CANNOT triage cases/signals.
	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/command/mappings", operatorTok, map[string]string{
		"match_kind":        model.MappingKindWAFHost,
		"pattern":           "api.example.com",
		"target_asset_type": model.AssetTypeService,
		"target_asset_id":   "checkout-api",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("operator creating asset mapping expected 201, got %d body=%s", resp.StatusCode, body)
	}
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/siem/cases", operatorTok, map[string]string{
		"title": "should fail", "severity": "high",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("operator creating case expected 403, got %d", resp.StatusCode)
	}

	// Analyst CAN create cases, CANNOT manage asset mappings or admin keys.
	resp, body = doJSON(t, http.MethodPost, ts.URL+"/api/v1/siem/cases", analystTok, map[string]string{
		"title": "Suspicious egress triage", "severity": "high",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("analyst creating case expected 201, got %d body=%s", resp.StatusCode, body)
	}
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/command/mappings", analystTok, map[string]string{
		"match_kind": model.MappingKindWAFHost, "pattern": "x.example.com", "target_asset_type": "service", "target_asset_id": "checkout-api",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("analyst creating mapping expected 403, got %d", resp.StatusCode)
	}

	// 4. ScopeAgent (`sbx_agt_`) strictly rejected with 403 on `/api/v1/*`, `/v1/*`, `/api/v1/auth/login`!
	for _, check := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/overview", nil},
		{http.MethodPost, "/api/v1/query", map[string]string{"query": "logs | limit 1"}},
		{http.MethodGet, "/api/v1/auth/status", nil},
		{http.MethodPost, "/v1/logs", map[string]any{"resourceLogs": []any{}}},
	} {
		r, b := doJSON(t, check.method, ts.URL+check.path, agentKey, check.body)
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("ScopeAgent on %s %s expected 403, got %d body=%s", check.method, check.path, r.StatusCode, b)
		}
	}
	rLoginAgt, bLoginAgt := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"api_key": agentKey,
	})
	if rLoginAgt.StatusCode != http.StatusForbidden {
		t.Fatalf("ScopeAgent on POST /api/v1/auth/login expected 403, got %d body=%s", rLoginAgt.StatusCode, bLoginAgt)
	}

	// 5. Disabling a user immediately invalidates their cached session (sessionEpoch bump)!
	// Warm session cache first.
	rWarm, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/auth/me", analystTok, nil)
	if rWarm.StatusCode != http.StatusOK {
		t.Fatalf("analyst /auth/me before disable expected 200, got %d", rWarm.StatusCode)
	}
	disabled := true
	rDis, _ := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/admin/users/"+analystID, adminTok, map[string]any{
		"disabled": disabled,
	})
	if rDis.StatusCode != http.StatusOK {
		t.Fatalf("admin disabling analyst expected 200, got %d", rDis.StatusCode)
	}
	rAfterDis, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/auth/me", analystTok, nil)
	if rAfterDis.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled analyst cached session must immediately return 401, got %d", rAfterDis.StatusCode)
	}
}

func TestMultiTenantLoginSlugAndEncryptedLegacyWebhooks(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.SingleOrg = false
	cfg.AllowPrivateWebhooks = true
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	tenA, err := coord.Tenants().CreateTenant(ctx, "alpha", "Alpha Corp")
	if err != nil {
		t.Fatalf("CreateTenant alpha: %v", err)
	}
	tenB, err := coord.Tenants().CreateTenant(ctx, "beta", "Beta Corp")
	if err != nil {
		t.Fatalf("CreateTenant beta: %v", err)
	}

	// Same email address across two distinct tenants under UNIQUE(tenant_id, email).
	if _, err := coord.Tenants().CreateUser(ctx, tenA.ID, "shared@acme.io", "AlphaPass123!", model.RoleOwner); err != nil {
		t.Fatalf("CreateUser alpha: %v", err)
	}
	if _, err := coord.Tenants().CreateUser(ctx, tenB.ID, "shared@acme.io", "BetaPass456!", model.RoleOwner); err != nil {
		t.Fatalf("CreateUser beta: %v", err)
	}

	// 1. Multi-tenant login without tenant_slug MUST fail cleanly with identical 400 for existing & nonexistent email.
	rMissing1, bMissing1 := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"email":    "shared@acme.io",
		"password": "AlphaPass123!",
	})
	rMissing2, bMissing2 := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"email":    "does-not-exist@acme.io",
		"password": "WrongPassword!",
	})
	if rMissing1.StatusCode != http.StatusBadRequest || rMissing2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 without tenant_slug, got %d and %d", rMissing1.StatusCode, rMissing2.StatusCode)
	}
	if string(bMissing1) != string(bMissing2) {
		t.Fatalf("login without tenant_slug leaked email existence: %s vs %s", bMissing1, bMissing2)
	}

	// Wrong slug or wrong password returns identical 401 without leaking existence.
	rBadSlug, bBadSlug := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"tenant_slug": "nonexistent-org",
		"email":       "shared@acme.io",
		"password":    "AlphaPass123!",
	})
	rBadPass, bBadPass := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"tenant_slug": "alpha",
		"email":       "shared@acme.io",
		"password":    "WrongPass!",
	})
	if rBadSlug.StatusCode != http.StatusUnauthorized || rBadPass.StatusCode != http.StatusUnauthorized || string(bBadSlug) != string(bBadPass) {
		t.Fatalf("expected identical 401 responses, got (%d %s) vs (%d %s)", rBadSlug.StatusCode, bBadSlug, rBadPass.StatusCode, bBadPass)
	}

	// Correct tenant_slug routes to the exact tenant!
	rAlpha, bAlpha := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"tenant_slug": "alpha",
		"email":       "shared@acme.io",
		"password":    "AlphaPass123!",
	})
	if rAlpha.StatusCode != http.StatusOK {
		t.Fatalf("alpha login failed: %d %s", rAlpha.StatusCode, bAlpha)
	}
	var alphaLogin struct {
		Token     string           `json:"token"`
		Principal tenant.Principal `json:"principal"`
	}
	_ = json.Unmarshal(bAlpha, &alphaLogin)
	if alphaLogin.Principal.TenantID != tenA.ID {
		t.Fatalf("expected tenant %s, got %s", tenA.ID, alphaLogin.Principal.TenantID)
	}

	rBeta, bBeta := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"tenant_slug": "beta",
		"email":       "shared@acme.io",
		"password":    "BetaPass456!",
	})
	if rBeta.StatusCode != http.StatusOK {
		t.Fatalf("beta login failed: %d %s", rBeta.StatusCode, bBeta)
	}
	var betaLogin struct {
		Principal tenant.Principal `json:"principal"`
	}
	_ = json.Unmarshal(bBeta, &betaLogin)
	if betaLogin.Principal.TenantID != tenB.ID {
		t.Fatalf("expected tenant %s, got %s", tenB.ID, betaLogin.Principal.TenantID)
	}

	// 2. Legacy pre-v2.0.0 plaintext alert_webhooks row: must dispatch cleanly AND upgrade to enc:v1:... on write!
	var gotSig string
	var gotBody []byte
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Siembox-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	legacySecret := "legacy-plaintext-hmac-secret"
	legacyURL := hookSrv.URL + "/legacy-hook"
	rawDB, err := sql.Open("sqlite", filepath.Join(dir, "meta.db"))
	if err != nil {
		t.Fatalf("open raw meta.db: %v", err)
	}
	defer rawDB.Close()

	if _, err := rawDB.Exec(`
		INSERT INTO alert_webhooks (id, tenant_id, name, provider, url, secret_enc, min_severity, events, enabled, created_at)
		VALUES ('wh-legacy', ?, 'Legacy Plaintext Hook', 'generic', ?, ?, 'high', '["attack_story"]', 1, ?)
	`, tenA.ID, legacyURL, legacySecret, time.Now().UTC().UnixNano()); err != nil {
		t.Fatalf("insert legacy plaintext webhook: %v", err)
	}

	// Trigger test delivery -> must decrypt/passthrough legacy plaintext, sign with legacySecret, AND upgrade row to enc:v1:...
	rTest, bTest := doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/webhooks/wh-legacy/test", alphaLogin.Token, nil)
	if rTest.StatusCode != http.StatusOK {
		t.Fatalf("test dispatch on legacy plaintext webhook failed: status=%d body=%s", rTest.StatusCode, bTest)
	}
	if !siem.VerifyWebhookSignature(legacySecret, gotBody, gotSig) {
		t.Fatalf("expected valid HMAC signature with legacy secret, got sig=%q", gotSig)
	}

	var storedURL, storedSecret string
	if err := rawDB.QueryRow(`SELECT url, secret_enc FROM alert_webhooks WHERE id = 'wh-legacy'`).Scan(&storedURL, &storedSecret); err != nil {
		t.Fatalf("select upgraded webhook: %v", err)
	}
	if !crypto.IsEncrypted(storedURL) || !crypto.IsEncrypted(storedSecret) {
		t.Fatalf("expected legacy webhook url & secret_enc upgraded to enc:v1:..., got url=%q secret=%q", storedURL, storedSecret)
	}

	// Newly created webhooks MUST also be stored encrypted at rest.
	rNewWH, bNewWH := doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/webhooks", alphaLogin.Token, map[string]any{
		"name":     "Encrypted Hook",
		"provider": "generic",
		"url":      hookSrv.URL + "/encrypted-hook",
		"secret":   "fresh-secret-001",
	})
	if rNewWH.StatusCode != http.StatusCreated {
		t.Fatalf("create encrypted webhook: %d %s", rNewWH.StatusCode, bNewWH)
	}
	var createdWH struct {
		Webhook model.AlertWebhook `json:"webhook"`
	}
	_ = json.Unmarshal(bNewWH, &createdWH)
	var newStoredURL, newStoredSec string
	if err := rawDB.QueryRow(`SELECT url, secret_enc FROM alert_webhooks WHERE id = ?`, createdWH.Webhook.ID).Scan(&newStoredURL, &newStoredSec); err != nil {
		t.Fatalf("select new webhook: %v", err)
	}
	if !crypto.IsEncrypted(newStoredURL) || !crypto.IsEncrypted(newStoredSec) {
		t.Fatalf("expected new webhook encrypted at rest, got url=%q secret=%q", newStoredURL, newStoredSec)
	}

	// 3. Per-tenant AllowIngest quota enforcement (lowering tenant quota below platform ceiling).
	if err := coord.Meta().UpdateTenantQuota(ctx, tenA.ID, 5000); err != nil {
		t.Fatalf("UpdateTenantQuota: %v", err)
	}
	if err := coord.Tenants().AllowIngest(tenA.ID, 1001, 4000); err != tenant.ErrQuotaExceeded {
		t.Fatalf("expected per-tenant lowered quota ErrQuotaExceeded, got %v", err)
	}
	if err := coord.Tenants().AllowIngest(tenB.ID, 1001, 4000); err != nil {
		t.Fatalf("expected tenant B quota unaffected, got %v", err)
	}
}

func TestPrometheusListenerDoesNotCollideWithMetricsSPA(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.MetricsToken = "prom-scrape-secret-token"
	coord, srv, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	ten, err := coord.Tenants().CreateTenant(ctx, "prom-org", "Prom Org")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	adminKey, _, _ := coord.Tenants().CreateAPIKey(ctx, ten.ID, "prom-admin", tenant.ScopeAdmin)
	queryKey, _, _ := coord.Tenants().CreateAPIKey(ctx, ten.ID, "prom-query", tenant.ScopeQuery)
	agentKey, _, _ := coord.Tenants().CreateAPIKey(ctx, ten.ID, "prom-agent", tenant.ScopeAgent)

	// 1. Main server GET /metrics MUST serve Console SPA text/html (zero collision!).
	spaResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics on main server: %v", err)
	}
	spaBody, _ := io.ReadAll(spaResp.Body)
	_ = spaResp.Body.Close()
	if spaResp.StatusCode != http.StatusOK || !strings.Contains(spaResp.Header.Get("Content-Type"), "text/html") || !strings.Contains(strings.ToLower(string(spaBody)), "<html") {
		t.Fatalf("main server /metrics collided with SPA: status=%d ct=%q", spaResp.StatusCode, spaResp.Header.Get("Content-Type"))
	}

	// 2. Dedicated Prometheus listener serves /metrics in Prometheus exposition format.
	promSrv := httptest.NewServer(srv.PrometheusHandler())
	defer promSrv.Close()

	promResp, err := http.Get(promSrv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics on dedicated Prometheus server: %v", err)
	}
	promBody, _ := io.ReadAll(promResp.Body)
	_ = promResp.Body.Close()
	if promResp.StatusCode != http.StatusOK || !strings.Contains(promResp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("dedicated /metrics unexpected status=%d ct=%q", promResp.StatusCode, promResp.Header.Get("Content-Type"))
	}
	text := string(promBody)
	for _, metricName := range []string{"siembox_up 1", "siembox_k2_dropped_total", "siembox_webhook_dropped_total", `siembox_tenant_storage_bytes{tenant="prom-org"}`} {
		if !strings.Contains(text, metricName) {
			t.Fatalf("expected Prometheus metric %q in output:\n%s", metricName, text)
		}
	}

	// 3. /api/v1/prometheus/metrics enforces auth (401 anon, 403 query/agent, 200 admin or SIEMBOX_METRICS_TOKEN).
	rAnon, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/prometheus/metrics", "", nil)
	if rAnon.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/v1/prometheus/metrics expected 401, got %d", rAnon.StatusCode)
	}
	rQry, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/prometheus/metrics", queryKey, nil)
	if rQry.StatusCode != http.StatusForbidden {
		t.Fatalf("ScopeQuery /api/v1/prometheus/metrics expected 403, got %d", rQry.StatusCode)
	}
	rAgt, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/prometheus/metrics", agentKey, nil)
	if rAgt.StatusCode != http.StatusForbidden {
		t.Fatalf("ScopeAgent /api/v1/prometheus/metrics expected 403, got %d", rAgt.StatusCode)
	}
	rAdm, bAdm := doJSON(t, http.MethodGet, ts.URL+"/api/v1/prometheus/metrics", adminKey, nil)
	if rAdm.StatusCode != http.StatusOK || !strings.Contains(string(bAdm), "siembox_up 1") {
		t.Fatalf("ScopeAdmin /api/v1/prometheus/metrics expected 200, got %d", rAdm.StatusCode)
	}
	rTok, bTok := doJSON(t, http.MethodGet, ts.URL+"/api/v1/prometheus/metrics", cfg.MetricsToken, nil)
	if rTok.StatusCode != http.StatusOK || !strings.Contains(string(bTok), "siembox_up 1") {
		t.Fatalf("MetricsToken /api/v1/prometheus/metrics expected 200, got %d", rTok.StatusCode)
	}
}

func TestRBACAdminKeyRevokeGuardAuditAPITamperAndConcurrentLastOwner(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.SingleOrg = true
	cfg.AdminEmail = "env-owner@acme.io"
	cfg.AdminPassword = "EnvOwnerPass123!"
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	tenID := coord.BootstrapResult().Tenant.ID

	// 1. SIEMBOX_ADMIN_EMAIL / SIEMBOX_ADMIN_PASSWORD auto-bootstrapped owner account can log in immediately.
	rEnvLogin, bEnvLogin := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"email":    "env-owner@acme.io",
		"password": "EnvOwnerPass123!",
	})
	if rEnvLogin.StatusCode != http.StatusOK {
		t.Fatalf("env-bootstrapped owner login failed: %d %s", rEnvLogin.StatusCode, bEnvLogin)
	}
	var envLogin struct {
		Token     string           `json:"token"`
		Principal tenant.Principal `json:"principal"`
	}
	_ = json.Unmarshal(bEnvLogin, &envLogin)
	if envLogin.Principal.Role != model.RoleOwner {
		t.Fatalf("expected env-bootstrapped user role=owner, got %q", envLogin.Principal.Role)
	}
	ownerTok := envLogin.Token

	// Create a second owner and an admin user.
	owner2, err := coord.Tenants().CreateUser(ctx, tenID, "owner2@acme.io", "Owner2Pass123!", model.RoleOwner)
	if err != nil {
		t.Fatalf("CreateUser owner2: %v", err)
	}
	_, err = coord.Tenants().CreateUser(ctx, tenID, "admin-sub@acme.io", "AdminSubPass123!", model.RoleAdmin)
	if err != nil {
		t.Fatalf("CreateUser admin-sub: %v", err)
	}
	rAdmL, bAdmL := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"email":    "admin-sub@acme.io",
		"password": "AdminSubPass123!",
	})
	if rAdmL.StatusCode != http.StatusOK {
		t.Fatalf("admin-sub login failed: %d %s", rAdmL.StatusCode, bAdmL)
	}
	var admLogin struct{ Token string `json:"token"` }
	_ = json.Unmarshal(bAdmL, &admLogin)
	adminTok := admLogin.Token

	// 2. Non-owner admin MUST get 403 attempting to revoke an owner-minted ScopeAdmin key!
	_, adminKeyRec, err := coord.Tenants().CreateAPIKey(ctx, tenID, "owner-admin-key", tenant.ScopeAdmin)
	if err != nil {
		t.Fatalf("CreateAPIKey admin: %v", err)
	}
	rRevDeny, _ := doJSON(t, http.MethodDelete, ts.URL+"/api/v1/admin/keys/"+adminKeyRec.ID, adminTok, nil)
	if rRevDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("admin revoking ScopeAdmin key expected 403, got %d", rRevDeny.StatusCode)
	}

	// 3. ScopeAgent key sent via Authorization header on POST /api/v1/auth/login MUST return 403!
	agtKey, _, err := coord.Tenants().CreateAPIKey(ctx, tenID, "hdr-agent", tenant.ScopeAgent)
	if err != nil {
		t.Fatalf("CreateAPIKey agent: %v", err)
	}
	rHdrLogin, bHdrLogin := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", agtKey, map[string]string{})
	if rHdrLogin.StatusCode != http.StatusForbidden {
		t.Fatalf("ScopeAgent Bearer header on POST /api/v1/auth/login expected 403, got %d body=%s", rHdrLogin.StatusCode, bHdrLogin)
	}

	// 4. Concurrent last-active-owner guard: racing deletion of both owners MUST leave exactly 1 active owner!
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = coord.Meta().DeleteUser(ctx, tenID, envLogin.Principal.UserID)
	}()
	go func() {
		defer wg.Done()
		_ = coord.Meta().DeleteUser(ctx, tenID, owner2.ID)
	}()
	wg.Wait()
	remainingOwners, err := coord.Meta().CountActiveOwners(ctx, tenID)
	if err != nil || remainingOwners != 1 {
		t.Fatalf("atomic last-active-owner guard failed: remaining active owners=%d err=%v", remainingOwners, err)
	}

	// Log in as whichever owner survived for API tamper verification.
	survivingTok := ownerTok
	rCheck, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/auth/me", survivingTok, nil)
	if rCheck.StatusCode != http.StatusOK {
		_, bL2 := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
			"email":    "owner2@acme.io",
			"password": "Owner2Pass123!",
		})
		var l2 struct{ Token string `json:"token"` }
		_ = json.Unmarshal(bL2, &l2)
		survivingTok = l2.Token
	}

	// 5. Direct SQLite tamper detection via GET /api/v1/admin/audit/verify!
	rawDB, err := sql.Open("sqlite", filepath.Join(dir, "meta.db"))
	if err != nil {
		t.Fatalf("open raw meta.db: %v", err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`UPDATE audit_logs SET action = 'tampered.action' WHERE tenant_id = ? AND seq = 1`, tenID); err != nil {
		t.Fatalf("tamper audit_logs seq=1: %v", err)
	}
	rVer, bVer := doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/audit/verify", survivingTok, nil)
	if rVer.StatusCode != http.StatusOK {
		t.Fatalf("GET /admin/audit/verify expected 200, got %d body=%s", rVer.StatusCode, bVer)
	}
	var verRes model.AuditVerifyResult
	if err := json.Unmarshal(bVer, &verRes); err != nil || verRes.Valid || verRes.BrokenAtSeq != 1 {
		t.Fatalf("expected /admin/audit/verify to detect tamper at seq=1, got %+v (%v)", verRes, err)
	}
}
