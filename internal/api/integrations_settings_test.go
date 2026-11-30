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
	"sync/atomic"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/crypto"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/integrations"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/tenant"
	_ "modernc.org/sqlite"
)

type apiRoundTripFunc func(*http.Request) (*http.Response, error)

func (f apiRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestIntegrationsDiscoveryAndDemoZeroNetworkPreview(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.DemoWorkspace = true
	cfg.SingleOrg = true
	coord, srv, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	boot := coord.BootstrapResult()

	// Wire a tripwire mock HTTP client so we can prove 0 outbound calls in demo mode AND real calls in non-demo mode.
	var outboundCalls atomic.Int64
	mockClient := &http.Client{
		Transport: apiRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			outboundCalls.Add(1)
			u := r.URL.String()
			switch {
			case strings.Contains(u, "api.github.com"):
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`[{"id":42,"full_name":"acme/commerce-mono","default_branch":"main","language":"TypeScript","html_url":"https://github.com/acme/commerce-mono","private":true}]`)),
				}, nil
			case strings.Contains(u, "api.cloudflare.com/client/v4/zones"):
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"success":true,"result":[{"id":"z1","name":"acme-shop.com","status":"active"}]}`)),
				}, nil
			case strings.Contains(u, "r2/buckets"):
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"success":true,"result":{"buckets":[{"name":"siembox-cold-r2","location":"weur"}]}}`)),
				}, nil
			case strings.Contains(u, "k2/streams"):
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"success":true,"result":[{"id":"k2-live-stream","name":"k2-live-stream"}]}`)),
				}, nil
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			}
		}),
	}
	srv.SetDiscoverer(integrations.NewDiscovererWithClient(mockClient, false))

	// --- Part 1: Demo workspace read-only showcase + zero-network synthetic preview ---
	// Demo GET /integrations, /settings, /admin/users, /admin/audit, /admin/audit/verify must all succeed!
	rDemoInts, bDemoInts := doJSON(t, http.MethodGet, ts.URL+"/api/v1/integrations", "", nil)
	if rDemoInts.StatusCode != http.StatusOK {
		t.Fatalf("demo GET /integrations expected 200, got %d body=%s", rDemoInts.StatusCode, bDemoInts)
	}
	var demoIntResp struct {
		Integrations []model.Integration `json:"integrations"`
	}
	if err := json.Unmarshal(bDemoInts, &demoIntResp); err != nil || len(demoIntResp.Integrations) < 3 {
		t.Fatalf("expected >=3 seeded demo integrations (GitHub/AWS/Cloudflare), got %+v err=%v", demoIntResp, err)
	}

	rDemoUsers, bDemoUsers := doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/users", "", nil)
	if rDemoUsers.StatusCode != http.StatusOK {
		t.Fatalf("demo GET /admin/users expected 200, got %d body=%s", rDemoUsers.StatusCode, bDemoUsers)
	}
	var demoUsersResp struct {
		Users []model.User `json:"users"`
	}
	if err := json.Unmarshal(bDemoUsers, &demoUsersResp); err != nil || len(demoUsersResp.Users) < 5 {
		t.Fatalf("expected 5 seeded demo RBAC users, got %d (%v)", len(demoUsersResp.Users), err)
	}

	rDemoAudit, bDemoAudit := doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/audit?actor_type=agent", "", nil)
	if rDemoAudit.StatusCode != http.StatusOK {
		t.Fatalf("demo GET /admin/audit expected 200, got %d body=%s", rDemoAudit.StatusCode, bDemoAudit)
	}
	var demoAuditResp struct {
		Entries []model.AuditLog `json:"entries"`
	}
	if err := json.Unmarshal(bDemoAudit, &demoAuditResp); err != nil || len(demoAuditResp.Entries) < 3 {
		t.Fatalf("expected >=3 seeded demo AI-agent audit logs, got %d (%v)", len(demoAuditResp.Entries), err)
	}

	rDemoVerify, bDemoVerify := doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/audit/verify", "", nil)
	if rDemoVerify.StatusCode != http.StatusOK {
		t.Fatalf("demo GET /admin/audit/verify expected 200, got %d", rDemoVerify.StatusCode)
	}
	var verifyResp model.AuditVerifyResult
	if err := json.Unmarshal(bDemoVerify, &verifyResp); err != nil || !verifyResp.Valid || verifyResp.CheckedEntries < 5 {
		t.Fatalf("expected valid demo audit hash chain, got %+v", verifyResp)
	}

	rDemoSettings, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/settings", "", nil)
	if rDemoSettings.StatusCode != http.StatusOK {
		t.Fatalf("demo GET /settings expected 200, got %d", rDemoSettings.StatusCode)
	}

	// Demo POST /integrations/{id}/discover MUST make ZERO outbound network calls and NOT mutate SQLite!
	demoID := demoIntResp.Integrations[0].ID
	beforeSyncTS := demoIntResp.Integrations[0].LastSyncTS
	rDemoDisc, bDemoDisc := doJSON(t, http.MethodPost, ts.URL+"/api/v1/integrations/"+demoID+"/discover", "", nil)
	if rDemoDisc.StatusCode != http.StatusOK {
		t.Fatalf("demo discover expected 200, got %d body=%s", rDemoDisc.StatusCode, bDemoDisc)
	}
	if outboundCalls.Load() != 0 {
		t.Fatalf("SECURITY BUG: demo discover made %d outbound network calls!", outboundCalls.Load())
	}
	var demoDiscOut struct {
		Discovery model.DiscoveryResult `json:"discovery"`
	}
	if err := json.Unmarshal(bDemoDisc, &demoDiscOut); err != nil || !demoDiscOut.Discovery.SyntheticPreview || len(demoDiscOut.Discovery.Resources) == 0 {
		t.Fatalf("expected synthetic_preview=true with demo resources, got %s", bDemoDisc)
	}
	storedAfter, _ := coord.Meta().GetIntegration(ctx, "demo", demoID)
	if storedAfter.LastSyncTS != beforeSyncTS {
		t.Fatalf("demo discover must not persist to SQLite (last_sync_ts changed %d -> %d)", beforeSyncTS, storedAfter.LastSyncTS)
	}

	// Demo writes, webhooks, and API keys MUST stay strictly 403-locked!
	for _, lock := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/v1/integrations", map[string]any{"provider": "github", "name": "evil"}},
		{http.MethodPatch, "/api/v1/integrations/" + demoID, map[string]any{"name": "mutated"}},
		{http.MethodDelete, "/api/v1/integrations/" + demoID, nil},
		{http.MethodPatch, "/api/v1/settings", map[string]any{"retention_logs_days": 7}},
		{http.MethodPost, "/api/v1/settings/cleanup", map[string]any{"dry_run": true}},
		{http.MethodGet, "/api/v1/admin/webhooks", nil},
		{http.MethodGet, "/api/v1/admin/keys", nil},
	} {
		r, _ := doJSON(t, lock.method, ts.URL+lock.path, "", lock.body)
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("demo %s %s expected 403 locked, got %d", lock.method, lock.path, r.StatusCode)
		}
	}

	// --- Part 2: Real tenant SSRF guard, AES-256-GCM encryption at rest, live discovery & K2 attachment ---
	// SSRF blocked on custom base_url!
	rSSRF, _ := doJSON(t, http.MethodPost, ts.URL+"/api/v1/integrations", boot.AdminAPIKey, map[string]any{
		"provider": "github",
		"name":     "SSRF GHE",
		"config":   map[string]any{"base_url": "http://169.254.169.254/latest"},
		"secrets":  map[string]string{"token": "ghp_secret123456789012345"},
	})
	if rSSRF.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF block for IMDS base_url, got %d", rSSRF.StatusCode)
	}

	// Create Cloudflare integration with API token + R2 S3 keys.
	rCF, bCF := doJSON(t, http.MethodPost, ts.URL+"/api/v1/integrations", boot.AdminAPIKey, map[string]any{
		"provider": "cloudflare",
		"name":     "Prod Cloudflare",
		"config":   map[string]any{"account_id": "cf-prod-01"},
		"secrets": map[string]string{
			"api_token":     "cf_super_secret_bearer_token",
			"r2_access_key": "r2_access_secret_001",
			"r2_secret_key": "r2_secret_key_002",
		},
	})
	if rCF.StatusCode != http.StatusCreated {
		t.Fatalf("create cloudflare integration: %d %s", rCF.StatusCode, bCF)
	}
	if strings.Contains(string(bCF), "cf_super_secret_bearer_token") || strings.Contains(string(bCF), "r2_secret_key_002") {
		t.Fatalf("SECURITY BUG: integration secret leaked in POST response: %s", bCF)
	}
	var cfCreated struct {
		Integration model.Integration `json:"integration"`
	}
	_ = json.Unmarshal(bCF, &cfCreated)
	if !cfCreated.Integration.HasSecret || !cfCreated.Integration.HasR2Keys {
		t.Fatalf("expected has_secret=true & has_r2_keys=true, got %+v", cfCreated.Integration)
	}

	// Verify secrets are AES-256-GCM encrypted in SQLite!
	rawDB, err := sql.Open("sqlite", filepath.Join(dir, "meta.db"))
	if err != nil {
		t.Fatalf("open raw meta.db: %v", err)
	}
	defer rawDB.Close()
	var secretEnc string
	if err := rawDB.QueryRow(`SELECT secret_enc FROM integrations WHERE id = ?`, cfCreated.Integration.ID).Scan(&secretEnc); err != nil {
		t.Fatalf("select secret_enc: %v", err)
	}
	if !crypto.IsEncrypted(secretEnc) || strings.Contains(secretEnc, "cf_super_secret_bearer_token") {
		t.Fatalf("expected enc:v1:... encrypted secret_enc, got %q", secretEnc)
	}

	// Live Cloudflare discovery via mock client.
	rCFDisc, bCFDisc := doJSON(t, http.MethodPost, ts.URL+"/api/v1/integrations/"+cfCreated.Integration.ID+"/discover", boot.AdminAPIKey, nil)
	if rCFDisc.StatusCode != http.StatusOK {
		t.Fatalf("live CF discover failed: %d %s", rCFDisc.StatusCode, bCFDisc)
	}
	if outboundCalls.Load() == 0 {
		t.Fatalf("expected real outbound discovery calls for non-demo tenant")
	}
	var cfDiscOut struct {
		Discovery model.DiscoveryResult `json:"discovery"`
	}
	_ = json.Unmarshal(bCFDisc, &cfDiscOut)
	if cfDiscOut.Discovery.SuggestedR2 == nil || cfDiscOut.Discovery.SuggestedR2.Bucket != "siembox-cold-r2" {
		t.Fatalf("expected SuggestedR2 bucket siembox-cold-r2, got %+v", cfDiscOut.Discovery.SuggestedR2)
	}

	// One-click K2 Stream attachment via PATCH /integrations/{id}.
	rAttach, bAttach := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/integrations/"+cfCreated.Integration.ID, boot.AdminAPIKey, map[string]any{
		"selected": []model.SelectedResource{
			{ID: "k2-live-stream", Kind: "cf_k2_stream", Name: "k2-live-stream", AttachK2: true, K2StartAt: "latest"},
		},
	})
	if rAttach.StatusCode != http.StatusOK {
		t.Fatalf("attach K2 stream failed: %d %s", rAttach.StatusCode, bAttach)
	}
	if _, active := coord.K2ConsumerStats("tenant:" + boot.Tenant.ID + ":k2-live-stream"); !active {
		t.Fatalf("expected per-tenant K2Consumer started for k2-live-stream")
	}
	coord.StopK2Consumer("tenant:" + boot.Tenant.ID + ":k2-live-stream")
}

func TestSettingsRetentionQuotaClampAndRepoMappingSync(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.SingleOrg = true
	cfg.AllowPrivateWebhooks = true
	cfg.TenantDiskQuotaBytes = 50_000_000 // 50 MB platform ceiling
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	boot := coord.BootstrapResult()
	tenID := boot.Tenant.ID

	// Create an owner and an admin user to test storage switchover ownership boundary.
	_, _ = coord.Tenants().CreateUser(ctx, tenID, "owner@acme.io", "OwnerPass123!", model.RoleOwner)
	_, _ = coord.Tenants().CreateUser(ctx, tenID, "admin@acme.io", "AdminPass123!", model.RoleAdmin)

	login := func(email, pw string) string {
		r, b := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{"email": email, "password": pw})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", email, r.StatusCode, b)
		}
		var out struct{ Token string `json:"token"` }
		_ = json.Unmarshal(b, &out)
		return out.Token
	}
	ownerTok := login("owner@acme.io", "OwnerPass123!")
	adminTok := login("admin@acme.io", "AdminPass123!")

	// 1. Quota ceiling clamp: requesting quota_bytes > platform ceiling (50 MB) MUST clamp strictly to 50 MB!
	rClamp, bClamp := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/settings", adminTok, map[string]any{
		"retention_logs_days":    14,
		"retention_spans_days":   7,
		"retention_metrics_days": 60,
		"quota_bytes":            int64(999_999_999_999),
		"onboarding_completed":   true,
	})
	if rClamp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /settings failed: %d %s", rClamp.StatusCode, bClamp)
	}
	var clampOut struct {
		TenantSettings model.TenantSettings `json:"tenant_settings"`
		QuotaClamped   bool                 `json:"quota_clamped"`
	}
	_ = json.Unmarshal(bClamp, &clampOut)
	if !clampOut.QuotaClamped || clampOut.TenantSettings.QuotaBytes != cfg.TenantDiskQuotaBytes {
		t.Fatalf("expected quota clamped to %d, got %+v (clamped=%v)", cfg.TenantDiskQuotaBytes, clampOut.TenantSettings, clampOut.QuotaClamped)
	}
	if clampOut.TenantSettings.RetentionLogsDays != 14 || clampOut.TenantSettings.RetentionSpansDays != 7 || !clampOut.TenantSettings.OnboardingCompleted {
		t.Fatalf("unexpected persisted tenant_settings: %+v", clampOut.TenantSettings)
	}

	// Lowering quota below platform ceiling is accepted and immediately enforced by AllowIngest!
	rLow, _ := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/settings", adminTok, map[string]any{
		"quota_bytes": int64(25_000),
	})
	if rLow.StatusCode != http.StatusOK {
		t.Fatalf("lowering quota failed: %d", rLow.StatusCode)
	}
	if err := coord.Tenants().AllowIngest(tenID, 10_000, 20_000); err != tenant.ErrQuotaExceeded {
		t.Fatalf("expected lowered quota enforced by AllowIngest, got %v", err)
	}

	// 2. Instance storage backend switchover: admin gets 403; single-org owner succeeds live & persists encrypted keys!
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer s3Srv.Close()

	rAdminStor, _ := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/settings", adminTok, map[string]any{
		"storage_backend": "r2",
		"s3_endpoint":     s3Srv.URL,
		"s3_bucket":       "siembox-cold",
		"s3_access_key":   "AKTEST",
		"s3_secret_key":   "SKTEST",
	})
	if rAdminStor.StatusCode != http.StatusForbidden {
		t.Fatalf("admin attempting instance storage switchover expected 403, got %d", rAdminStor.StatusCode)
	}

	rOwnerStor, bOwnerStor := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/settings", ownerTok, map[string]any{
		"storage_backend": "r2",
		"s3_endpoint":     s3Srv.URL,
		"s3_region":       "auto",
		"s3_bucket":       "siembox-cold",
		"s3_access_key":   "AKTEST123",
		"s3_secret_key":   "SKTEST456",
	})
	if rOwnerStor.StatusCode != http.StatusOK {
		t.Fatalf("owner storage switchover expected 200, got %d body=%s", rOwnerStor.StatusCode, bOwnerStor)
	}
	if strings.Contains(string(bOwnerStor), "SKTEST456") || coord.ActiveStorageBackend() != "r2" {
		t.Fatalf("storage switchover failed or leaked secret: backend=%q body=%s", coord.ActiveStorageBackend(), bOwnerStor)
	}
	// Verify S3 keys encrypted at rest in instance_settings.
	rawDB, _ := sql.Open("sqlite", filepath.Join(dir, "meta.db"))
	defer rawDB.Close()
	var s3SecEnc string
	if err := rawDB.QueryRow(`SELECT s3_secret_key_enc FROM instance_settings WHERE id = 1`).Scan(&s3SecEnc); err != nil || !crypto.IsEncrypted(s3SecEnc) {
		t.Fatalf("expected encrypted s3_secret_key_enc in instance_settings, got %q (err=%v)", s3SecEnc, err)
	}
	// Switch back to local cleanly.
	rBackLocal, _ := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/settings", ownerTok, map[string]any{"storage_backend": "local"})
	if rBackLocal.StatusCode != http.StatusOK || coord.ActiveStorageBackend() != "local" {
		t.Fatalf("switch back to local failed: status=%d backend=%q", rBackLocal.StatusCode, coord.ActiveStorageBackend())
	}

	// 3. Repo mapping sync via integration selection -> correlates repo-only finding onto running service in Asset Inspector!
	rInt, bInt := doJSON(t, http.MethodPost, ts.URL+"/api/v1/integrations", ownerTok, map[string]any{
		"provider": "github",
		"name":     "Acme GitHub",
		"config":   map[string]any{"org": "acme"},
		"selected": []model.SelectedResource{
			{ID: "gh:101", Kind: "repo", Name: "acme/commerce-mono", TargetAssetType: model.AssetTypeService, TargetAssetID: "checkout-api"},
		},
	})
	if rInt.StatusCode != http.StatusCreated {
		t.Fatalf("create github integration with repo selection failed: %d %s", rInt.StatusCode, bInt)
	}

	// Ingest a repo-scoped Trivy finding WITHOUT explicit service field (repo="acme/commerce-mono").
	_, err := coord.IngestScan(ctx, tenID, model.ScanIngestMetadata{
		Format: "trivy",
		Repo:   "acme/commerce-mono",
		Branch: "main",
	}, []byte(`{"SchemaVersion":2,"Results":[{"Target":"go.mod","Class":"lang-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"jwt","InstalledVersion":"1.0.0","FixedVersion":"1.1.0","Severity":"CRITICAL","Title":"JWT bypass"}]}]}`))
	if err != nil {
		t.Fatalf("IngestScan: %v", err)
	}

	// Fetch Asset Inspector dossier for service:checkout-api -> must show linked_repos and correlated finding!
	rDos, bDos := doJSON(t, http.MethodGet, ts.URL+"/api/v1/command/assets/service/checkout-api", ownerTok, nil)
	if rDos.StatusCode != http.StatusOK {
		t.Fatalf("GET asset dossier failed: %d %s", rDos.StatusCode, bDos)
	}
	var dossier struct {
		LinkedRepos []string            `json:"linked_repos"`
		Findings    []model.ScanFinding `json:"findings"`
	}
	_ = json.Unmarshal(bDos, &dossier)
	if len(dossier.LinkedRepos) != 1 || dossier.LinkedRepos[0] != "acme/commerce-mono" {
		t.Fatalf("expected linked_repos=[acme/commerce-mono], got %+v", dossier.LinkedRepos)
	}
	if len(dossier.Findings) == 0 || dossier.Findings[0].CVE != "CVE-2026-0001" {
		t.Fatalf("expected repo-mapped finding correlated to checkout-api, got %+v", dossier.Findings)
	}

	// 4. Settings manual cleanup dry-run + single-use confirm_token (audit_logs preserved!).
	oldTS := time.Now().UTC().Add(-40 * 24 * time.Hour).UnixNano()
	if _, err := coord.Storage().WriteLogSegment(ctx, tenID, 0, []model.LogRecord{{
		TenantID: tenID, Seq: 999999, Timestamp: oldTS, Severity: "INFO", Service: "checkout-api", Body: "expired log",
	}}); err != nil {
		t.Fatalf("WriteLogSegment expired: %v", err)
	}

	rDry, bDry := doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cleanup", ownerTok, map[string]any{"dry_run": true})
	if rDry.StatusCode != http.StatusOK {
		t.Fatalf("cleanup dry_run failed: %d %s", rDry.StatusCode, bDry)
	}
	var dryOut model.CleanupResult
	_ = json.Unmarshal(bDry, &dryOut)
	if !dryOut.DryRun || dryOut.Plan.ExpiredSegments != 1 || dryOut.Plan.ConfirmToken == "" || !dryOut.AuditLogsPreserved {
		t.Fatalf("unexpected dry_run cleanup result: %+v", dryOut)
	}

	// Confirm execution without token -> 400.
	rNoTok, _ := doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cleanup", ownerTok, map[string]any{"dry_run": false})
	if rNoTok.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 missing confirm_token, got %d", rNoTok.StatusCode)
	}

	auditCountBefore, _ := coord.Meta().CountAuditLogs(ctx, tenID)

	// Confirm execution with issued confirm_token -> succeeds & frees segment!
	rExec, bExec := doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cleanup", ownerTok, map[string]any{
		"dry_run":       false,
		"confirm_token": dryOut.Plan.ConfirmToken,
	})
	if rExec.StatusCode != http.StatusOK {
		t.Fatalf("confirmed cleanup failed: %d %s", rExec.StatusCode, bExec)
	}
	var execOut model.CleanupResult
	_ = json.Unmarshal(bExec, &execOut)
	if execOut.DryRun || execOut.DeletedSegments != 1 || execOut.FreedBytes <= 0 || !execOut.AuditLogsPreserved {
		t.Fatalf("unexpected confirmed cleanup output: %+v", execOut)
	}

	// Replaying the single-use confirm_token MUST fail with 400!
	rReplay, _ := doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cleanup", ownerTok, map[string]any{
		"dry_run":       false,
		"confirm_token": dryOut.Plan.ConfirmToken,
	})
	if rReplay.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed confirm_token expected 400, got %d", rReplay.StatusCode)
	}

	// Verify audit_logs was NEVER pruned and chain still verifies cleanly!
	auditCountAfter, _ := coord.Meta().CountAuditLogs(ctx, tenID)
	if auditCountAfter <= auditCountBefore {
		t.Fatalf("expected audit_logs preserved and appended, before=%d after=%d", auditCountBefore, auditCountAfter)
	}
	ver, err := coord.Meta().VerifyAuditChain(ctx, tenID)
	if err != nil || !ver.Valid {
		t.Fatalf("expected valid audit hash chain after cleanup, got %+v (%v)", ver, err)
	}
}

func TestCleanupRetentionBeforeCompactionAtomicSettingsAndK2Restart(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.SingleOrg = true
	cfg.AllowPrivateWebhooks = true
	cfg.TenantDiskQuotaBytes = 50_000_000
	coord, _, ts := startTestServer(t, cfg)

	ctx := context.Background()
	boot := coord.BootstrapResult()
	tenID := boot.Tenant.ID

	_, _ = coord.Tenants().CreateUser(ctx, tenID, "owner@acme.io", "OwnerPass123!", model.RoleOwner)
	_, _ = coord.Tenants().CreateUser(ctx, tenID, "admin@acme.io", "AdminPass123!", model.RoleAdmin)

	login := func(email, pw string) string {
		r, b := doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{"email": email, "password": pw})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", email, r.StatusCode, b)
		}
		var out struct{ Token string `json:"token"` }
		_ = json.Unmarshal(b, &out)
		return out.Token
	}
	ownerTok := login("owner@acme.io", "OwnerPass123!")
	adminTok := login("admin@acme.io", "AdminPass123!")

	// 1. Atomic PATCH /api/v1/settings: admin attempting storage switch alongside workspace_name & quota_bytes
	// MUST receive 403 and leave BOTH workspace_name and quota_bytes untouched!
	origTen, _ := coord.Meta().GetTenant(ctx, tenID)
	rMixed, _ := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/settings", adminTok, map[string]any{
		"workspace_name":  "MutatedByRejectedReq",
		"quota_bytes":     int64(12345),
		"storage_backend": "r2",
		"s3_bucket":       "evil-bucket",
	})
	if rMixed.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for admin mixed storage PATCH, got %d", rMixed.StatusCode)
	}
	afterTen, _ := coord.Meta().GetTenant(ctx, tenID)
	if afterTen.Name != origTen.Name || afterTen.QuotaBytes != origTen.QuotaBytes {
		t.Fatalf("SECURITY BUG: rejected 403 PATCH /settings partially mutated tenant: before=(%q,%d) after=(%q,%d)",
			origTen.Name, origTen.QuotaBytes, afterTen.Name, afterTen.QuotaBytes)
	}

	// 2. Cleanup ordering regression: 1 EXPIRED L0 log segment (45d old) + 1 FRESH L0 log segment (1m old).
	// Retention MUST run BEFORE compaction so expired segment is deleted (deleted_segments=1) and NOT merged into fresh L1!
	now := time.Now().UTC()
	if _, err := coord.Storage().WriteLogSegment(ctx, tenID, 0, []model.LogRecord{{
		TenantID: tenID, Seq: 1, Timestamp: now.Add(-45 * 24 * time.Hour).UnixNano(), Severity: "INFO", Service: "checkout-api", Body: "expired-l0-log",
	}}); err != nil {
		t.Fatalf("WriteLogSegment expired: %v", err)
	}
	if _, err := coord.Storage().WriteLogSegment(ctx, tenID, 0, []model.LogRecord{{
		TenantID: tenID, Seq: 2, Timestamp: now.Add(-1 * time.Minute).UnixNano(), Severity: "INFO", Service: "checkout-api", Body: "fresh-l0-log",
	}}); err != nil {
		t.Fatalf("WriteLogSegment fresh: %v", err)
	}

	rDry, bDry := doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cleanup", ownerTok, map[string]any{"dry_run": true})
	if rDry.StatusCode != http.StatusOK {
		t.Fatalf("cleanup dry_run: %d %s", rDry.StatusCode, bDry)
	}
	var dryRes model.CleanupResult
	_ = json.Unmarshal(bDry, &dryRes)
	if dryRes.Plan.ExpiredSegments != 1 {
		t.Fatalf("expected 1 expired segment in dry_run plan, got %+v", dryRes.Plan)
	}
	rExec, bExec := doJSON(t, http.MethodPost, ts.URL+"/api/v1/settings/cleanup", ownerTok, map[string]any{
		"dry_run":       false,
		"confirm_token": dryRes.Plan.ConfirmToken,
	})
	if rExec.StatusCode != http.StatusOK {
		t.Fatalf("cleanup execute: %d %s", rExec.StatusCode, bExec)
	}
	var execRes model.CleanupResult
	_ = json.Unmarshal(bExec, &execRes)
	if execRes.DeletedSegments != 1 || execRes.FreedBytes <= 0 {
		t.Fatalf("BUG: expired L0 segment was NOT deleted (likely merged into L1 before retention!): %+v", execRes)
	}
	segsLeft, _ := coord.Meta().ListSegments(ctx, tenID, model.SignalLogs, 0, now.Add(time.Hour).UnixNano())
	if len(segsLeft) != 1 || segsLeft[0].MinTS < now.Add(-1*time.Hour).UnixNano() {
		t.Fatalf("expected exactly 1 fresh log segment surviving, got %+v", segsLeft)
	}

	// 3. Monorepo finding attribution consistency: repo mapped to checkout-api MUST NOT capture
	// findings explicitly tagged with service="billing-worker".
	_, _ = coord.Meta().UpsertAssetMapping(ctx, model.AssetMapping{
		TenantID: tenID, MatchKind: model.MappingKindRepo, Pattern: "acme/commerce-mono",
		TargetAssetType: model.AssetTypeService, TargetAssetID: "checkout-api",
	})
	_, err := coord.IngestScan(ctx, tenID, model.ScanIngestMetadata{
		Format:  "trivy",
		Repo:    "acme/commerce-mono",
		Service: "billing-worker",
		Branch:  "main",
	}, []byte(`{"SchemaVersion":2,"Results":[{"Target":"worker/go.mod","Class":"lang-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-9999","PkgName":"queue","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH","Title":"Worker-only bug"}]}]}`))
	if err != nil {
		t.Fatalf("IngestScan billing-worker: %v", err)
	}
	rDos, bDos := doJSON(t, http.MethodGet, ts.URL+"/api/v1/command/assets/service/checkout-api", ownerTok, nil)
	if rDos.StatusCode != http.StatusOK {
		t.Fatalf("GET checkout-api dossier: %d %s", rDos.StatusCode, bDos)
	}
	if strings.Contains(string(bDos), "CVE-2026-9999") {
		t.Fatalf("finding explicitly owned by billing-worker leaked into checkout-api dossier via repo mapping: %s", bDos)
	}

	// 4. Persisted K2 consumer survival across Coordinator restart + clean stream switchover.
	k2Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/subscriptions") {
			_, _ = w.Write([]byte(`{"id":"sub-1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"batch_id":null,"records":[]}`))
	}))
	defer k2Mock.Close()

	rK2, bK2 := doJSON(t, http.MethodPatch, ts.URL+"/api/v1/settings", ownerTok, map[string]any{
		"k2_consume_enabled": true,
		"k2_stream_id":       "stream-persist-1",
		"k2_endpoint":        k2Mock.URL,
		"k2_token":           "cf-k2-secret-token",
	})
	if rK2.StatusCode != http.StatusOK {
		t.Fatalf("configure K2 consumer: %d %s", rK2.StatusCode, bK2)
	}
	if _, active := coord.K2ConsumerStats("tenant:" + tenID + ":stream-persist-1"); !active {
		t.Fatalf("expected stream-persist-1 K2 consumer active")
	}

	// Shut down first coordinator and restart a fresh Coordinator on the same DataDir without K2 env flags.
	ts.Close()
	if err := coord.Close(); err != nil {
		t.Fatalf("close coord 1: %v", err)
	}

	cfg2 := newTestConfig(dir)
	cfg2.SingleOrg = true
	cfg2.AllowPrivateWebhooks = true
	coord2, err := engine.NewCoordinator(cfg2)
	if err != nil {
		t.Fatalf("NewCoordinator 2: %v", err)
	}
	defer func() { _ = coord2.Close() }()
	if err := coord2.Start(ctx); err != nil {
		t.Fatalf("coord2.Start: %v", err)
	}
	if _, active := coord2.K2ConsumerStats("tenant:" + tenID + ":stream-persist-1"); !active {
		t.Fatalf("expected persisted K2 consumer stream-persist-1 automatically restored on daemon restart")
	}
}
