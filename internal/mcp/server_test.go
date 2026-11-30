package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/api"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/mcp"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/tenant"
)

func newTestMCPServer(t *testing.T, mut func(*config.Config)) (*engine.Coordinator, *api.Server, *httptest.Server) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.SingleOrg = true
	cfg.DemoWorkspace = false
	cfg.AllowPrivateWebhooks = true
	cfg.FlushInterval = time.Hour
	cfg.TenantDiskQuotaBytes = 64_000_000 // 64 MB platform ceiling
	if mut != nil {
		mut(cfg)
	}
	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	if err := coord.Start(context.Background()); err != nil {
		t.Fatalf("coord.Start: %v", err)
	}
	srv := api.NewServer(coord, cfg)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = coord.Close()
	})
	return coord, srv, ts
}

func httpJSON(t *testing.T, method, url, bearer string, body any) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type toolResultPayload struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

func postMCP(t *testing.T, baseURL, token string, reqBody map[string]any, headers map[string]string) (*http.Response, rpcEnvelope, []byte) {
	t.Helper()
	raw, err := json.Marshal(reqBody)
	if err != nil {
		t.Fatalf("marshal rpc: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+"/mcp", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("NewRequest /mcp: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var env rpcEnvelope
	_ = json.Unmarshal(b, &env)
	return resp, env, b
}

func callMCPTool(t *testing.T, baseURL, token string, id int, tool string, args map[string]any) (rpcEnvelope, toolResultPayload) {
	t.Helper()
	resp, env, raw := postMCP(t, baseURL, token, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      tool,
			"arguments": args,
		},
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tools/call %s expected HTTP 200, got %d body=%s", tool, resp.StatusCode, raw)
	}
	var tr toolResultPayload
	if len(env.Result) > 0 {
		_ = json.Unmarshal(env.Result, &tr)
	}
	return env, tr
}

func TestAgentKeyStrictlyMCPOnlyAndRateLimited(t *testing.T) {
	coord, _, ts := newTestMCPServer(t, nil)
	ctx := context.Background()
	boot := coord.BootstrapResult()
	tenID := boot.Tenant.ID

	ownerUser, err := coord.Tenants().CreateUser(ctx, tenID, "owner@acme.example", "OwnerPass123!", model.RoleOwner)
	if err != nil {
		t.Fatalf("CreateUser owner: %v", err)
	}
	rLogin, bLogin := httpJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"email":    ownerUser.Email,
		"password": "OwnerPass123!",
	})
	if rLogin.StatusCode != http.StatusOK {
		t.Fatalf("owner login failed: %d %s", rLogin.StatusCode, bLogin)
	}
	var loginOut struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(bLogin, &loginOut)
	ownerTok := loginOut.Token

	// 1. Mint a rate-limited sbx_agt_ key via POST /api/v1/admin/keys.
	rKey, bKey := httpJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/keys", ownerTok, map[string]any{
		"name":              "soc-triage-agent",
		"scope":             model.ScopeAgent,
		"agent_name":        "claude-soc-bot",
		"agent_permissions": model.AgentPermRead,
		"rate_limit_rpm":    3,
		"expires_in_days":   7,
	})
	if rKey.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/admin/keys agent failed: %d %s", rKey.StatusCode, bKey)
	}
	var minted struct {
		Key    string       `json:"plain_key"`
		Record model.APIKey `json:"record"`
	}
	_ = json.Unmarshal(bKey, &minted)
	if !strings.HasPrefix(minted.Key, "sbx_agt_") {
		t.Fatalf("expected sbx_agt_ prefix, got %q", minted.Key)
	}
	if minted.Record.AgentName != "claude-soc-bot" || minted.Record.AgentPermissions != model.AgentPermRead ||
		minted.Record.RateLimitRPM != 3 || minted.Record.ExpiresAt == 0 || minted.Record.CreatedByUserID != ownerUser.ID {
		t.Fatalf("unexpected minted agent key metadata: %+v", minted.Record)
	}

	// 2. Verify strict 403 confinement across /api/v1/*, /v1/*, /api/v1/auth/login, /api/v1/auth/logout, /api/v1/tail.
	blockedEndpoints := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/overview", nil},
		{http.MethodPost, "/api/v1/query", map[string]string{"query": "logs | limit 1"}},
		{http.MethodGet, "/api/v1/siem/signals", nil},
		{http.MethodGet, "/api/v1/admin/keys", nil},
		{http.MethodGet, "/api/v1/settings", nil},
		{http.MethodGet, "/api/v1/integrations", nil},
		{http.MethodGet, "/api/v1/auth/status", nil},
		{http.MethodPost, "/api/v1/auth/logout", nil},
		{http.MethodGet, "/api/v1/prometheus/metrics", nil},
		{http.MethodGet, "/api/v1/tail", nil},
		{http.MethodPost, "/v1/logs", map[string]any{}},
		{http.MethodPost, "/v1/traces", map[string]any{}},
		{http.MethodPost, "/v1/metrics", map[string]any{}},
		{http.MethodPost, "/api/v1/ingest/ndjson", map[string]any{}},
	}
	for _, ep := range blockedEndpoints {
		r, b := httpJSON(t, ep.method, ts.URL+ep.path, minted.Key, ep.body)
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("agent key on %s %s expected 403, got %d body=%s", ep.method, ep.path, r.StatusCode, b)
		}
	}
	rAgtLogin, bAgtLogin := httpJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{
		"api_key": minted.Key,
	})
	if rAgtLogin.StatusCode != http.StatusForbidden {
		t.Fatalf("agent key on POST /api/v1/auth/login expected 403, got %d body=%s", rAgtLogin.StatusCode, bAgtLogin)
	}

	// 3. Verify GET /mcp returns 405 JSON (never SPA fallback).
	rGetMCP, bGetMCP := httpJSON(t, http.MethodGet, ts.URL+"/mcp", minted.Key, nil)
	if rGetMCP.StatusCode != http.StatusMethodNotAllowed || strings.Contains(string(bGetMCP), "<html") {
		t.Fatalf("GET /mcp expected 405 JSON, got %d body=%s", rGetMCP.StatusCode, bGetMCP)
	}

	// 4. Verify CORS & DNS-rebinding Origin guard on /mcp.
	// Untrusted cross-origin -> 403.
	rEvilOpt, _ := http.NewRequest(http.MethodOptions, ts.URL+"/mcp", nil)
	rEvilOpt.Header.Set("Origin", "https://evil.example")
	respEvilOpt, err := http.DefaultClient.Do(rEvilOpt)
	if err != nil {
		t.Fatalf("OPTIONS evil origin: %v", err)
	}
	_ = respEvilOpt.Body.Close()
	if respEvilOpt.StatusCode != http.StatusForbidden {
		t.Fatalf("untrusted Origin on OPTIONS /mcp expected 403, got %d", respEvilOpt.StatusCode)
	}

	// DNS rebinding attempt (Host: evil.example:8080 + Origin: http://evil.example:8080 hitting 127.0.0.1) -> 403.
	rRebind, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	rRebind.Host = "evil.example:8080"
	rRebind.Header.Set("Origin", "http://evil.example:8080")
	rRebind.Header.Set("Authorization", "Bearer "+minted.Key)
	respRebind, err := http.DefaultClient.Do(rRebind)
	if err != nil {
		t.Fatalf("DNS rebind POST /mcp: %v", err)
	}
	_ = respRebind.Body.Close()
	if respRebind.StatusCode != http.StatusForbidden {
		t.Fatalf("DNS-rebound Origin/Host on /mcp expected 403, got %d", respRebind.StatusCode)
	}

	// Allowed loopback Origin -> 204 with MCP CORS headers.
	rGoodOpt, _ := http.NewRequest(http.MethodOptions, ts.URL+"/mcp", nil)
	rGoodOpt.Header.Set("Origin", "http://localhost:5173")
	respGoodOpt, err := http.DefaultClient.Do(rGoodOpt)
	if err != nil {
		t.Fatalf("OPTIONS loopback origin: %v", err)
	}
	_ = respGoodOpt.Body.Close()
	if respGoodOpt.StatusCode != http.StatusNoContent {
		t.Fatalf("loopback OPTIONS /mcp expected 204, got %d", respGoodOpt.StatusCode)
	}
	if respGoodOpt.Header.Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("expected Access-Control-Allow-Origin echoed, got %q", respGoodOpt.Header.Get("Access-Control-Allow-Origin"))
	}
	if !strings.Contains(respGoodOpt.Header.Get("Access-Control-Expose-Headers"), "Mcp-Session-Id") ||
		respGoodOpt.Header.Get("MCP-Protocol-Version") != mcp.ProtocolVersion {
		t.Fatalf("missing MCP CORS headers: expose=%q proto=%q",
			respGoodOpt.Header.Get("Access-Control-Expose-Headers"), respGoodOpt.Header.Get("MCP-Protocol-Version"))
	}

	// 5. Verify ScopeQuery & ScopeIngest keys are rejected on /mcp with 403.
	queryKey, _, _ := coord.Tenants().CreateAPIKey(ctx, tenID, "q-only", tenant.ScopeQuery)
	ingestKey, _, _ := coord.Tenants().CreateAPIKey(ctx, tenID, "i-only", tenant.ScopeIngest)
	for _, k := range []string{queryKey, ingestKey} {
		rBadScope, _, _ := postMCP(t, ts.URL, k, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}, nil)
		if rBadScope.StatusCode != http.StatusForbidden {
			t.Fatalf("non-MCP key expected 403 on /mcp, got %d", rBadScope.StatusCode)
		}
	}

	// 6. Verify per-key token-bucket rate limiter (rate_limit_rpm=3): 3 requests pass, 4th returns 429 + audit log.
	r1, env1, _ := postMCP(t, ts.URL, minted.Key, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"}, nil)
	if r1.StatusCode != http.StatusOK || env1.Error != nil || r1.Header.Get("Mcp-Session-Id") == "" {
		t.Fatalf("1st /mcp initialize failed: status=%d err=%+v sid=%q", r1.StatusCode, env1.Error, r1.Header.Get("Mcp-Session-Id"))
	}
	r2, env2, _ := postMCP(t, ts.URL, minted.Key, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"}, nil)
	if r2.StatusCode != http.StatusOK || env2.Error != nil {
		t.Fatalf("2nd /mcp ping failed: status=%d err=%+v", r2.StatusCode, env2.Error)
	}
	r3, env3, _ := postMCP(t, ts.URL, minted.Key, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, nil)
	if r3.StatusCode != http.StatusOK || env3.Error != nil {
		t.Fatalf("3rd /mcp tools/list failed: status=%d err=%+v", r3.StatusCode, env3.Error)
	}
	r4, _, b4 := postMCP(t, ts.URL, minted.Key, map[string]any{"jsonrpc": "2.0", "id": 4, "method": "ping"}, nil)
	if r4.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("4th /mcp call expected 429 rate limited, got %d body=%s", r4.StatusCode, b4)
	}
	if r4.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// Verify batched last_used_at flush persists timestamp to api_keys.
	coord.Tenants().FlushLastUsed(ctx)
	keys, err := coord.Meta().ListAPIKeysForTenant(ctx, tenID)
	if err != nil {
		t.Fatalf("ListAPIKeysForTenant: %v", err)
	}
	foundUsed := false
	for _, k := range keys {
		if k.ID == minted.Record.ID && k.LastUsedAt > 0 {
			foundUsed = true
		}
	}
	if !foundUsed {
		t.Fatalf("expected flushed last_used_at > 0 for agent key %s", minted.Record.ID)
	}

	// Verify rate_limited event was audited.
	audits, _ := coord.Meta().ListAuditLogs(ctx, tenID, model.AuditFilter{Action: "mcp.rate_limited", Limit: 10})
	if len(audits) == 0 || audits[0].Status != "denied" || audits[0].ActorType != "agent" {
		t.Fatalf("expected denied agent audit entry for mcp.rate_limited, got %+v", audits)
	}

	// 7. Expired agent key -> 401 Unauthorized.
	expiredKey, _, err := coord.Tenants().CreateAPIKeyWithOptions(ctx, tenID, "expired-agent", tenant.ScopeAgent, tenant.APIKeyOptions{
		AgentName:        "old-bot",
		AgentPermissions: model.AgentPermRead,
		ExpiresAt:        time.Now().UTC().Add(-time.Minute).UnixNano(),
		RateLimitRPM:     60,
	})
	if err != nil {
		t.Fatalf("create expired key: %v", err)
	}
	rExp, _, _ := postMCP(t, ts.URL, expiredKey, map[string]any{"jsonrpc": "2.0", "id": 5, "method": "ping"}, nil)
	if rExp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired agent key expected 401, got %d", rExp.StatusCode)
	}

	// 8. Revoked agent key -> 401 Unauthorized.
	revKey, revRec, err := coord.Tenants().CreateAPIKeyWithOptions(ctx, tenID, "rev-agent", tenant.ScopeAgent, tenant.APIKeyOptions{
		AgentName:        "rev-bot",
		AgentPermissions: model.AgentPermRead,
		RateLimitRPM:     60,
	})
	if err != nil {
		t.Fatalf("create revocable key: %v", err)
	}
	rDel, _ := httpJSON(t, http.MethodDelete, ts.URL+"/api/v1/admin/keys/"+revRec.ID, ownerTok, nil)
	if rDel.StatusCode != http.StatusOK {
		t.Fatalf("revoke agent key failed: %d", rDel.StatusCode)
	}
	rRev, _, _ := postMCP(t, ts.URL, revKey, map[string]any{"jsonrpc": "2.0", "id": 6, "method": "ping"}, nil)
	if rRev.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked agent key expected 401, got %d", rRev.StatusCode)
	}
}

func TestMCPToolsPermissionsDryRunConfirmTokenAndAuditChain(t *testing.T) {
	coord, _, ts := newTestMCPServer(t, nil)
	ctx := context.Background()
	tenA := coord.BootstrapResult().Tenant
	tenB, err := coord.Tenants().CreateTenant(ctx, "other-org", "Other Org")
	if err != nil {
		t.Fatalf("CreateTenant other-org: %v", err)
	}

	nowNS := time.Now().UTC().UnixNano()

	// Seed rich telemetry & security posture for tenant A (zero work references: generic commerce stack).
	if err := coord.IngestLogs(ctx, tenA.ID, []model.LogRecord{{
		TenantID:  tenA.ID,
		Timestamp: nowNS,
		Severity:  "ERROR",
		Service:   "checkout-api",
		Body:      "payment gateway timeout on order confirmation",
		TraceID:   "trace-checkout-001",
		Attrs:     map[string]string{"env": "prod"},
	}}); err != nil {
		t.Fatalf("IngestLogs: %v", err)
	}
	if err := coord.IngestSpans(ctx, tenA.ID, []model.SpanRecord{{
		TenantID:   tenA.ID,
		Timestamp:  nowNS,
		TraceID:    "trace-checkout-001",
		SpanID:     "span-root-001",
		Service:    "checkout-api",
		Operation:  "POST /v1/orders",
		DurationNS: int64(42 * time.Millisecond),
		StatusCode: "ERROR",
	}}); err != nil {
		t.Fatalf("IngestSpans: %v", err)
	}
	_ = coord.Meta().UpsertRuntimeAssetsBatch(ctx, []model.RuntimeAsset{{
		TenantID:    tenA.ID,
		AssetType:   model.AssetTypeService,
		AssetID:     "checkout-api",
		Service:     "checkout-api",
		Environment: "prod",
		FirstSeenTS: nowNS - int64(time.Hour),
		LastSeenTS:  nowNS,
	}})
	// Seed an active attack story.
	story := model.AttackStory{
		ID:               "story_mcp_test_1",
		TenantID:         tenA.ID,
		ClusterKey:       "ck_mcp_story_1",
		Title:            "Credential stuffing against checkout-api",
		Severity:         "high",
		Status:           model.StoryStatusOpen,
		PrimaryActor:     "203.0.113.42",
		AffectedServices: []string{"checkout-api"},
		FirstSeenTS:      nowNS - int64(10*time.Minute),
		LastSeenTS:       nowNS,
		SignalCount:      12,
	}
	if err := coord.Meta().UpsertAttackStory(ctx, story); err != nil {
		t.Fatalf("UpsertAttackStory: %v", err)
	}
	// Seed a repo-scoped scan finding.
	if _, err := coord.IngestScan(ctx, tenA.ID, model.ScanIngestMetadata{
		Format: "trivy",
		Repo:   "acme/commerce-mono",
		Branch: "main",
	}, []byte(`{"SchemaVersion":2,"Results":[{"Target":"go.mod","Class":"lang-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1001","PkgName":"crypto-lib","InstalledVersion":"1.0.0","FixedVersion":"1.2.0","Severity":"CRITICAL","Title":"Signature malleability"}]}]}`)); err != nil {
		t.Fatalf("IngestScan: %v", err)
	}
	findings, _ := coord.Meta().ListScanFindings(ctx, tenA.ID, model.FindingFilter{Status: "active", Limit: 10})
	if len(findings) == 0 {
		t.Fatalf("expected seeded scan finding")
	}
	findingID := findings[0].ID

	// Seed an open behavioral anomaly signal for baseline trust verification.
	_ = coord.Meta().InsertSignal(ctx, model.SecuritySignal{
		ID:        "sig_mcp_behav_1",
		TenantID:  tenA.ID,
		Timestamp: nowNS,
		RuleID:    "behavioral-egress-anomaly",
		RuleTitle: "New outbound egress host",
		Severity:  "medium",
		Status:    model.SignalStatusOpen,
		EntityID:  "checkout-api",
		Attrs: map[string]string{
			"signal_origin":  "behavioral_anomaly",
			"service":        "checkout-api",
			"baseline_scope": "checkout-api",
			"baseline_kind":  model.BaselineKindEgressDest,
			"baseline_value": "payments.stripe-sandbox.example",
		},
	})

	// Seed a pre-existing owner audit entry to verify read-only agents cannot see other actors' audit entries.
	_, _ = coord.Meta().AppendAuditLog(ctx, model.AuditLog{
		TenantID:     tenA.ID,
		Timestamp:    nowNS - int64(time.Minute),
		ActorType:    "user",
		ActorID:      "usr_owner_seed",
		ActorName:    "owner@acme.example",
		Role:         model.RoleOwner,
		Action:       "settings.update",
		ResourceType: "tenant_settings",
		ResourceID:   tenA.ID,
		Status:       "ok",
	})

	// Seed an expired Parquet log segment (with seq=0 so newer hot-ring rows seq>=1 remain visible).
	oldTS := time.Now().UTC().Add(-45 * 24 * time.Hour).UnixNano()
	if _, err := coord.Storage().WriteLogSegment(ctx, tenA.ID, 0, []model.LogRecord{{
		TenantID:  tenA.ID,
		Seq:       0,
		Timestamp: oldTS,
		Severity:  "INFO",
		Service:   "checkout-api",
		Body:      "expired segment for mcp cleanup test",
	}}); err != nil {
		t.Fatalf("WriteLogSegment expired: %v", err)
	}

	// Mint 3 tiered agent keys on tenant A and 1 ops_admin key on tenant B.
	readKey, readRec, _ := coord.Tenants().CreateAPIKeyWithOptions(ctx, tenA.ID, "agent-read", tenant.ScopeAgent, tenant.APIKeyOptions{
		AgentName:        "reader-bot",
		AgentPermissions: model.AgentPermRead,
		RateLimitRPM:     120,
	})
	triageKey, _, _ := coord.Tenants().CreateAPIKeyWithOptions(ctx, tenA.ID, "agent-triage", tenant.ScopeAgent, tenant.APIKeyOptions{
		AgentName:        "triage-bot",
		AgentPermissions: model.AgentPermTriage,
		RateLimitRPM:     120,
	})
	opsKeyA, _, _ := coord.Tenants().CreateAPIKeyWithOptions(ctx, tenA.ID, "agent-ops-a", tenant.ScopeAgent, tenant.APIKeyOptions{
		AgentName:        "ops-bot-a",
		AgentPermissions: model.AgentPermOpsAdmin,
		RateLimitRPM:     120,
	})
	opsKeyB, _, _ := coord.Tenants().CreateAPIKeyWithOptions(ctx, tenB.ID, "agent-ops-b", tenant.ScopeAgent, tenant.APIKeyOptions{
		AgentName:        "ops-bot-b",
		AgentPermissions: model.AgentPermOpsAdmin,
		RateLimitRPM:     120,
	})

	// 1. Verify tools/list returns all 13 spec tools & resources/list/read work cleanly.
	_, envList, _ := postMCP(t, ts.URL, readKey, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, nil)
	var listRes struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(envList.Result, &listRes)
	if len(listRes.Tools) != 13 {
		t.Fatalf("expected exact 13 MCP tools, got %d (%+v)", len(listRes.Tools), listRes.Tools)
	}
	_, envResList, _ := postMCP(t, ts.URL, readKey, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "resources/list"}, nil)
	if !strings.Contains(string(envResList.Result), "siembox://posture/sitrep") {
		t.Fatalf("expected siembox://posture/sitrep in resources/list, got %s", envResList.Result)
	}
	_, envResRead, _ := postMCP(t, ts.URL, readKey, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "resources/read",
		"params":  map[string]string{"uri": "siembox://overview"},
	}, nil)
	if envResRead.Error != nil || !strings.Contains(string(envResRead.Result), tenA.ID) {
		t.Fatalf("resources/read overview failed: err=%+v res=%s", envResRead.Error, envResRead.Result)
	}

	// 2. Tier 1 (`read`): all 5 read tools succeed; audit SiQL & query_audit_log scoped strictly to own actor_id.
	env, tr := callMCPTool(t, ts.URL, readKey, 10, "siembox_query_siql", map[string]any{"query": "logs | limit 10"})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "payment gateway timeout") {
		t.Fatalf("siembox_query_siql logs failed: err=%+v tr=%+v", env.Error, tr)
	}
	env, tr = callMCPTool(t, ts.URL, readKey, 11, "siembox_get_posture_sitrep", map[string]any{"range": "24h"})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "story_mcp_test_1") {
		t.Fatalf("siembox_get_posture_sitrep failed: err=%+v tr=%+v", env.Error, tr)
	}
	env, tr = callMCPTool(t, ts.URL, readKey, 12, "siembox_inspect_asset", map[string]any{"asset_type": "service", "asset_id": "checkout-api"})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "checkout-api") {
		t.Fatalf("siembox_inspect_asset failed: err=%+v tr=%+v", env.Error, tr)
	}
	env, tr = callMCPTool(t, ts.URL, readKey, 13, "siembox_get_trace", map[string]any{"trace_id": "trace-checkout-001"})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "POST /v1/orders") {
		t.Fatalf("siembox_get_trace failed: err=%+v tr=%+v", env.Error, tr)
	}
	// Verify read-only agent CANNOT read other actors' audit entries via either siembox_query_audit_log OR SiQL `audit | stats count()`.
	env, tr = callMCPTool(t, ts.URL, readKey, 14, "siembox_query_audit_log", map[string]any{"limit": 50})
	if env.Error != nil || tr.IsError {
		t.Fatalf("siembox_query_audit_log failed: err=%+v tr=%+v", env.Error, tr)
	}
	if strings.Contains(tr.Content[0].Text, "usr_owner_seed") || !strings.Contains(tr.Content[0].Text, readRec.ID) {
		t.Fatalf("read-only agent audit log leaked other actor or missed own entries: %s", tr.Content[0].Text)
	}
	env, tr = callMCPTool(t, ts.URL, readKey, 15, "siembox_query_siql", map[string]any{"query": "audit | stats count()"})
	if env.Error != nil || tr.IsError {
		t.Fatalf("siembox_query_siql audit stats failed: err=%+v tr=%+v", env.Error, tr)
	}
	var statsRes struct {
		Rows []map[string]any `json:"rows"`
	}
	_ = json.Unmarshal([]byte(tr.Content[0].Text), &statsRes)
	// Before call #15, readKey executed 5 tool calls (#10..#14). There is also 1 usr_owner_seed entry (total 6).
	// Scoped `audit | stats count()` MUST return 5 (ONLY own rows), NOT 6!
	if len(statsRes.Rows) != 1 || int(statsRes.Rows[0]["count"].(float64)) != 5 {
		t.Fatalf("expected read-only audit stats count=5 (own actions only, excluding owner seed), got %+v", statsRes.Rows)
	}

	// Read key attempting triage & ops_admin tools -> -32003 permission denied + audit status="denied".
	envDeny1, _ := callMCPTool(t, ts.URL, readKey, 16, "siembox_triage_story", map[string]any{"story_id": story.ID, "status": "investigating"})
	if envDeny1.Error == nil || envDeny1.Error.Code != -32003 {
		t.Fatalf("read key calling triage tool expected -32003, got %+v", envDeny1)
	}
	envDeny2, _ := callMCPTool(t, ts.URL, readKey, 17, "siembox_run_cleanup", map[string]any{"dry_run": true})
	if envDeny2.Error == nil || envDeny2.Error.Code != -32003 {
		t.Fatalf("read key calling ops_admin tool expected -32003, got %+v", envDeny2)
	}

	// 3. Tier 2 (`triage`): all 4 triage tools succeed + full tenant audit visibility; ops_admin tools denied.
	env, tr = callMCPTool(t, ts.URL, triageKey, 20, "siembox_triage_story", map[string]any{
		"story_id": story.ID,
		"status":   "investigating",
		"note":     "Investigating credential stuffing burst",
	})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "investigating") {
		t.Fatalf("siembox_triage_story failed: err=%+v tr=%+v", env.Error, tr)
	}
	env, tr = callMCPTool(t, ts.URL, triageKey, 21, "siembox_promote_story_to_case", map[string]any{
		"story_id": story.ID,
		"assignee": "soc-oncall",
	})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "soc-oncall") {
		t.Fatalf("siembox_promote_story_to_case failed: err=%+v tr=%+v", env.Error, tr)
	}
	env, tr = callMCPTool(t, ts.URL, triageKey, 22, "siembox_triage_finding", map[string]any{
		"finding_id": findingID,
		"status":     "triaging",
	})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "triaging") {
		t.Fatalf("siembox_triage_finding failed: err=%+v tr=%+v", env.Error, tr)
	}
	env, tr = callMCPTool(t, ts.URL, triageKey, 23, "siembox_trust_baseline", map[string]any{
		"scope_key": "checkout-api",
		"kind":      model.BaselineKindEgressDest,
		"value":     "payments.stripe-sandbox.example",
	})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "trusted") {
		t.Fatalf("siembox_trust_baseline failed: err=%+v tr=%+v", env.Error, tr)
	}
	// Triage agent CAN read full tenant audit trail (including usr_owner_seed).
	env, tr = callMCPTool(t, ts.URL, triageKey, 24, "siembox_query_audit_log", map[string]any{"limit": 100})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "usr_owner_seed") {
		t.Fatalf("triage agent expected full tenant audit trail, got err=%+v text=%s", env.Error, tr.Content[0].Text)
	}
	// Triage agent calling ops_admin tool -> -32003 denied.
	envDeny3, _ := callMCPTool(t, ts.URL, triageKey, 25, "siembox_update_retention", map[string]any{"logs_days": 15})
	if envDeny3.Error == nil || envDeny3.Error.Code != -32003 {
		t.Fatalf("triage key calling ops_admin expected -32003, got %+v", envDeny3)
	}

	// 4. Tier 3 (`ops_admin`): all 4 ops_admin tools succeed with strict safety guardrails.
	env, tr = callMCPTool(t, ts.URL, opsKeyA, 30, "siembox_link_repo_to_service", map[string]any{
		"match_kind":        model.MappingKindRepo,
		"pattern":           "acme/commerce-mono",
		"target_asset_type": model.AssetTypeService,
		"target_asset_id":   "checkout-api",
	})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "acme/commerce-mono") {
		t.Fatalf("siembox_link_repo_to_service failed: err=%+v tr=%+v", env.Error, tr)
	}
	// Verify repo link immediately shows up in Asset Inspector dossier.
	env, tr = callMCPTool(t, ts.URL, opsKeyA, 31, "siembox_inspect_asset", map[string]any{
		"asset_type": "service",
		"asset_id":   "checkout-api",
	})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "acme/commerce-mono") {
		t.Fatalf("expected linked repo in inspect_asset dossier, got %s", tr.Content[0].Text)
	}

	env, tr = callMCPTool(t, ts.URL, opsKeyA, 32, "siembox_configure_integration", map[string]any{
		"provider": "github",
		"name":     "Commerce Org GitHub",
		"selected_resources": []model.SelectedResource{
			{ID: "gh:201", Kind: "repo", Name: "acme/storefront-web", TargetAssetType: model.AssetTypeService, TargetAssetID: "storefront-web"},
		},
	})
	if env.Error != nil || tr.IsError || !strings.Contains(tr.Content[0].Text, "Commerce Org GitHub") || strings.Contains(tr.Content[0].Text, "secrets") {
		t.Fatalf("siembox_configure_integration failed or leaked secrets: err=%+v tr=%+v", env.Error, tr)
	}

	env, tr = callMCPTool(t, ts.URL, opsKeyA, 33, "siembox_update_retention", map[string]any{
		"logs_days":    14,
		"spans_days":   7,
		"metrics_days": 60,
		"quota_bytes":  int64(999_999_999_999),
	})
	if env.Error != nil || tr.IsError {
		t.Fatalf("siembox_update_retention failed: err=%+v tr=%+v", env.Error, tr)
	}
	var retOut struct {
		TenantSettings model.TenantSettings `json:"tenant_settings"`
		QuotaClamped   bool                 `json:"quota_clamped"`
	}
	_ = json.Unmarshal([]byte(tr.Content[0].Text), &retOut)
	if !retOut.QuotaClamped || retOut.TenantSettings.QuotaBytes != 64_000_000 || retOut.TenantSettings.RetentionLogsDays != 14 {
		t.Fatalf("expected clamped quota_bytes=64000000 and logs_days=14, got %+v", retOut)
	}

	// 5. Safety-gated siembox_run_cleanup: dry_run -> confirm_token -> cross-tenant reject -> expiry reject -> valid execute -> replay reject.
	env, tr = callMCPTool(t, ts.URL, opsKeyA, 40, "siembox_run_cleanup", map[string]any{"dry_run": true})
	if env.Error != nil || tr.IsError {
		t.Fatalf("cleanup dry_run failed: err=%+v tr=%+v", env.Error, tr)
	}
	var dryRes model.CleanupResult
	_ = json.Unmarshal([]byte(tr.Content[0].Text), &dryRes)
	if !dryRes.DryRun || dryRes.Plan.ExpiredSegments != 1 || dryRes.Plan.ConfirmToken == "" || !dryRes.AuditLogsPreserved {
		t.Fatalf("unexpected cleanup dry_run result: %+v", dryRes)
	}

	// Missing token -> tool error (isError=true, audited as status="error").
	_, trMissing := callMCPTool(t, ts.URL, opsKeyA, 41, "siembox_run_cleanup", map[string]any{"dry_run": false})
	if !trMissing.IsError {
		t.Fatalf("expected error on dry_run=false without confirm_token, got %+v", trMissing)
	}
	// Bogus token -> tool error.
	_, trBogus := callMCPTool(t, ts.URL, opsKeyA, 42, "siembox_run_cleanup", map[string]any{"dry_run": false, "confirm_token": "sbx_cfm_bogus"})
	if !trBogus.IsError {
		t.Fatalf("expected error on bogus confirm_token, got %+v", trBogus)
	}
	// Cross-tenant token reuse (tenant B opsKey using tenant A's token) -> rejected!
	_, trCross := callMCPTool(t, ts.URL, opsKeyB, 43, "siembox_run_cleanup", map[string]any{"dry_run": false, "confirm_token": dryRes.Plan.ConfirmToken})
	if !trCross.IsError {
		t.Fatalf("expected cross-tenant confirm_token rejected, got %+v", trCross)
	}
	// Expired token -> rejected!
	coord.ExpireCleanupTokenForTest(dryRes.Plan.ConfirmToken)
	_, trExpired := callMCPTool(t, ts.URL, opsKeyA, 44, "siembox_run_cleanup", map[string]any{"dry_run": false, "confirm_token": dryRes.Plan.ConfirmToken})
	if !trExpired.IsError {
		t.Fatalf("expected expired confirm_token rejected, got %+v", trExpired)
	}

	// Fresh dry_run -> valid confirm execution -> succeeds & preserves audit_logs!
	auditBeforeCleanup, _ := coord.Meta().CountAuditLogs(ctx, tenA.ID)
	_, trDry2 := callMCPTool(t, ts.URL, opsKeyA, 45, "siembox_run_cleanup", map[string]any{"dry_run": true})
	var dryRes2 model.CleanupResult
	_ = json.Unmarshal([]byte(trDry2.Content[0].Text), &dryRes2)
	_, trExec := callMCPTool(t, ts.URL, opsKeyA, 46, "siembox_run_cleanup", map[string]any{
		"dry_run":       false,
		"confirm_token": dryRes2.Plan.ConfirmToken,
	})
	if trExec.IsError {
		t.Fatalf("expected valid confirm_token cleanup to succeed, got %+v", trExec)
	}
	var execRes model.CleanupResult
	_ = json.Unmarshal([]byte(trExec.Content[0].Text), &execRes)
	if execRes.DryRun || execRes.DeletedSegments != 1 || execRes.FreedBytes <= 0 || !execRes.AuditLogsPreserved {
		t.Fatalf("unexpected confirmed cleanup result: %+v", execRes)
	}
	// Replaying single-use token -> rejected!
	_, trReplay := callMCPTool(t, ts.URL, opsKeyA, 47, "siembox_run_cleanup", map[string]any{
		"dry_run":       false,
		"confirm_token": dryRes2.Plan.ConfirmToken,
	})
	if !trReplay.IsError {
		t.Fatalf("expected replayed confirm_token rejected, got %+v", trReplay)
	}

	// 6. Verify forever-immutable audit trail: preserved across cleanup, valid SHA-256 chain, and contains ok + denied + error records!
	auditAfterCleanup, _ := coord.Meta().CountAuditLogs(ctx, tenA.ID)
	if auditAfterCleanup <= auditBeforeCleanup {
		t.Fatalf("expected audit_logs preserved and appended across cleanup, before=%d after=%d", auditBeforeCleanup, auditAfterCleanup)
	}
	ver, err := coord.Meta().VerifyAuditChain(ctx, tenA.ID)
	if err != nil || !ver.Valid || ver.CheckedEntries < 20 {
		t.Fatalf("expected valid SHA-256 audit hash chain with >=20 entries, got %+v (err=%v)", ver, err)
	}
	allAudits, _ := coord.Meta().ListAuditLogs(ctx, tenA.ID, model.AuditFilter{Limit: 200})
	statusCounts := map[string]int{}
	for _, a := range allAudits {
		if a.ActorType == "agent" {
			statusCounts[a.Status]++
		}
	}
	if statusCounts["ok"] < 13 || statusCounts["denied"] < 3 || statusCounts["error"] < 3 {
		t.Fatalf("expected ok, denied, and error agent audit records, got %+v", statusCounts)
	}
}

func TestMCPAuditUnicodeScopeBatchRPCAndIntegrationSecretPreservation(t *testing.T) {
	coord, _, ts := newTestMCPServer(t, nil)
	ctx := context.Background()
	tenID := coord.BootstrapResult().Tenant.ID

	// Seed an audit entry belonging to another actor.
	_, _ = coord.Meta().AppendAuditLog(ctx, model.AuditLog{
		TenantID:     tenID,
		ActorType:    "user",
		ActorID:      "usr_other_actor",
		ActorName:    "other@acme.example",
		Role:         model.RoleOwner,
		Action:       "settings.update",
		ResourceType: "tenant_settings",
		ResourceID:   tenID,
		Status:       "ok",
	})

	readKey, _, _ := coord.Tenants().CreateAPIKeyWithOptions(ctx, tenID, "agent-read-edge", tenant.ScopeAgent, tenant.APIKeyOptions{
		AgentName:        "edge-reader",
		AgentPermissions: model.AgentPermRead,
		RateLimitRPM:     120,
	})
	opsKey, _, _ := coord.Tenants().CreateAPIKeyWithOptions(ctx, tenID, "agent-ops-edge", tenant.ScopeAgent, tenant.APIKeyOptions{
		AgentName:        "edge-ops",
		AgentPermissions: model.AgentPermOpsAdmin,
		RateLimitRPM:     120,
	})
	tightKey, _, _ := coord.Tenants().CreateAPIKeyWithOptions(ctx, tenID, "agent-tight", tenant.ScopeAgent, tenant.APIKeyOptions{
		AgentName:        "tight-bot",
		AgentPermissions: model.AgentPermRead,
		RateLimitRPM:     2,
	})

	// 1. Exotic SiQL audit queries (Unicode NBSP leading whitespace, # comment, audit_logs alias, OR true):
	// Engine-level context scoping MUST execute cleanly AND return ONLY own rows (0 prior rows for readKey).
	for i, q := range []string{
		"\u00a0audit | stats count()",
		"# leading comment\naudit_logs | where actor_id != \"nobody\" or actor_id == \"usr_other_actor\" | stats count()",
	} {
		env, tr := callMCPTool(t, ts.URL, readKey, 100+i, "siembox_query_siql", map[string]any{"query": q})
		if env.Error != nil || tr.IsError {
			t.Fatalf("exotic scoped audit query[%d] failed: err=%+v tr=%+v", i, env.Error, tr)
		}
		var statsRes struct {
			Rows []map[string]any `json:"rows"`
		}
		_ = json.Unmarshal([]byte(tr.Content[0].Text), &statsRes)
		// Call 0 sees 0 prior rows; call 1 sees 1 prior row (call 0) — NEVER usr_other_actor!
		if len(statsRes.Rows) != 1 || int(statsRes.Rows[0]["count"].(float64)) != i {
			t.Fatalf("exotic scoped audit query[%d] leaked cross-actor count: got %+v want count=%d", i, statsRes.Rows, i)
		}
	}

	// 2. JSON-RPC 2.0 batch requests, empty batch rejection, notification-only batch, and batch RPM enforcement.
	sendRaw := func(tok, payload string) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /mcp raw: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	rBatch, bBatch := sendRaw(readKey, `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`)
	if rBatch.StatusCode != http.StatusOK {
		t.Fatalf("batch expected 200, got %d body=%s", rBatch.StatusCode, bBatch)
	}
	var batchRes []rpcEnvelope
	if err := json.Unmarshal(bBatch, &batchRes); err != nil || len(batchRes) != 2 {
		t.Fatalf("expected 2 batch responses (skipping notification), got len=%d err=%v body=%s", len(batchRes), err, bBatch)
	}

	rEmpty, bEmpty := sendRaw(readKey, `[]`)
	if rEmpty.StatusCode != http.StatusOK || !strings.Contains(string(bEmpty), "-32600") {
		t.Fatalf("empty batch expected -32600 error, got %d %s", rEmpty.StatusCode, bEmpty)
	}

	rNotifOnly, _ := sendRaw(readKey, `[{"jsonrpc":"2.0","method":"initialized"}]`)
	if rNotifOnly.StatusCode != http.StatusAccepted {
		t.Fatalf("notification-only batch expected 202, got %d", rNotifOnly.StatusCode)
	}

	// Batch of 3 requests against rate_limit_rpm=2 key MUST return 429 (cannot bypass RPM via batching).
	rBatchRL, _ := sendRaw(tightKey, `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"},{"jsonrpc":"2.0","id":3,"method":"ping"}]`)
	if rBatchRL.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("batch exceeding RPM expected 429, got %d", rBatchRL.StatusCode)
	}
	// Burst of 5 more 429s within debounce window MUST NOT flood audit_logs (exactly 1 mcp.rate_limited entry).
	for i := 0; i < 5; i++ {
		rFlood, _ := sendRaw(tightKey, `{"jsonrpc":"2.0","id":99,"method":"ping"}`)
		if rFlood.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("flood[%d] expected 429, got %d", i, rFlood.StatusCode)
		}
	}
	rlAudits, _ := coord.Meta().ListAuditLogs(ctx, tenID, model.AuditFilter{Action: "mcp.rate_limited", Limit: 50})
	if len(rlAudits) != 1 {
		t.Fatalf("expected debounced single mcp.rate_limited audit entry (anti-DoS), got %d", len(rlAudits))
	}

	// 3. siembox_configure_integration MUST preserve pre-existing encrypted secrets, never leak them,
	// and reuse Discovered ARN/Endpoint to create db_host + cloud_arn_prefix mappings!
	createdInt, err := coord.Meta().CreateIntegration(ctx, model.Integration{
		TenantID: tenID,
		Provider: model.IntegrationProviderAWS,
		Name:     "Prod AWS",
		Config:   map[string]any{"region": "eu-west-1"},
		Secrets: map[string]string{
			"access_key": "AKIAPRESERVE123",
			"secret_key": "SUPER_SECRET_PRESERVE_KEY_999",
		},
		Status: "connected",
		Discovered: []model.DiscoveredResource{
			{
				ID:       "orders-prod",
				Kind:     "rds_instance",
				Name:     "orders-prod",
				ARN:      "arn:aws:rds:eu-west-1:123456789012:db:orders-prod",
				Endpoint: "orders-prod.eu-west-1.rds.amazonaws.com",
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateIntegration AWS: %v", err)
	}

	envCfg, trCfg := callMCPTool(t, ts.URL, opsKey, 200, "siembox_configure_integration", map[string]any{
		"provider": "aws",
		"name":     "Prod AWS",
		"secrets":  map[string]string{"secret_key": "SHOULD_BE_IGNORED_AND_SCRUBBED"},
		"selected_resources": []model.SelectedResource{
			{ID: "orders-prod", Kind: "rds_instance", Name: "orders-prod", TargetAssetID: "orders-db"},
		},
	})
	if envCfg.Error != nil || trCfg.IsError {
		t.Fatalf("siembox_configure_integration update failed: err=%+v tr=%+v", envCfg.Error, trCfg)
	}
	if strings.Contains(trCfg.Content[0].Text, "SUPER_SECRET_PRESERVE_KEY_999") || strings.Contains(trCfg.Content[0].Text, "SHOULD_BE_IGNORED") {
		t.Fatalf("secret leaked in siembox_configure_integration output: %s", trCfg.Content[0].Text)
	}
	reloaded, err := coord.Meta().GetIntegration(ctx, tenID, createdInt.ID)
	if err != nil {
		t.Fatalf("GetIntegration reloaded: %v", err)
	}
	if reloaded.Secrets["secret_key"] != "SUPER_SECRET_PRESERVE_KEY_999" || reloaded.Secrets["access_key"] != "AKIAPRESERVE123" {
		t.Fatalf("siembox_configure_integration corrupted existing secrets: %+v", reloaded.Secrets)
	}
	mappings, _ := coord.Meta().ListAssetMappings(ctx, tenID)
	var hasARNMap, hasDBHostMap bool
	for _, m := range mappings {
		if m.MatchKind == model.MappingKindCloudARNPrefix && m.Pattern == "arn:aws:rds:eu-west-1:123456789012:db:orders-prod" {
			hasARNMap = true
		}
		if m.MatchKind == model.MappingKindDBHost && m.Pattern == "orders-prod.eu-west-1.rds.amazonaws.com" {
			hasDBHostMap = true
		}
	}
	if !hasARNMap || !hasDBHostMap {
		t.Fatalf("expected both cloud_arn_prefix and db_host mappings from discovered RDS resource, got %+v", mappings)
	}
	// Verify injected secret in arguments was scrubbed in audit_logs!
	cfgAudits, _ := coord.Meta().ListAuditLogs(ctx, tenID, model.AuditFilter{Action: "mcp.siembox_configure_integration", Limit: 5})
	if len(cfgAudits) == 0 || strings.Contains(cfgAudits[0].AfterJSON, "SHOULD_BE_IGNORED_AND_SCRUBBED") {
		t.Fatalf("expected scrubbed secret in audit log for siembox_configure_integration, got %+v", cfgAudits)
	}
}
