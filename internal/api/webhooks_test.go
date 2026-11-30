package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/tenant"
)

func TestWebhookAdminOnlySSRFBlockAndBearerURLMasking(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(dir)
	cfg.DemoWorkspace = true
	cfg.AllowPrivateWebhooks = false
	coord, _, ts := startTestServer(t, cfg)
	defer func() {
		ts.Close()
		_ = coord.Close()
	}()

	ctx := context.Background()
	ten, err := coord.Tenants().CreateTenant(ctx, "sec-org", "Sec Org")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	adminKey, _, err := coord.Tenants().CreateAPIKey(ctx, ten.ID, "admin", tenant.ScopeAdmin)
	if err != nil {
		t.Fatalf("CreateAPIKey admin: %v", err)
	}
	queryKey, _, err := coord.Tenants().CreateAPIKey(ctx, ten.ID, "query", tenant.ScopeQuery)
	if err != nil {
		t.Fatalf("CreateAPIKey query: %v", err)
	}

	// 1. Read-only demo session (no auth header -> ScopeReadOnlyDemo) and ScopeQuery MUST receive 403 on GET/POST!
	resp, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/webhooks", "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for demo workspace on GET /admin/webhooks, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/webhooks", queryKey, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for ScopeQuery on GET /admin/webhooks, got %d", resp.StatusCode)
	}

	// 2. Admin POST targeting IMDS or loopback MUST return 400 when AllowPrivateWebhooks == false.
	for _, ssrfURL := range []string{"http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:9999/hook"} {
		resp, body := doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/webhooks", adminKey, map[string]any{
			"name":     "ssrf-test",
			"provider": "generic",
			"url":      ssrfURL,
		})
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 SSRF block for %s, got %d (%s)", ssrfURL, resp.StatusCode, string(body))
		}
	}

	// 3. Admin POST with Slack URL succeeds; GET masks bearer token segment and omits secret!
	resp, body := doJSON(t, http.MethodPost, ts.URL+"/api/v1/admin/webhooks", adminKey, map[string]any{
		"name":         "SecOps Slack",
		"provider":     "slack",
		"url":          "https://hooks.slack.com/services/T12345/B67890/SuperSecretToken",
		"secret":       "top-secret-hmac",
		"min_severity": "high",
		"events":       []string{"attack_story", "behavioral_anomaly"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating Slack webhook, got %d (%s)", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), "SuperSecretToken") || strings.Contains(string(body), "top-secret-hmac") {
		t.Fatalf("SECURITY BUG: raw webhook token or secret returned on POST: %s", string(body))
	}

	resp, body = doJSON(t, http.MethodGet, ts.URL+"/api/v1/admin/webhooks", adminKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /admin/webhooks status=%d body=%s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), "SuperSecretToken") || strings.Contains(string(body), "top-secret-hmac") {
		t.Fatalf("SECURITY BUG: raw webhook token or secret returned on GET: %s", string(body))
	}
	var listResp struct {
		Webhooks []model.AlertWebhook `json:"webhooks"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil || len(listResp.Webhooks) != 1 {
		t.Fatalf("expected 1 webhook, got %+v (err=%v)", listResp, err)
	}
	wh := listResp.Webhooks[0]
	if wh.URL != "https://hooks.slack.com/services/T12345/B67890/***" || wh.Secret != "" || !wh.HasSecret {
		t.Fatalf("unexpected masked webhook response: %+v", wh)
	}

	// Delete succeeds for admin.
	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/admin/webhooks/"+wh.ID, adminKey, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on DELETE /admin/webhooks/{id}, got %d", resp.StatusCode)
	}
}
