package mcp_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/phr3nzy/siembox/internal/model"
)

func TestMCPResourcesReadRequiresCanOperate(t *testing.T) {
	coord, _, ts := newTestMCPServer(t, nil)
	ctx := context.Background()
	boot := coord.BootstrapResult()
	tenID := boot.Tenant.ID

	_, _ = coord.Tenants().CreateUser(ctx, tenID, "owner@acme.io", "OwnerPass123!", model.RoleOwner)
	rLogin, bLogin := httpJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]string{
		"email":    "owner@acme.io",
		"password": "OwnerPass123!",
	})
	if rLogin.StatusCode != 200 {
		t.Fatalf("owner login failed: %d %s", rLogin.StatusCode, bLogin)
	}
	var loginOut struct{ Token string `json:"token"` }
	_ = json.Unmarshal(bLogin, &loginOut)
	ownerTok := loginOut.Token

	// Mint an ops_admin ScopeAgent key: CanOperate() is STILL false for ScopeAgent.
	rKey, bKey := httpJSON(t, "POST", ts.URL+"/api/v1/admin/keys", ownerTok, map[string]any{
		"name":              "ops-agent",
		"scope":             model.ScopeAgent,
		"agent_name":        "ops-bot",
		"agent_permissions": model.AgentPermOpsAdmin,
	})
	if rKey.StatusCode != 201 {
		t.Fatalf("mint ops agent key failed: %d %s", rKey.StatusCode, bKey)
	}
	var minted struct{ PlainKey string `json:"plain_key"` }
	_ = json.Unmarshal(bKey, &minted)

	for _, uri := range []string{"siembox://integrations", "siembox://audit/recent"} {
		_, envAgt, _ := postMCP(t, ts.URL, minted.PlainKey, map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "resources/read",
			"params":  map[string]string{"uri": uri},
		}, nil)
		if envAgt.Error == nil || envAgt.Error.Code != -32003 {
			t.Fatalf("expected -32003 for ScopeAgent reading %s, got err=%+v res=%s", uri, envAgt.Error, envAgt.Result)
		}

		_, envOwn, _ := postMCP(t, ts.URL, ownerTok, map[string]any{
			"jsonrpc": "2.0",
			"id":      2,
			"method":  "resources/read",
			"params":  map[string]string{"uri": uri},
		}, nil)
		if envOwn.Error != nil {
			t.Fatalf("expected owner (CanOperate) to read %s, got err=%+v", uri, envOwn.Error)
		}
	}
}
