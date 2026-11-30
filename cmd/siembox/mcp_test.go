package main

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestCLIMCPStdioBridgeRoundTrip(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.SingleOrg = true
	cfg.DemoWorkspace = false
	cfg.FlushInterval = time.Hour

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	defer func() { _ = coord.Close() }()

	ctx := context.Background()
	if err := coord.Start(ctx); err != nil {
		t.Fatalf("coord.Start: %v", err)
	}

	srv := api.NewServer(coord, cfg)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tenID := coord.BootstrapResult().Tenant.ID

	// Seed an active attack story so siembox_get_posture_sitrep returns rich structured data.
	nowNS := time.Now().UTC().UnixNano()
	_ = coord.Meta().UpsertAttackStory(ctx, model.AttackStory{
		ID:               "story_cli_bridge_1",
		TenantID:         tenID,
		ClusterKey:       "ck_cli_bridge_1",
		Title:            "Suspicious outbound egress from billing-worker",
		Severity:         "critical",
		Status:           model.StoryStatusOpen,
		PrimaryActor:     "198.51.100.77",
		AffectedServices: []string{"billing-worker"},
		FirstSeenTS:      nowNS - int64(5*time.Minute),
		LastSeenTS:       nowNS,
		SignalCount:      4,
	})

	agentKey, _, err := coord.Tenants().CreateAPIKeyWithOptions(ctx, tenID, "cli-bridge-agent", tenant.ScopeAgent, tenant.APIKeyOptions{
		AgentName:        "claude-code-local",
		AgentPermissions: model.AgentPermRead,
		RateLimitRPM:     120,
	})
	if err != nil {
		t.Fatalf("CreateAPIKeyWithOptions: %v", err)
	}

	// Feed initialize, a notification (no id -> zero stdout output), tools/list, and tools/call over stdin.
	stdinPayload := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test-client","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"siembox_get_posture_sitrep","arguments":{"range":"24h"}}}`,
		"",
	}, "\n")

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	root := newRootCmd()
	root.SetIn(strings.NewReader(stdinPayload))
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"mcp", "--url", ts.URL, "--api-key", agentKey})

	if err := root.ExecuteContext(ctx); err != nil {
		t.Fatalf("siembox mcp failed: %v (stderr=%s)", err, stderr.String())
	}

	// Stdout MUST contain EXACTLY 3 compact NDJSON JSON-RPC 2.0 lines (zero stray noise, zero notification reply).
	rawLines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if len(rawLines) != 3 {
		t.Fatalf("expected exact 3 JSON-RPC response lines, got %d:\n%s", len(rawLines), stdout.String())
	}

	// Line 1: initialize
	var r1 struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Result  struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(rawLines[0]), &r1); err != nil {
		t.Fatalf("invalid JSON line 1: %v (%s)", err, rawLines[0])
	}
	if r1.JSONRPC != "2.0" || r1.ID != 1 || r1.Result.ProtocolVersion != mcp.ProtocolVersion || r1.Result.ServerInfo.Name != "siembox-mcp" {
		t.Fatalf("unexpected initialize response: %+v", r1)
	}

	// Line 2: tools/list (all 13 tools)
	var r2 struct {
		ID     int `json:"id"`
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(rawLines[1]), &r2); err != nil {
		t.Fatalf("invalid JSON line 2: %v (%s)", err, rawLines[1])
	}
	if r2.ID != 2 || len(r2.Result.Tools) != 13 {
		t.Fatalf("expected 13 tools in tools/list, got id=%d count=%d", r2.ID, len(r2.Result.Tools))
	}

	// Line 3: tools/call siembox_get_posture_sitrep
	var r3 struct {
		ID     int `json:"id"`
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(rawLines[2]), &r3); err != nil {
		t.Fatalf("invalid JSON line 3: %v (%s)", err, rawLines[2])
	}
	if r3.ID != 3 || r3.Result.IsError || len(r3.Result.Content) == 0 || !strings.Contains(r3.Result.Content[0].Text, "story_cli_bridge_1") {
		t.Fatalf("unexpected sitrep tool response: %+v", r3)
	}

	// Verify unauthorized HTTP response is cleanly translated into a JSON-RPC error frame without corrupting stdout.
	var errOut bytes.Buffer
	if err := RunStdioBridge(ctx, strings.NewReader(`{"jsonrpc":"2.0","id":99,"method":"ping"}`+"\n"), &errOut, ts.Client(), ts.URL, "sbx_agt_invalid_key"); err != nil {
		t.Fatalf("RunStdioBridge invalid key returned err: %v", err)
	}
	var errFrame struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Error   *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(errOut.Bytes()), &errFrame); err != nil {
		t.Fatalf("invalid JSON-RPC error frame on HTTP 401: %v (%s)", err, errOut.String())
	}
	if errFrame.ID != 99 || errFrame.Error == nil || !strings.Contains(errFrame.Error.Message, "401") {
		t.Fatalf("expected JSON-RPC error frame with HTTP 401, got %+v", errFrame)
	}

	// Verify the bridged tool call wrote a valid hash-chained audit entry.
	audits, err := coord.Meta().ListAuditLogs(ctx, tenID, model.AuditFilter{Action: "mcp.siembox_get_posture_sitrep", Limit: 10})
	if err != nil || len(audits) == 0 || audits[0].ActorName != "claude-code-local" || audits[0].Status != "ok" {
		t.Fatalf("expected audited claude-code-local MCP call, got %+v (err=%v)", audits, err)
	}
	ver, err := coord.Meta().VerifyAuditChain(ctx, tenID)
	if err != nil || !ver.Valid {
		t.Fatalf("expected valid audit chain after CLI MCP bridge, got %+v (err=%v)", ver, err)
	}
}

func TestCLIUsersCreateOfflineAndOnline(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.SingleOrg = true
	cfg.DemoWorkspace = false
	cfg.FlushInterval = time.Hour

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		t.Fatalf("NewCoordinator: %v", err)
	}
	ctx := context.Background()
	if err := coord.Start(ctx); err != nil {
		t.Fatalf("coord.Start: %v", err)
	}
	boot := coord.BootstrapResult()
	srv := api.NewServer(coord, cfg)
	ts := httptest.NewServer(srv.Handler())

	// 1. Online mode: siembox users create --url <url>/ --token <bootstrapAdminKey> --role owner
	var onlineOut bytes.Buffer
	rootOnline := newRootCmd()
	rootOnline.SetOut(&onlineOut)
	rootOnline.SetErr(&onlineOut)
	rootOnline.SetArgs([]string{
		"users", "create",
		"--url", ts.URL + "/",
		"--token", boot.AdminAPIKey,
		"--email", "cli-owner@acme.example",
		"--password", "CliOwnerPass123!",
		"--role", "owner",
	})
	if err := rootOnline.ExecuteContext(ctx); err != nil {
		t.Fatalf("siembox users create online failed: %v (out=%s)", err, onlineOut.String())
	}
	if !strings.Contains(onlineOut.String(), "cli-owner@acme.example") {
		t.Fatalf("expected cli-owner@acme.example in online output, got %s", onlineOut.String())
	}
	if _, _, err := coord.Tenants().AuthenticateUserInTenant(ctx, "default", "cli-owner@acme.example", "CliOwnerPass123!"); err != nil {
		t.Fatalf("online-created user failed to authenticate: %v", err)
	}

	ts.Close()
	_ = coord.Close()

	// 2. Offline mode: siembox users create --data-dir <dir> --tenant default --role analyst
	t.Setenv("SIEMBOX_TOKEN", "")
	t.Setenv("SIEMBOX_API_KEY", "")
	var offlineOut bytes.Buffer
	rootOffline := newRootCmd()
	rootOffline.SetOut(&offlineOut)
	rootOffline.SetErr(&offlineOut)
	rootOffline.SetArgs([]string{
		"users", "create",
		"--data-dir", dir,
		"--tenant", "default",
		"--email", "cli-analyst@acme.example",
		"--password", "CliAnalystPass123!",
		"--role", "analyst",
	})
	if err := rootOffline.ExecuteContext(ctx); err != nil {
		t.Fatalf("siembox users create offline failed: %v (out=%s)", err, offlineOut.String())
	}
	if !strings.Contains(offlineOut.String(), "cli-analyst@acme.example") {
		t.Fatalf("expected cli-analyst@acme.example in offline output, got %s", offlineOut.String())
	}

	store, svc, err := openLocalTenantService(dir)
	if err != nil {
		t.Fatalf("openLocalTenantService: %v", err)
	}
	defer store.Close()
	u, _, err := svc.AuthenticateUserInTenant(ctx, "default", "cli-analyst@acme.example", "CliAnalystPass123!")
	if err != nil || u.Role != model.RoleAnalyst {
		t.Fatalf("offline-created analyst failed auth: u=%+v err=%v", u, err)
	}
}
