package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siql"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
	"github.com/phr3nzy/siembox/internal/traces"
)

const (
	// ProtocolVersion is the MCP Streamable HTTP specification version advertised by Siembox.
	ProtocolVersion        = "2025-03-26"
	maxMCPBodyBytes        = 4 << 20
	maxMCPBatchSize        = 32
	rateAuditDebounceWin   = 10 * time.Second
)

// PostureProvider supplies live Sitrep and Asset Inspector dossiers (implemented by api.Server).
type PostureProvider interface {
	GetSitrep(ctx context.Context, tenantID, rawRange string) (any, error)
	InspectAsset(ctx context.Context, tenantID, assetType, assetID, rawRange string) (any, error)
}

// Server implements the native Siembox Model Context Protocol (MCP) Streamable HTTP JSON-RPC 2.0 server.
type Server struct {
	coord         *engine.Coordinator
	cfg           *config.Config
	posture       PostureProvider
	rateAuditMu   sync.Mutex
	rateAuditLast map[string]time.Time
}

// NewServer constructs an MCP Server wired to the Siembox Coordinator and optional PostureProvider.
func NewServer(coord *engine.Coordinator, cfg *config.Config, posture PostureProvider) *Server {
	if cfg == nil && coord != nil {
		cfg = coord.Config()
	}
	if cfg == nil {
		cfg = config.Default()
	}
	return &Server{
		coord:         coord,
		cfg:           cfg,
		posture:       posture,
		rateAuditLast: make(map[string]time.Time),
	}
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Permission  string         `json:"x_required_permission"`
	InputSchema map[string]any `json:"inputSchema"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolResult struct {
	Content []mcpTextContent `json:"content"`
	IsError bool             `json:"isError,omitempty"`
}

type mcpResource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

// ServeHTTP handles POST /mcp and OPTIONS /mcp with CORS headers, loopback DNS-rebinding Origin guard,
// scoped Bearer authentication, per-key token-bucket rate limiting, and mandatory audit logging.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		if !s.isAllowedOrigin(origin, r.Host) {
			writeHTTPError(w, http.StatusForbidden, "origin not allowed for /mcp")
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
	}
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version")
	w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id, MCP-Protocol-Version")
	w.Header().Set("MCP-Protocol-Version", ProtocolVersion)

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		writeHTTPError(w, http.StatusMethodNotAllowed, "POST required for /mcp")
		return
	}

	// Authenticate Bearer token (sbx_agt_ agent key or non-demo owner/admin key/session).
	tok := extractBearer(r)
	if tok == "" {
		writeHTTPError(w, http.StatusUnauthorized, "missing Authorization Bearer token")
		return
	}
	p, err := s.coord.Tenants().VerifyToken(r.Context(), tok)
	if err != nil {
		if errors.Is(err, tenant.ErrUnauthorized) {
			writeHTTPError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		writeHTTPError(w, http.StatusInternalServerError, "authentication error")
		return
	}
	if !p.CanUseMCP() {
		writeHTTPError(w, http.StatusForbidden, "token scope cannot access /mcp")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxMCPBodyBytes)
	defer r.Body.Close()

	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeHTTPError(w, http.StatusRequestEntityTooLarge, "request body exceeds 4 MiB limit")
			return
		}
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "parse error: " + err.Error()},
		})
		return
	}
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "parse error: empty request body"},
		})
		return
	}

	// Support JSON-RPC 2.0 batch arrays (MCP 2025-03-26 Streamable HTTP).
	if trimmed[0] == '[' {
		var batch []jsonRPCRequest
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			writeRPC(w, jsonRPCResponse{
				JSONRPC: "2.0",
				Error:   &jsonRPCError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			return
		}
		if len(batch) == 0 {
			writeRPC(w, jsonRPCResponse{
				JSONRPC: "2.0",
				Error:   &jsonRPCError{Code: -32600, Message: "invalid request: empty batch"},
			})
			return
		}
		if len(batch) > maxMCPBatchSize {
			writeRPC(w, jsonRPCResponse{
				JSONRPC: "2.0",
				Error:   &jsonRPCError{Code: -32600, Message: fmt.Sprintf("invalid request: batch exceeds max size %d", maxMCPBatchSize)},
			})
			return
		}

		// Consume one token per request in the batch so batching cannot bypass per-key RPM limits.
		if p.Scope == model.ScopeAgent {
			for range batch {
				if !s.coord.Tenants().AllowAPIKeyRequest(p.KeyID, p.RateLimitRPM) {
					s.recordRateLimitedAudit(r, p)
					w.Header().Set("Retry-After", "1")
					writeHTTPError(w, http.StatusTooManyRequests, "agent key rate limit exceeded")
					return
				}
			}
		}

		sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
		for _, item := range batch {
			if sessionID == "" && item.Method == "initialize" {
				sessionID = newSessionID()
				break
			}
		}
		if sessionID != "" {
			w.Header().Set("Mcp-Session-Id", sessionID)
		}

		responses := make([]jsonRPCResponse, 0, len(batch))
		for _, item := range batch {
			if item.JSONRPC == "" {
				item.JSONRPC = "2.0"
			}
			if isJSONRPCNotification(item) {
				continue
			}
			responses = append(responses, s.dispatchRPC(r, p, item))
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeRPCBatch(w, responses)
		return
	}

	// Single JSON-RPC 2.0 object request.
	if p.Scope == model.ScopeAgent {
		if !s.coord.Tenants().AllowAPIKeyRequest(p.KeyID, p.RateLimitRPM) {
			s.recordRateLimitedAudit(r, p)
			w.Header().Set("Retry-After", "1")
			writeHTTPError(w, http.StatusTooManyRequests, "agent key rate limit exceeded")
			return
		}
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		writeRPC(w, jsonRPCResponse{
			JSONRPC: "2.0",
			Error:   &jsonRPCError{Code: -32700, Message: "parse error: " + err.Error()},
		})
		return
	}
	if req.JSONRPC == "" {
		req.JSONRPC = "2.0"
	}

	sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if sessionID == "" && req.Method == "initialize" {
		sessionID = newSessionID()
	}
	if sessionID != "" {
		w.Header().Set("Mcp-Session-Id", sessionID)
	}

	// JSON-RPC notifications (omitted id) require no response body.
	if isJSONRPCNotification(req) {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	resp := s.dispatchRPC(r, p, req)
	writeRPC(w, resp)
}

func isJSONRPCNotification(req jsonRPCRequest) bool {
	return len(bytes.TrimSpace(req.ID)) == 0
}

func (s *Server) recordRateLimitedAudit(r *http.Request, p *tenant.Principal) {
	if s == nil || p == nil || p.KeyID == "" {
		return
	}
	now := time.Now().UTC()
	s.rateAuditMu.Lock()
	if s.rateAuditLast == nil {
		s.rateAuditLast = make(map[string]time.Time)
	}
	if last, ok := s.rateAuditLast[p.KeyID]; ok && now.Sub(last) < rateAuditDebounceWin {
		s.rateAuditMu.Unlock()
		return
	}
	if len(s.rateAuditLast) >= 4096 {
		clear(s.rateAuditLast)
	}
	s.rateAuditLast[p.KeyID] = now
	s.rateAuditMu.Unlock()

	s.recordAudit(r, p, "mcp.rate_limited", "mcp", p.KeyID, "denied", nil, map[string]any{
		"rate_limit_rpm": p.RateLimitRPM,
	})
}

func (s *Server) dispatchRPC(r *http.Request, p *tenant.Principal, req jsonRPCRequest) jsonRPCResponse {
	switch req.Method {
	case "initialize":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools":     map[string]any{"listChanged": false},
					"resources": map[string]any{"subscribe": false, "listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "siembox-mcp",
					"version": "3.1.1",
				},
			},
		}

	case "ping":
		return jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": allToolDefinitions(),
			},
		}

	case "tools/call":
		var params toolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "invalid tools/call params"},
			}
		}
		return s.handleToolCall(r, p, req.ID, params)

	case "resources/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"resources": []mcpResource{
					{URI: "siembox://posture/sitrep", Name: "Live Posture Sitrep", Description: "Active attack stories, toxic combinations, and 7-pillar security posture", MimeType: "application/json"},
					{URI: "siembox://overview", Name: "Tenant Storage & Signal Overview", Description: "Storage bytes, quota utilization, and ingestion rates", MimeType: "application/json"},
					{URI: "siembox://integrations", Name: "Connected Integrations", Description: "Configured GitHub, GitLab, AWS, and Cloudflare integrations (secrets excluded)", MimeType: "application/json"},
					{URI: "siembox://audit/recent", Name: "Recent Audit Trail", Description: "Hash-chained governance & AI-agent audit log entries", MimeType: "application/json"},
				},
			},
		}

	case "resources/read":
		var params struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.URI) == "" {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "uri is required"},
			}
		}
		return s.handleResourceRead(r, p, req.ID, strings.TrimSpace(params.URI))

	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func (s *Server) handleResourceRead(r *http.Request, p *tenant.Principal, id json.RawMessage, uri string) jsonRPCResponse {
	ctx := r.Context()
	var (
		data any
		err  error
	)
	switch uri {
	case "siembox://posture/sitrep":
		data, err = s.getSitrep(ctx, p.TenantID, "24h")
	case "siembox://overview":
		sum, _ := s.coord.Meta().GetTenantStorageSummary(ctx, p.TenantID)
		rates := s.coord.IngestRateBreakdown(p.TenantID)
		data = map[string]any{
			"tenant_id":   p.TenantID,
			"quota_bytes": s.coord.Tenants().EffectiveQuotaBytes(p.TenantID),
			"storage":     sum,
			"rates":       rates,
		}
	case "siembox://integrations":
		if !p.CanOperate() {
			s.recordAudit(r, p, "mcp.resource_read", "mcp_resource", uri, "denied", nil, map[string]any{"reason": "operator_required"})
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &jsonRPCError{Code: -32003, Message: "permission denied: siembox://integrations requires operator role"},
			}
		}
		list, lErr := s.coord.Meta().ListIntegrations(ctx, p.TenantID)
		err = lErr
		if err == nil {
			for i := range list {
				list[i].Secrets = nil
			}
			data = map[string]any{"integrations": list}
		}
	case "siembox://audit/recent":
		if !p.CanOperate() {
			s.recordAudit(r, p, "mcp.resource_read", "mcp_resource", uri, "denied", nil, map[string]any{"reason": "operator_required"})
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &jsonRPCError{Code: -32003, Message: "permission denied: siembox://audit/recent requires operator role"},
			}
		}
		filter := model.AuditFilter{Limit: 50}
		entries, lErr := s.coord.Meta().ListAuditLogs(ctx, p.TenantID, filter)
		err = lErr
		data = map[string]any{"entries": entries}
	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &jsonRPCError{Code: -32002, Message: fmt.Sprintf("unknown resource uri: %s", uri)},
		}
	}
	if err != nil {
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &jsonRPCError{Code: -32603, Message: err.Error()},
		}
	}
	raw, _ := json.Marshal(data)
	return jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"contents": []map[string]any{{
				"uri":      uri,
				"mimeType": "application/json",
				"text":     string(raw),
			}},
		},
	}
}

// --- Permission Matrix & Tool Dispatch ---

func requiredPermissionForTool(name string) (string, bool) {
	switch name {
	case "siembox_query_siql",
		"siembox_get_posture_sitrep",
		"siembox_inspect_asset",
		"siembox_get_trace",
		"siembox_query_audit_log":
		return model.AgentPermRead, true

	case "siembox_triage_story",
		"siembox_promote_story_to_case",
		"siembox_triage_finding",
		"siembox_trust_baseline":
		return model.AgentPermTriage, true

	case "siembox_link_repo_to_service",
		"siembox_configure_integration",
		"siembox_update_retention",
		"siembox_run_cleanup":
		return model.AgentPermOpsAdmin, true

	default:
		return "", false
	}
}

func permissionRank(perm string) int {
	switch model.NormalizeAgentPermissions(perm) {
	case model.AgentPermOpsAdmin:
		return 3
	case model.AgentPermTriage:
		return 2
	default:
		return 1
	}
}

func principalHasToolPermission(p *tenant.Principal, required string) bool {
	if p == nil || p.IsDemo {
		return false
	}
	if p.Scope != model.ScopeAgent {
		// Non-agent owner/admin/ScopeAdmin holds full MCP access.
		return p.CanAdmin()
	}
	return permissionRank(p.AgentPermissions) >= permissionRank(required)
}

func isReadOnlyAgent(p *tenant.Principal) bool {
	return p != nil && p.Scope == model.ScopeAgent && permissionRank(p.AgentPermissions) < permissionRank(model.AgentPermTriage)
}

func (s *Server) handleToolCall(r *http.Request, p *tenant.Principal, id json.RawMessage, params toolCallParams) jsonRPCResponse {
	toolName := strings.TrimSpace(params.Name)
	reqPerm, known := requiredPermissionForTool(toolName)
	if !known {
		s.recordAudit(r, p, "mcp."+toolName, "mcp_tool", toolName, "denied", nil, map[string]any{"reason": "unknown_tool"})
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("unknown tool: %s", toolName)},
		}
	}

	if !principalHasToolPermission(p, reqPerm) {
		s.recordAudit(r, p, "mcp."+toolName, "mcp_tool", toolName, "denied", nil, map[string]any{
			"required_permission": reqPerm,
			"caller_permission":   p.AgentPermissions,
			"arguments":           rawOrEmptyJSON(params.Arguments),
		})
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error: &jsonRPCError{
				Code:    -32003,
				Message: fmt.Sprintf("permission denied: tool %s requires %s permission", toolName, reqPerm),
			},
		}
	}

	resType, resID, before, out, err := s.executeTool(r.Context(), p, toolName, params.Arguments)
	if err != nil {
		s.recordAudit(r, p, "mcp."+toolName, firstNonEmpty(resType, "mcp_tool"), firstNonEmpty(resID, toolName), "error", before, map[string]any{
			"arguments": rawOrEmptyJSON(params.Arguments),
			"error":     err.Error(),
		})
		errPayload, _ := json.Marshal(map[string]any{"error": err.Error()})
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: mcpToolResult{
				IsError: true,
				Content: []mcpTextContent{{Type: "text", Text: string(errPayload)}},
			},
		}
	}

	s.recordAudit(r, p, "mcp."+toolName, firstNonEmpty(resType, "mcp_tool"), firstNonEmpty(resID, toolName), "ok", before, auditSummaryAfter(toolName, params.Arguments, out))
	rawOut, _ := json.Marshal(out)
	return jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: mcpToolResult{
			Content: []mcpTextContent{{Type: "text", Text: string(rawOut)}},
		},
	}
}

func (s *Server) executeTool(ctx context.Context, p *tenant.Principal, name string, rawArgs json.RawMessage) (resType, resID string, before, out any, err error) {
	if len(rawArgs) == 0 {
		rawArgs = []byte("{}")
	}

	switch name {
	// --- Tier 1: Read ---
	case "siembox_query_siql":
		var args struct {
			Query string `json:"query"`
			Range string `json:"range"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "siql", "", nil, nil, err
		}
		if strings.TrimSpace(args.Query) == "" {
			return "siql", "", nil, nil, errors.New("query is required")
		}
		ast, pErr := siql.Parse(args.Query)
		if pErr != nil {
			return "siql", "", nil, nil, pErr
		}
		execCtx := ctx
		// Enforce actor_id scoping directly at the SQLite query boundary for read-only agent keys
		// before any downstream SiQL stage runs (unbypassable by comments, Unicode whitespace, or aggregates).
		if ast.Source == model.SignalAudit && isReadOnlyAgent(p) {
			execCtx = siql.WithAuditActorScope(ctx, p.KeyID)
		}
		req := model.QueryRequest{Query: args.Query}
		if d := parseOptionalRange(args.Range); d > 0 {
			now := time.Now().UTC()
			req.EndNS = now.UnixNano()
			req.StartNS = now.Add(-d).UnixNano()
		}
		res, qErr := s.coord.SIQL().Execute(execCtx, p.TenantID, req)
		if qErr != nil {
			return "siql", "", nil, nil, qErr
		}
		return "siql", string(res.Signal), nil, res, nil

	case "siembox_get_posture_sitrep":
		var args struct {
			Range string `json:"range"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "posture", "", nil, nil, err
		}
		rng := firstNonEmpty(args.Range, "24h")
		sitrep, sErr := s.getSitrep(ctx, p.TenantID, rng)
		return "posture", "range:" + rng, nil, sitrep, sErr

	case "siembox_inspect_asset":
		var args struct {
			AssetType string `json:"asset_type"`
			AssetID   string `json:"asset_id"`
			Range     string `json:"range"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "asset", "", nil, nil, err
		}
		if strings.TrimSpace(args.AssetType) == "" || strings.TrimSpace(args.AssetID) == "" {
			return "asset", "", nil, nil, errors.New("asset_type and asset_id are required")
		}
		dossier, dErr := s.inspectAsset(ctx, p.TenantID, args.AssetType, args.AssetID, firstNonEmpty(args.Range, "24h"))
		return args.AssetType, args.AssetID, nil, dossier, dErr

	case "siembox_get_trace":
		var args struct {
			TraceID string `json:"trace_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "trace", "", nil, nil, err
		}
		tid := strings.TrimSpace(args.TraceID)
		if tid == "" {
			return "trace", "", nil, nil, errors.New("trace_id is required")
		}
		spans, logs, lErr := s.coord.LookupTrace(ctx, p.TenantID, tid)
		if lErr != nil {
			return "trace", tid, nil, nil, lErr
		}
		if len(spans) == 0 && len(logs) == 0 {
			return "trace", tid, nil, nil, errors.New("trace not found")
		}
		return "trace", tid, nil, traces.BuildWaterfall(spans, logs), nil

	case "siembox_query_audit_log":
		var args struct {
			ActorType string `json:"actor_type"`
			Action    string `json:"action"`
			Limit     int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "audit_log", p.TenantID, nil, nil, err
		}
		limit := args.Limit
		if limit <= 0 {
			limit = 100
		}
		filter := model.AuditFilter{
			ActorType: strings.TrimSpace(args.ActorType),
			Action:    strings.TrimSpace(args.Action),
			Limit:     limit,
		}
		if isReadOnlyAgent(p) {
			filter.ActorID = p.KeyID
		}
		entries, lErr := s.coord.Meta().ListAuditLogs(ctx, p.TenantID, filter)
		if lErr != nil {
			return "audit_log", p.TenantID, nil, nil, lErr
		}
		if entries == nil {
			entries = []model.AuditLog{}
		}
		return "audit_log", p.TenantID, nil, map[string]any{"entries": entries}, nil

	// --- Tier 2: Triage ---
	case "siembox_triage_story":
		var args struct {
			StoryID string `json:"story_id"`
			Status  string `json:"status"`
			Note    string `json:"note"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "attack_story", "", nil, nil, err
		}
		sid := strings.TrimSpace(args.StoryID)
		if sid == "" || strings.TrimSpace(args.Status) == "" {
			return "attack_story", sid, nil, nil, errors.New("story_id and status are required")
		}
		prevStory, _ := s.coord.Meta().GetAttackStory(ctx, p.TenantID, sid)
		var prev any
		if prevStory != nil {
			prev = map[string]any{"status": prevStory.Status}
		}
		updated, uErr := s.coord.Stories().UpdateStatus(ctx, p.TenantID, sid, args.Status)
		if uErr != nil {
			return "attack_story", sid, prev, nil, uErr
		}
		s.coord.BumpCommandEpoch(p.TenantID)
		return "attack_story", sid, prev, map[string]any{"story": updated, "note": strings.TrimSpace(args.Note)}, nil

	case "siembox_promote_story_to_case":
		var args struct {
			StoryID  string `json:"story_id"`
			Assignee string `json:"assignee"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "attack_story", "", nil, nil, err
		}
		sid := strings.TrimSpace(args.StoryID)
		if sid == "" {
			return "attack_story", "", nil, nil, errors.New("story_id is required")
		}
		var prev any
		if prevStory, _ := s.coord.Meta().GetAttackStory(ctx, p.TenantID, sid); prevStory != nil {
			prev = map[string]any{"status": prevStory.Status, "case_id": prevStory.CaseID}
		}
		assignee := firstNonEmpty(args.Assignee, p.AgentName, p.Email, p.KeyID)
		c, cErr := s.coord.Stories().PromoteToCase(ctx, p.TenantID, sid, assignee)
		if cErr != nil {
			return "attack_story", sid, prev, nil, cErr
		}
		s.coord.BumpCommandEpoch(p.TenantID)
		return "attack_story", sid, prev, map[string]any{"case": c}, nil

	case "siembox_triage_finding":
		var args struct {
			FindingID string `json:"finding_id"`
			Status    string `json:"status"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "scan_finding", "", nil, nil, err
		}
		fid := strings.TrimSpace(args.FindingID)
		if fid == "" || strings.TrimSpace(args.Status) == "" {
			return "scan_finding", fid, nil, nil, errors.New("finding_id and status are required")
		}
		var prev any
		if prevFinding, _ := s.coord.Meta().GetScanFinding(ctx, p.TenantID, fid); prevFinding != nil {
			prev = map[string]any{"status": prevFinding.Status}
		}
		if uErr := s.coord.Meta().UpdateFindingStatus(ctx, p.TenantID, fid, args.Status); uErr != nil {
			return "scan_finding", fid, prev, nil, uErr
		}
		s.coord.BumpCommandEpoch(p.TenantID)
		return "scan_finding", fid, prev, map[string]any{"finding_id": fid, "status": args.Status, "ok": true}, nil

	case "siembox_trust_baseline":
		var args struct {
			ScopeKey string `json:"scope_key"`
			Kind     string `json:"kind"`
			Value    string `json:"value"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "tenant_baseline", "", nil, nil, err
		}
		nowNS := time.Now().UTC().UnixNano()
		b, bErr := s.coord.Meta().TrustBaseline(ctx, p.TenantID, args.ScopeKey, args.Kind, args.Value, nowNS)
		if bErr != nil {
			return "tenant_baseline", args.ScopeKey, nil, nil, bErr
		}
		// Resolve matching open behavioral anomaly signals.
		if sigs, sErr := s.coord.Meta().ListSignals(ctx, p.TenantID, model.SignalFilter{
			MinTS: nowNS - int64(24*time.Hour),
			Limit: 500,
		}); sErr == nil {
			for _, sig := range sigs {
				if sig.Status != model.SignalStatusOpen && sig.Status != model.SignalStatusTriaging {
					continue
				}
				if sig.Attrs != nil && sig.Attrs["signal_origin"] == "behavioral_anomaly" &&
					strings.EqualFold(sig.Attrs["baseline_scope"], b.ScopeKey) &&
					strings.EqualFold(sig.Attrs["baseline_kind"], b.Kind) &&
					sig.Attrs["baseline_value"] == b.Value {
					_ = s.coord.Meta().UpdateSignalStatus(ctx, p.TenantID, sig.ID, model.SignalStatusBenign)
				}
			}
		}
		s.coord.BumpCommandEpoch(p.TenantID)
		return "tenant_baseline", b.ScopeKey + "/" + b.Kind, nil, map[string]any{"baseline": b}, nil

	// --- Tier 3: Platform Ops & Setup ---
	case "siembox_link_repo_to_service":
		var args struct {
			MatchKind       string `json:"match_kind"`
			Pattern         string `json:"pattern"`
			TargetAssetType string `json:"target_asset_type"`
			TargetAssetID   string `json:"target_asset_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "asset_mapping", "", nil, nil, err
		}
		mk := firstNonEmpty(args.MatchKind, model.MappingKindRepo)
		tt := firstNonEmpty(args.TargetAssetType, model.AssetTypeService)
		m, mErr := s.coord.Meta().UpsertAssetMapping(ctx, model.AssetMapping{
			TenantID:        p.TenantID,
			MatchKind:       mk,
			Pattern:         args.Pattern,
			TargetAssetType: tt,
			TargetAssetID:   args.TargetAssetID,
		})
		if mErr != nil {
			return "asset_mapping", args.Pattern, nil, nil, mErr
		}
		s.coord.BumpCommandEpoch(p.TenantID)
		return "asset_mapping", m.ID, nil, map[string]any{"mapping": m}, nil

	case "siembox_configure_integration":
		// Strictly metadata & selected_resources ONLY — secret tokens stay write-only via admin API/env.
		var args struct {
			Provider          string                   `json:"provider"`
			Name              string                   `json:"name"`
			SelectedResources []model.SelectedResource `json:"selected_resources"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "integration", "", nil, nil, err
		}
		prov := strings.ToLower(strings.TrimSpace(args.Provider))
		nameStr := strings.TrimSpace(args.Name)
		if !model.ValidIntegrationProvider(prov) {
			return "integration", nameStr, nil, nil, fmt.Errorf("invalid provider %q", args.Provider)
		}
		if nameStr == "" {
			return "integration", "", nil, nil, errors.New("name is required")
		}

		existing, gErr := s.coord.Meta().GetIntegrationByProviderAndName(ctx, p.TenantID, prov, nameStr)
		var saved *model.Integration
		var prev any
		if gErr == nil && existing != nil {
			prev = map[string]any{"selected_count": len(existing.Selected)}
			existing.Selected = args.SelectedResources
			saved, err = s.coord.Meta().UpdateIntegration(ctx, *existing)
		} else if errors.Is(gErr, meta.ErrNotFound) {
			saved, err = s.coord.Meta().CreateIntegration(ctx, model.Integration{
				TenantID: p.TenantID,
				Provider: prov,
				Name:     nameStr,
				Status:   "pending",
				Selected: args.SelectedResources,
			})
		} else {
			return "integration", nameStr, nil, nil, gErr
		}
		if err != nil {
			return "integration", nameStr, prev, nil, err
		}

		// Auto-sync repo/ARN/WAF/DB mappings from selected_resources (reusing discovered ARNs/endpoints when present).
		discoveredByID := make(map[string]model.DiscoveredResource, len(saved.Discovered))
		for _, d := range saved.Discovered {
			discoveredByID[d.ID] = d
			if d.Name != "" {
				discoveredByID[d.Name] = d
			}
		}
		synced := 0
		for _, sel := range args.SelectedResources {
			if strings.TrimSpace(sel.TargetAssetID) == "" {
				continue
			}
			kind := strings.ToLower(strings.TrimSpace(sel.Kind))
			disc, hasDisc := discoveredByID[sel.ID]
			if !hasDisc && sel.Name != "" {
				disc, hasDisc = discoveredByID[sel.Name]
			}
			targetType := firstNonEmpty(sel.TargetAssetType, model.AssetTypeService)
			var toUpsert []model.AssetMapping
			switch kind {
			case "repo", "":
				if pat := firstNonEmpty(sel.Name, disc.Name, sel.ID); pat != "" {
					toUpsert = append(toUpsert, model.AssetMapping{
						TenantID:        p.TenantID,
						MatchKind:       model.MappingKindRepo,
						Pattern:         pat,
						TargetAssetType: targetType,
						TargetAssetID:   sel.TargetAssetID,
					})
				}
			case "waf_webacl":
				if pat := firstNonEmpty(disc.ARN, sel.ID, sel.Name); pat != "" {
					toUpsert = append(toUpsert, model.AssetMapping{
						TenantID:        p.TenantID,
						MatchKind:       model.MappingKindWAFWebACL,
						Pattern:         pat,
						TargetAssetType: targetType,
						TargetAssetID:   sel.TargetAssetID,
					})
				}
			case "ecs_service", "rds_instance", "elasticache":
				if kind != "ecs_service" && sel.TargetAssetType == "" {
					targetType = model.AssetTypeDatastore
				}
				if arn := firstNonEmpty(disc.ARN, sel.ID); strings.HasPrefix(strings.ToLower(arn), "arn:") {
					toUpsert = append(toUpsert, model.AssetMapping{
						TenantID:        p.TenantID,
						MatchKind:       model.MappingKindCloudARNPrefix,
						Pattern:         arn,
						TargetAssetType: targetType,
						TargetAssetID:   sel.TargetAssetID,
					})
				}
				if disc.Endpoint != "" && (kind == "rds_instance" || kind == "elasticache") {
					toUpsert = append(toUpsert, model.AssetMapping{
						TenantID:        p.TenantID,
						MatchKind:       model.MappingKindDBHost,
						Pattern:         disc.Endpoint,
						TargetAssetType: model.AssetTypeDatastore,
						TargetAssetID:   sel.TargetAssetID,
					})
				}
			}
			for _, m := range toUpsert {
				if _, uErr := s.coord.Meta().UpsertAssetMapping(ctx, m); uErr == nil {
					synced++
				}
			}
		}
		if synced > 0 {
			s.coord.BumpCommandEpoch(p.TenantID)
		}
		saved.Secrets = nil
		return "integration", saved.ID, prev, map[string]any{"integration": saved, "synced_mappings": synced}, nil

	case "siembox_update_retention":
		var args struct {
			LogsDays    *int   `json:"logs_days"`
			SpansDays   *int   `json:"spans_days"`
			MetricsDays *int   `json:"metrics_days"`
			QuotaBytes  *int64 `json:"quota_bytes"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "tenant_settings", p.TenantID, nil, nil, err
		}

		logsDays := s.cfg.RetentionLogsDays
		if logsDays <= 0 {
			logsDays = 30
		}
		metricsDays := s.cfg.RetentionMetricsDays
		if metricsDays <= 0 {
			metricsDays = 90
		}
		ts := model.TenantSettings{
			TenantID:             p.TenantID,
			RetentionLogsDays:    logsDays,
			RetentionSpansDays:   logsDays,
			RetentionMetricsDays: metricsDays,
		}
		if cur, cErr := s.coord.Meta().GetTenantSettings(ctx, p.TenantID); cErr == nil && cur != nil {
			ts = *cur
		}
		platformQuota := s.cfg.TenantDiskQuotaBytes
		if platformQuota <= 0 {
			platformQuota = 10 << 30
		}
		curQuota := s.coord.Tenants().EffectiveQuotaBytes(p.TenantID)
		prev := map[string]any{
			"logs_days":    ts.RetentionLogsDays,
			"spans_days":   ts.RetentionSpansDays,
			"metrics_days": ts.RetentionMetricsDays,
			"quota_bytes":  curQuota,
		}

		if args.LogsDays != nil {
			if *args.LogsDays < 1 || *args.LogsDays > 3650 {
				return "tenant_settings", p.TenantID, prev, nil, errors.New("logs_days must be between 1 and 3650")
			}
			ts.RetentionLogsDays = *args.LogsDays
		}
		if args.SpansDays != nil {
			if *args.SpansDays < 1 || *args.SpansDays > 3650 {
				return "tenant_settings", p.TenantID, prev, nil, errors.New("spans_days must be between 1 and 3650")
			}
			ts.RetentionSpansDays = *args.SpansDays
		}
		if args.MetricsDays != nil {
			if *args.MetricsDays < 1 || *args.MetricsDays > 3650 {
				return "tenant_settings", p.TenantID, prev, nil, errors.New("metrics_days must be between 1 and 3650")
			}
			ts.RetentionMetricsDays = *args.MetricsDays
		}
		effectiveQuota := curQuota
		clamped := false
		if args.QuotaBytes != nil {
			if *args.QuotaBytes <= 0 {
				return "tenant_settings", p.TenantID, prev, nil, errors.New("quota_bytes must be > 0")
			}
			effectiveQuota = *args.QuotaBytes
			if effectiveQuota > platformQuota {
				effectiveQuota = platformQuota
				clamped = true
			}
			if qErr := s.coord.Meta().UpdateTenantQuota(ctx, p.TenantID, effectiveQuota); qErr != nil {
				return "tenant_settings", p.TenantID, prev, nil, qErr
			}
		}

		saved, sErr := s.coord.Meta().UpsertTenantSettings(ctx, ts)
		if sErr != nil {
			return "tenant_settings", p.TenantID, prev, nil, sErr
		}
		saved.QuotaBytes = effectiveQuota
		saved.PlatformQuotaBytes = platformQuota
		return "tenant_settings", p.TenantID, prev, map[string]any{
			"tenant_settings": saved,
			"quota_clamped":   clamped,
		}, nil

	case "siembox_run_cleanup":
		var args struct {
			DryRun       *bool  `json:"dry_run"`
			ConfirmToken string `json:"confirm_token"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "storage", p.TenantID, nil, nil, err
		}
		dryRun := true
		if args.DryRun != nil {
			dryRun = *args.DryRun
		}
		actorID := mcpActorID(p)
		res, cErr := s.coord.RunTenantCleanup(ctx, p.TenantID, actorID, dryRun, args.ConfirmToken, time.Now().UTC())
		if cErr != nil {
			return "storage", p.TenantID, nil, nil, cErr
		}
		return "storage", p.TenantID, nil, res, nil

	default:
		return "mcp_tool", name, nil, nil, fmt.Errorf("unknown tool %s", name)
	}
}

func (s *Server) getSitrep(ctx context.Context, tenantID, rawRange string) (any, error) {
	if s.posture != nil {
		return s.posture.GetSitrep(ctx, tenantID, rawRange)
	}
	stories, _ := s.coord.Meta().ListAttackStories(ctx, tenantID, model.StoryFilter{Status: "active", Limit: 100})
	if stories == nil {
		stories = []model.AttackStory{}
	}
	scanSum, _ := s.coord.Meta().GetScanSummary(ctx, tenantID)
	return map[string]any{
		"range":        rawRange,
		"generated_at": time.Now().UTC().UnixNano(),
		"stories":      stories,
		"scan_summary": scanSum,
	}, nil
}

func (s *Server) inspectAsset(ctx context.Context, tenantID, assetType, assetID, rawRange string) (any, error) {
	if s.posture != nil {
		return s.posture.InspectAsset(ctx, tenantID, assetType, assetID, rawRange)
	}
	asset, _ := s.coord.Meta().GetRuntimeAsset(ctx, tenantID, assetType, assetID)
	mappings, _ := s.coord.Meta().ListAssetMappings(ctx, tenantID)
	return map[string]any{
		"asset_type": assetType,
		"asset_id":   assetID,
		"asset":      asset,
		"mappings":   mappings,
	}, nil
}

func (s *Server) recordAudit(r *http.Request, p *tenant.Principal, action, resourceType, resourceID, status string, before, after any) {
	if s == nil || s.coord == nil || s.coord.Meta() == nil || p == nil || p.TenantID == "" {
		return
	}
	actorType := "api_key"
	actorID := p.KeyID
	actorName := p.KeyID
	role := firstNonEmpty(p.Role, string(p.Scope))
	if p.Scope == model.ScopeAgent {
		actorType = "agent"
		actorID = p.KeyID
		actorName = firstNonEmpty(p.AgentName, p.KeyID)
		role = model.NormalizeAgentPermissions(p.AgentPermissions)
	} else if p.UserID != "" {
		actorType = "user"
		actorID = p.UserID
		actorName = p.Email
		role = p.Role
	}

	var beforeStr, afterStr string
	if before != nil {
		if b, err := json.Marshal(before); err == nil {
			beforeStr = string(b)
		}
	}
	if after != nil {
		if b, err := json.Marshal(after); err == nil {
			afterStr = string(b)
		}
	}

	ip := ""
	if r != nil {
		ip = strings.TrimSpace(r.RemoteAddr)
		if h, _, err := net.SplitHostPort(ip); err == nil {
			ip = h
		}
	}
	ctx := context.Background()
	if r != nil {
		ctx = context.WithoutCancel(r.Context())
	}
	_, _ = s.coord.Meta().AppendAuditLog(ctx, model.AuditLog{
		TenantID:     p.TenantID,
		Timestamp:    time.Now().UTC().UnixNano(),
		ActorType:    actorType,
		ActorID:      actorID,
		ActorName:    actorName,
		Role:         role,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Status:       status,
		IP:           ip,
		BeforeJSON:   beforeStr,
		AfterJSON:    afterStr,
	})
}

func auditSummaryAfter(toolName string, rawArgs json.RawMessage, out any) map[string]any {
	summary := map[string]any{
		"arguments": rawOrEmptyJSON(rawArgs),
	}
	switch toolName {
	case "siembox_run_cleanup":
		if cr, ok := out.(*model.CleanupResult); ok && cr != nil {
			summary["dry_run"] = cr.DryRun
			summary["deleted_segments"] = cr.DeletedSegments
			summary["compacted_segments"] = cr.CompactedSegments
			summary["freed_bytes"] = cr.FreedBytes
			summary["reclaimable_bytes"] = cr.Plan.ReclaimableBytes
			summary["audit_logs_preserved"] = cr.AuditLogsPreserved
		}
	case "siembox_update_retention":
		if m, ok := out.(map[string]any); ok {
			if ts, ok := m["tenant_settings"].(*model.TenantSettings); ok && ts != nil {
				summary["logs_days"] = ts.RetentionLogsDays
				summary["spans_days"] = ts.RetentionSpansDays
				summary["metrics_days"] = ts.RetentionMetricsDays
				summary["quota_bytes"] = ts.QuotaBytes
			}
			if clamped, ok := m["quota_clamped"].(bool); ok {
				summary["quota_clamped"] = clamped
			}
		}
	case "siembox_promote_story_to_case":
		if m, ok := out.(map[string]any); ok {
			if c, ok := m["case"].(*model.Case); ok && c != nil {
				summary["case_id"] = c.ID
				summary["assignee"] = c.Assignee
			}
		}
	case "siembox_triage_story":
		if m, ok := out.(map[string]any); ok {
			if st, ok := m["story"].(*model.AttackStory); ok && st != nil {
				summary["status"] = st.Status
			}
		}
	case "siembox_configure_integration":
		if m, ok := out.(map[string]any); ok {
			if synced, ok := m["synced_mappings"].(int); ok {
				summary["synced_mappings"] = synced
			}
		}
	}
	return summary
}

func (s *Server) isAllowedOrigin(origin, reqHost string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	// Loopback browser origins are only permitted when the request Host is also loopback.
	if isLoopbackHost(u.Hostname()) {
		return isLoopbackHost(extractHostOnly(reqHost))
	}
	// Non-loopback browser origins must explicitly match AllowedOrigins. Never trust matching
	// Origin.Host == reqHost alone, because DNS rebinding to 127.0.0.1 forges both headers.
	allowed := s.cfg.AllowedOrigins
	if len(allowed) == 0 {
		allowed = config.DefaultAllowedOrigins()
	}
	normOrigin := strings.TrimRight(origin, "/")
	for _, a := range allowed {
		if strings.EqualFold(strings.TrimRight(strings.TrimSpace(a), "/"), normOrigin) {
			return true
		}
	}
	return false
}

func extractHostOnly(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return false
}

func extractBearer(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) >= 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return auth
}

func mcpActorID(p *tenant.Principal) string {
	if p == nil {
		return ""
	}
	if p.UserID != "" {
		return "user:" + p.UserID
	}
	if p.KeyID != "" {
		return "key:" + p.KeyID
	}
	return "scope:" + string(p.Scope)
}

func parseOptionalRange(raw string) time.Duration {
	r := strings.ToLower(strings.TrimSpace(raw))
	if r == "" {
		return 0
	}
	switch r {
	case "15m":
		return 15 * time.Minute
	case "1h":
		return time.Hour
	case "6h":
		return 6 * time.Hour
	case "24h":
		return 24 * time.Hour
	case "7d":
		return 7 * 24 * time.Hour
	case "30d":
		return 30 * 24 * time.Hour
	default:
		if d, err := time.ParseDuration(r); err == nil && d > 0 {
			return d
		}
		return 0
	}
}

func newSessionID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "mcp_" + hex.EncodeToString(b)
}

func rawOrEmptyJSON(raw json.RawMessage) any {
	if len(raw) == 0 {
		return map[string]any{}
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return string(raw)
	}
	return parsed
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func writeRPC(w http.ResponseWriter, resp jsonRPCResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func writeRPCBatch(w http.ResponseWriter, resps []jsonRPCResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resps)
}

func writeHTTPError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func allToolDefinitions() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "siembox_query_siql",
			Description: "Execute a SiQL query across logs, spans, metrics, signals, findings, stories, or audit.",
			Permission:  model.AgentPermRead,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"query"},
				"properties": map[string]any{
					"query": map[string]any{"type": "string", "description": "SiQL query string"},
					"range": map[string]any{"type": "string", "description": "Optional lookback window (15m, 1h, 24h, 7d)"},
				},
			},
		},
		{
			Name:        "siembox_get_posture_sitrep",
			Description: "Retrieve live Attack Stories, Toxic Combinations, 7-pillar security posture, and container drift counts.",
			Permission:  model.AgentPermRead,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"range": map[string]any{"type": "string", "description": "Window: 1h, 24h, or 7d"},
				},
			},
		},
		{
			Name:        "siembox_inspect_asset",
			Description: "Inspect full Code-to-Runtime Asset Inspector dossier (containers, drift, LoC findings, egress/TLS, traces, stories).",
			Permission:  model.AgentPermRead,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"asset_type", "asset_id"},
				"properties": map[string]any{
					"asset_type": map[string]any{"type": "string"},
					"asset_id":   map[string]any{"type": "string"},
					"range":      map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "siembox_get_trace",
			Description: "Retrieve a distributed trace waterfall with spans and correlated logs.",
			Permission:  model.AgentPermRead,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"trace_id"},
				"properties": map[string]any{
					"trace_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "siembox_query_audit_log",
			Description: "Query the immutable SHA-256 hash-chained audit trail (own actions for read keys, full tenant for triage/ops_admin).",
			Permission:  model.AgentPermRead,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"actor_type": map[string]any{"type": "string"},
					"action":     map[string]any{"type": "string"},
					"limit":      map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "siembox_triage_story",
			Description: "Update an Attack Story status (investigating, contained, or false_positive) with an optional note.",
			Permission:  model.AgentPermTriage,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"story_id", "status"},
				"properties": map[string]any{
					"story_id": map[string]any{"type": "string"},
					"status":   map[string]any{"type": "string", "enum": []string{"investigating", "contained", "false_positive"}},
					"note":     map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "siembox_promote_story_to_case",
			Description: "Promote an Attack Story into a tracked incident Case.",
			Permission:  model.AgentPermTriage,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"story_id"},
				"properties": map[string]any{
					"story_id": map[string]any{"type": "string"},
					"assignee": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "siembox_triage_finding",
			Description: "Update a CI/CD security finding status (triaging, accepted_risk, false_positive, resolved).",
			Permission:  model.AgentPermTriage,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"finding_id", "status"},
				"properties": map[string]any{
					"finding_id": map[string]any{"type": "string"},
					"status":     map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "siembox_trust_baseline",
			Description: "Approve a legitimate outbound egress destination or TLS CA issuer baseline.",
			Permission:  model.AgentPermTriage,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"scope_key", "kind", "value"},
				"properties": map[string]any{
					"scope_key": map[string]any{"type": "string"},
					"kind":      map[string]any{"type": "string"},
					"value":     map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "siembox_link_repo_to_service",
			Description: "Bind a repository, WAF WebACL, host, or cloud ARN to a running service or datastore.",
			Permission:  model.AgentPermOpsAdmin,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"pattern", "target_asset_id"},
				"properties": map[string]any{
					"match_kind":        map[string]any{"type": "string"},
					"pattern":           map[string]any{"type": "string"},
					"target_asset_type": map[string]any{"type": "string"},
					"target_asset_id":   map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "siembox_configure_integration",
			Description: "Configure monitored GitHub/GitLab/AWS/Cloudflare resources (metadata and selections only; never handles secret tokens).",
			Permission:  model.AgentPermOpsAdmin,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"provider", "name", "selected_resources"},
				"properties": map[string]any{
					"provider":           map[string]any{"type": "string"},
					"name":               map[string]any{"type": "string"},
					"selected_resources": map[string]any{"type": "array"},
				},
			},
		},
		{
			Name:        "siembox_update_retention",
			Description: "Tune per-signal retention days and storage quota guardrail (strictly clamped <= platform ceiling).",
			Permission:  model.AgentPermOpsAdmin,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"logs_days":    map[string]any{"type": "integer"},
					"spans_days":   map[string]any{"type": "integer"},
					"metrics_days": map[string]any{"type": "integer"},
					"quota_bytes":  map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "siembox_run_cleanup",
			Description: "Safety-gated storage compaction and retention pruning. Run with dry_run=true to obtain a 5m single-use confirm_token before dry_run=false. Never prunes audit_logs.",
			Permission:  model.AgentPermOpsAdmin,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"dry_run":       map[string]any{"type": "boolean"},
					"confirm_token": map[string]any{"type": "string"},
				},
			},
		},
	}
}
