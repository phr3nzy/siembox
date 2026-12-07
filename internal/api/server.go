package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/ingest"
	"github.com/phr3nzy/siembox/internal/integrations"
	"github.com/phr3nzy/siembox/internal/mcp"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/tenant"
	"golang.org/x/sync/singleflight"
)

type principalCtxKey struct{}

// Server exposes the unified Siembox HTTP, OTLP, WebSocket, and embedded SPA API.
type Server struct {
	coord               *engine.Coordinator
	cfg                 *config.Config
	router              chi.Router
	discoverer          *integrations.Discoverer
	httpRequests        atomic.Uint64
	fleetCacheMu        sync.RWMutex
	fleetCache          map[fleetCacheKey]fleetCacheEntry
	fleetSF             singleflight.Group
	loginIPLimiter      *slidingWindowLimiter
	loginAccountLimiter *slidingWindowLimiter
	trustedProxyMu      sync.RWMutex
	trustedProxies      []*net.IPNet
}

// NewServer builds a Chi router wiring ingest, query, traces, metrics, SIEM, admin, and embedded SPA routes.
func NewServer(coord *engine.Coordinator, cfg *config.Config) *Server {
	if cfg == nil && coord != nil {
		cfg = coord.Config()
	}
	if cfg == nil {
		cfg = config.Default()
	}

	s := &Server{
		coord:               coord,
		cfg:                 cfg,
		discoverer:          integrations.NewDiscoverer(cfg.AllowPrivateWebhooks, 0),
		fleetCache:          make(map[fleetCacheKey]fleetCacheEntry, 16),
		loginIPLimiter:      newSlidingWindowLimiter(loginIPRateLimit, loginRateWindow),
		loginAccountLimiter: newSlidingWindowLimiter(loginAccountRateLimit, loginRateWindow),
	}
	if rawProxies := strings.TrimSpace(os.Getenv("SIEMBOX_TRUSTED_PROXIES")); rawProxies != "" {
		_ = s.SetTrustedProxies(strings.Split(rawProxies, ","))
	}

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(securityHeadersMiddleware)
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			s.httpRequests.Add(1)
			next.ServeHTTP(w, req)
		})
	})
	corsMW := cors.Handler(cors.Options{
		AllowedOrigins: s.allowedOrigins(),
		AllowedMethods: []string{"GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders: []string{
			"Accept", "Authorization", "Content-Type", "X-Siembox-Demo",
			"X-Siembox-Format", "X-Siembox-Scanner", "X-Siembox-Repo",
			"X-Siembox-Branch", "X-Siembox-Commit", "X-Siembox-Pipeline",
			"X-Siembox-Service", "X-Siembox-Env", "X-Siembox-Target",
			"X-Siembox-Image-Digest", "X-Siembox-Reconcile", "X-Siembox-Gate-Failed",
			"Mcp-Session-Id", "MCP-Protocol-Version",
		},
		ExposedHeaders: []string{"Mcp-Session-Id", "MCP-Protocol-Version"},
		MaxAge:         300,
	})
	// Route /mcp handles its own strict Origin (loopback/AllowedOrigins DNS-rebinding defense) and MCP CORS headers.
	r.Use(func(next http.Handler) http.Handler {
		corsNext := corsMW(next)
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path == "/mcp" {
				next.ServeHTTP(w, req)
				return
			}
			corsNext.ServeHTTP(w, req)
		})
	})

	// Native MCP Streamable HTTP JSON-RPC 2.0 endpoint
	mcpSrv := mcp.NewServer(coord, cfg, s)
	r.Handle("/mcp", mcpSrv)

	// Health & Readiness
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	r.Get("/readyz", func(w http.ResponseWriter, req *http.Request) {
		if s.coord == nil || s.coord.Meta() == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "coordinator not initialized")
			return
		}
		pingCtx, cancel := context.WithTimeout(req.Context(), 2*time.Second)
		defer cancel()
		if err := s.coord.Meta().PingContext(pingCtx); err != nil {
			writeJSONError(w, http.StatusServiceUnavailable, "metadata store unavailable")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})

	// OTLP HTTP Ingest (uses API key auth + rate limiter + disk quota inside ingest handlers)
	otlpHandler := ingest.NewOTLPHTTPHandler(coord, coord.Tenants(), coord.Meta())
	syslogHandler := ingest.NewSyslogHandler(coord, coord.Tenants(), coord.Meta())
	ndjsonHandler := ingest.NewNDJSONHandler(coord, coord.Tenants(), coord.Meta())
	hecHandler := ingest.NewHECHandler(coord, coord.Tenants(), coord.Meta())
	scanHandler := ingest.NewScanHandler(coord, coord, coord.Tenants(), coord.Meta())

	r.Post("/v1/logs", otlpHandler.HandleLogs)
	r.Post("/v1/traces", otlpHandler.HandleTraces)
	r.Post("/v1/metrics", otlpHandler.HandleMetrics)

	// Splunk HEC compatible endpoints
	r.Get("/services/collector/health", hecHandler.HandleHECHealth)
	r.Post("/services/collector", hecHandler.HandleHECEvent)
	r.Post("/services/collector/event", hecHandler.HandleHECEvent)
	r.Post("/services/collector/raw", hecHandler.HandleHECRaw)

	r.Route("/api/v1", func(apiRouter chi.Router) {
		// Ingest endpoints
		apiRouter.Post("/ingest/syslog", syslogHandler.HandleSyslogHTTP)
		apiRouter.Post("/ingest/ndjson", ndjsonHandler.HandleNDJSONHTTP)
		apiRouter.Post("/ingest/scan", scanHandler.HandleScanHTTP)

		// Public auth endpoints
		apiRouter.Get("/auth/status", s.handleAuthStatus)
		apiRouter.Post("/auth/login", s.handleLogin)
		apiRouter.Post("/auth/logout", s.handleLogout)

		// Prometheus self-metrics (guarded by SIEMBOX_METRICS_TOKEN or admin/owner auth; never collides with SPA /metrics)
		apiRouter.Get("/prometheus/metrics", s.handlePrometheusMetrics)

		// Authenticated / Demo-capable endpoints
		apiRouter.Group(func(authed chi.Router) {
			authed.Use(s.authMiddleware)

			// Read / Analytical routes (allowed for viewer/analyst/operator/admin/owner, ScopeQuery, and readonly_demo)
			authed.With(requireQuery).Get("/auth/me", s.handleAuthMe)
			authed.With(requireQuery).Get("/overview", s.handleOverview)
			authed.With(requireQuery).Post("/query", s.handleQuery)
			authed.With(requireQuery).Get("/tail", s.handleTailWS)

			authed.With(requireQuery).Get("/traces", s.handleListTraces)
			authed.With(requireQuery).Get("/traces/{traceID}", s.handleGetTrace)
			authed.With(requireQuery).Get("/topology", s.handleTopology)

			authed.With(requireQuery).Get("/metrics/names", s.handleListMetricNames)
			authed.With(requireQuery).Get("/metrics/series", s.handleMetricSeries)

			// SIEM Read / Analytical routes
			authed.With(requireQuery).Get("/siem/signals", s.handleListSignals)
			authed.With(requireQuery).Get("/siem/mitre", s.handleGetMITRE)
			authed.With(requireQuery).Get("/siem/entities", s.handleListEntities)
			authed.With(requireQuery).Get("/siem/rules", s.handleListRules)
			authed.With(requireOperate).Post("/siem/replay", s.handleReplayRule)
			authed.With(requireQuery).Get("/siem/cases", s.handleListCases)
			authed.With(requireQuery).Get("/siem/cases/{id}", s.handleGetCase)

			// CI Security Scans & Posture routes
			authed.With(requireQuery).Get("/scans/summary", s.handleGetScanSummary)
			authed.With(requireQuery).Get("/scans/runs", s.handleListScanRuns)
			authed.With(requireQuery).Get("/scans/findings", s.handleListScanFindings)

			// Virtual Commander: Code-to-Runtime Command Center read routes
			authed.With(requireQuery).Get("/command/sitrep", s.handleCommandSitrep)
			authed.With(requireQuery).Get("/command/graph", s.handleCommandGraph)
			authed.With(requireQuery).Get("/command/assets/{assetType}/*", s.handleCommandAssetDossier)
			authed.With(requireQuery).Get("/command/stories", s.handleListCommandStories)
			authed.With(requireQuery).Get("/command/stories/{id}", s.handleGetCommandStory)
			authed.With(requireQuery).Get("/command/mappings", s.handleListCommandMappings)

			// SecOps Triage routes (owner, admin, analyst)
			authed.With(requireTriage).Patch("/siem/signals/{id}", s.handleUpdateSignalStatus)
			authed.With(requireTriage).Patch("/scans/findings/{id}", s.handleUpdateScanFindingStatus)
			authed.With(requireTriage).Post("/siem/cases", s.handleCreateCase)
			authed.With(requireTriage).Patch("/siem/cases/{id}", s.handleUpdateCaseStatus)
			authed.With(requireTriage).Post("/siem/cases/{id}/comments", s.handleAddCaseComment)
			authed.With(requireTriage).Patch("/command/stories/{id}", s.handleUpdateCommandStoryStatus)
			authed.With(requireTriage).Post("/command/stories/{id}/promote", s.handlePromoteCommandStory)
			authed.With(requireTriage).Post("/command/baselines/trust", s.handleTrustCommandBaseline)

			// SRE / Operator routes (owner, admin, operator)
			authed.With(requireOperate).Post("/command/mappings", s.handleUpsertCommandMapping)
			authed.With(requireOperate).Delete("/command/mappings/{id}", s.handleDeleteCommandMapping)
			authed.With(requireOperate).Post("/settings/cleanup", s.handleSettingsCleanup)

			// Native Integrations Hub (GET & POST .../discover also support read-only demo showcase / synthetic preview)
			authed.Get("/integrations", s.handleListIntegrations)
			authed.With(requireAdmin).Post("/integrations", s.handleCreateIntegration)
			authed.With(requireAdmin).Patch("/integrations/{id}", s.handleUpdateIntegration)
			authed.With(requireAdmin).Delete("/integrations/{id}", s.handleDeleteIntegration)
			authed.Post("/integrations/{id}/discover", s.handleDiscoverIntegration)

			// Tenant & Instance Settings Persistence
			authed.With(requireQuery).Get("/settings", s.handleGetSettings)
			authed.With(requireAdmin).Patch("/settings", s.handlePatchSettings)

			// Admin routes (owner, admin; strictly 403 for demo)
			authed.With(requireAdmin).Post("/siem/rules", s.handleSaveRule)
			authed.With(requireAdmin).Get("/admin/keys", s.handleListKeys)
			authed.With(requireAdmin).Post("/admin/keys", s.handleCreateKey)
			authed.With(requireAdmin).Delete("/admin/keys/{id}", s.handleRevokeKey)

			// Multi-User RBAC routes (GET also supports read-only demo showcase; writes enforce owner/admin boundaries)
			authed.Get("/admin/users", s.handleListUsers)
			authed.With(requireAdmin).Post("/admin/users", s.handleCreateUser)
			authed.With(requireAdmin).Patch("/admin/users/{id}", s.handleUpdateUser)
			authed.With(requireAdmin).Delete("/admin/users/{id}", s.handleDeleteUser)

			// Forever-Immutable SHA-256 Audit Log routes (owner, admin, analyst, and read-only demo showcase)
			authed.With(requireAudit).Get("/admin/audit", s.handleListAuditLogs)
			authed.With(requireAudit).Get("/admin/audit/verify", s.handleVerifyAuditChain)

			// Admin-only Outbound Alert Webhooks
			authed.With(requireAdmin).Get("/admin/webhooks", s.handleListAlertWebhooks)
			authed.With(requireAdmin).Post("/admin/webhooks", s.handleCreateAlertWebhook)
			authed.With(requireAdmin).Delete("/admin/webhooks/{id}", s.handleDeleteAlertWebhook)
			authed.With(requireAdmin).Post("/admin/webhooks/{id}/test", s.handleTestAlertWebhook)
		})

		// Platform-admin multi-tenant management routes (requires AdminBootstrapToken)
		apiRouter.With(s.requirePlatformAdmin).Get("/admin/tenants", s.handleListTenants)
		apiRouter.With(s.requirePlatformAdmin).Post("/admin/tenants", s.handleCreateTenant)
	})

	// Embedded React SPA fallback for all non-/api/*, non-/v1/*, and non-/mcp* GET routes
	spa := newSPAHandler()
	r.NotFound(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, "/api/") || strings.HasPrefix(req.URL.Path, "/v1/") || strings.HasPrefix(req.URL.Path, "/mcp") {
			writeJSONError(w, http.StatusNotFound, "endpoint not found")
			return
		}
		spa.ServeHTTP(w, req)
	})

	s.router = r
	return s
}

// Handler returns the underlying HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.router
}

// SetDiscoverer overrides the outbound provider discovery client (primarily for deterministic testing).
func (s *Server) SetDiscoverer(d *integrations.Discoverer) {
	if s != nil && d != nil {
		s.discoverer = d
	}
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := s.resolvePrincipal(r, true)
		if err != nil {
			if errors.Is(err, tenant.ErrUnauthorized) {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "authentication error")
			return
		}
		if p == nil {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		// Strict MCP-only confinement: ScopeAgent keys are NEVER allowed on /api/v1/* routes.
		if p.Scope == model.ScopeAgent {
			writeJSONError(w, http.StatusForbidden, "agent keys are restricted to /mcp")
			return
		}
		ctx := context.WithValue(r.Context(), principalCtxKey{}, p)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) resolvePrincipal(r *http.Request, allowDemoFallback bool) (*tenant.Principal, error) {
	tok := extractToken(r)
	if tok != "" {
		p, err := s.coord.Tenants().VerifyToken(r.Context(), tok)
		if err != nil {
			return nil, err
		}
		return p, nil
	}
	if allowDemoFallback && s.cfg.DemoWorkspace {
		return &tenant.Principal{
			TenantID: "demo",
			Scope:    model.ScopeReadOnlyDemo,
			IsDemo:   true,
		}, nil
	}
	return nil, tenant.ErrUnauthorized
}

func extractBearerToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		return ""
	}
	if len(auth) >= 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return auth
}

func extractToken(r *http.Request) string {
	if tok := extractBearerToken(r); tok != "" {
		return tok
	}
	if r.URL != nil && r.URL.Path == "/api/v1/tail" {
		if qTok := strings.TrimSpace(r.URL.Query().Get("token")); qTok != "" {
			return qTok
		}
	}
	return ""
}

// SetTrustedProxies configures CIDR ranges or IP addresses whose X-Forwarded-For / X-Real-IP
// headers are trusted when determining client IP addresses.
func (s *Server) SetTrustedProxies(cidrs []string) error {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "/") {
			ip := net.ParseIP(raw)
			if ip == nil {
				return errors.New("api: invalid trusted proxy IP: " + raw)
			}
			maskBits := 32
			if ip.To4() == nil {
				maskBits = 128
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(maskBits, maskBits)})
			continue
		}
		_, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			return err
		}
		nets = append(nets, ipNet)
	}
	s.trustedProxyMu.Lock()
	s.trustedProxies = nets
	s.trustedProxyMu.Unlock()
	return nil
}

func (s *Server) isTrustedProxyIP(ip net.IP) bool {
	if s == nil || ip == nil {
		return false
	}
	s.trustedProxyMu.RLock()
	proxies := s.trustedProxies
	s.trustedProxyMu.RUnlock()
	for _, n := range proxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) clientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	peerIP := net.ParseIP(host)
	if peerIP != nil && s.isTrustedProxyIP(peerIP) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				cand := strings.TrimSpace(parts[i])
				ip := net.ParseIP(cand)
				if ip == nil {
					continue
				}
				if !s.isTrustedProxyIP(ip) {
					return ip.String()
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
	}
	return host
}

const defaultCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

func applySecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Content-Security-Policy", defaultCSP)
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applySecurityHeaders(w)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) allowedOrigins() []string {
	if s != nil && s.cfg != nil && len(s.cfg.AllowedOrigins) > 0 {
		return s.cfg.AllowedOrigins
	}
	return config.DefaultAllowedOrigins()
}

func (s *Server) requirePlatformAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := extractBearerToken(r)
		boot := strings.TrimSpace(s.cfg.AdminBootstrapToken)
		if boot != "" && tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(boot)) == 1 {
			next.ServeHTTP(w, r)
			return
		}
		if _, err := s.resolvePrincipal(r, true); err != nil {
			if errors.Is(err, tenant.ErrUnauthorized) {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, "authentication error")
			return
		}
		writeJSONError(w, http.StatusForbidden, "platform bootstrap token required for multi-tenant management")
	})
}

func principalFromContext(ctx context.Context) *tenant.Principal {
	p, _ := ctx.Value(principalCtxKey{}).(*tenant.Principal)
	return p
}

func requireQuery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principalFromContext(r.Context())
		if p == nil {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !p.CanQuery() {
			writeJSONError(w, http.StatusForbidden, "token scope cannot query")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireTriage(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principalFromContext(r.Context())
		if p == nil {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !p.CanTriage() {
			if p.IsDemo || p.Scope == model.ScopeReadOnlyDemo {
				writeJSONError(w, http.StatusForbidden, "demo workspace is read-only")
				return
			}
			writeJSONError(w, http.StatusForbidden, "analyst, admin, or owner role required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireOperate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principalFromContext(r.Context())
		if p == nil {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !p.CanOperate() {
			if p.IsDemo || p.Scope == model.ScopeReadOnlyDemo {
				writeJSONError(w, http.StatusForbidden, "demo workspace is read-only")
				return
			}
			writeJSONError(w, http.StatusForbidden, "operator, admin, or owner role required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principalFromContext(r.Context())
		if p == nil {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !p.CanAdmin() {
			if p.IsDemo || p.Scope == model.ScopeReadOnlyDemo {
				writeJSONError(w, http.StatusForbidden, "demo workspace is read-only")
				return
			}
			writeJSONError(w, http.StatusForbidden, "admin scope required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireAudit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principalFromContext(r.Context())
		if p == nil {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !p.CanQueryAudit() {
			writeJSONError(w, http.StatusForbidden, "audit access requires owner, admin, or analyst role")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

const maxJSONBodyBytes = 4 << 20 // 4 MiB

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("empty request body")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(dst)
}

func writeDecodeJSONError(w http.ResponseWriter, prefix string, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds 4 MiB limit")
		return
	}
	msg := err.Error()
	if prefix != "" {
		msg = prefix + msg
	}
	writeJSONError(w, http.StatusBadRequest, msg)
}
