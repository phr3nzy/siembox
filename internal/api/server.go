package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/ingest"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/tenant"
	"golang.org/x/sync/singleflight"
)

type principalCtxKey struct{}

// Server exposes the unified Siembox HTTP, OTLP, WebSocket, and embedded SPA API.
type Server struct {
	coord        *engine.Coordinator
	cfg          *config.Config
	router       chi.Router
	fleetCacheMu sync.RWMutex
	fleetCache   map[fleetCacheKey]fleetCacheEntry
	fleetSF      singleflight.Group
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
		coord:      coord,
		cfg:        cfg,
		fleetCache: make(map[fleetCacheKey]fleetCacheEntry, 16),
	}

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins: s.allowedOrigins(),
		AllowedMethods: []string{"GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders: []string{
			"Accept", "Authorization", "Content-Type", "X-Siembox-Demo",
			"X-Siembox-Format", "X-Siembox-Scanner", "X-Siembox-Repo",
			"X-Siembox-Branch", "X-Siembox-Commit", "X-Siembox-Pipeline",
			"X-Siembox-Service", "X-Siembox-Env", "X-Siembox-Target",
			"X-Siembox-Image-Digest", "X-Siembox-Reconcile", "X-Siembox-Gate-Failed",
		},
		MaxAge: 300,
	}))

	// Health & Readiness
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	r.Get("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.coord == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "coordinator not initialized")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})

	// OTLP HTTP Ingest (uses API key auth + rate limiter + disk quota inside ingest handlers)
	otlpHandler := ingest.NewOTLPHTTPHandler(coord, coord.Tenants(), coord.Meta())
	syslogHandler := ingest.NewSyslogHandler(coord, coord.Tenants(), coord.Meta())
	ndjsonHandler := ingest.NewNDJSONHandler(coord, coord.Tenants(), coord.Meta())
	scanHandler := ingest.NewScanHandler(coord, coord, coord.Tenants(), coord.Meta())

	r.Post("/v1/logs", otlpHandler.HandleLogs)
	r.Post("/v1/traces", otlpHandler.HandleTraces)
	r.Post("/v1/metrics", otlpHandler.HandleMetrics)

	r.Route("/api/v1", func(apiRouter chi.Router) {
		// Ingest endpoints
		apiRouter.Post("/ingest/syslog", syslogHandler.HandleSyslogHTTP)
		apiRouter.Post("/ingest/ndjson", ndjsonHandler.HandleNDJSONHTTP)
		apiRouter.Post("/ingest/scan", scanHandler.HandleScanHTTP)

		// Public auth endpoints
		apiRouter.Get("/auth/status", s.handleAuthStatus)
		apiRouter.Post("/auth/login", s.handleLogin)
		apiRouter.Post("/auth/logout", s.handleLogout)

		// Authenticated / Demo-capable endpoints
		apiRouter.Group(func(authed chi.Router) {
			authed.Use(s.authMiddleware)

			// Read / Analytical routes (allowed for query, admin, and readonly_demo)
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
			authed.With(requireQuery).Post("/siem/replay", s.handleReplayRule)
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

			// SIEM, Scan & Command Mutating routes (403 for demo or non-admin)
			authed.With(requireMutate).Patch("/siem/signals/{id}", s.handleUpdateSignalStatus)
			authed.With(requireMutate).Patch("/scans/findings/{id}", s.handleUpdateScanFindingStatus)
			authed.With(requireMutate).Post("/siem/rules", s.handleSaveRule)
			authed.With(requireMutate).Post("/siem/cases", s.handleCreateCase)
			authed.With(requireMutate).Patch("/siem/cases/{id}", s.handleUpdateCaseStatus)
			authed.With(requireMutate).Post("/siem/cases/{id}/comments", s.handleAddCaseComment)
			authed.With(requireMutate).Patch("/command/stories/{id}", s.handleUpdateCommandStoryStatus)
			authed.With(requireMutate).Post("/command/stories/{id}/promote", s.handlePromoteCommandStory)
			authed.With(requireMutate).Post("/command/baselines/trust", s.handleTrustCommandBaseline)
			authed.With(requireMutate).Post("/command/mappings", s.handleUpsertCommandMapping)
			authed.With(requireMutate).Delete("/command/mappings/{id}", s.handleDeleteCommandMapping)

			// Admin routes
			authed.With(requireMutate).Get("/admin/keys", s.handleListKeys)
			authed.With(requireMutate).Post("/admin/keys", s.handleCreateKey)
			authed.With(requireMutate).Delete("/admin/keys/{id}", s.handleRevokeKey)

			// Admin-only Outbound Alert Webhooks
			authed.With(requireMutate).Get("/admin/webhooks", s.handleListAlertWebhooks)
			authed.With(requireMutate).Post("/admin/webhooks", s.handleCreateAlertWebhook)
			authed.With(requireMutate).Delete("/admin/webhooks/{id}", s.handleDeleteAlertWebhook)
			authed.With(requireMutate).Post("/admin/webhooks/{id}/test", s.handleTestAlertWebhook)
		})

		// Platform-admin multi-tenant management routes (requires AdminBootstrapToken)
		apiRouter.With(s.requirePlatformAdmin).Get("/admin/tenants", s.handleListTenants)
		apiRouter.With(s.requirePlatformAdmin).Post("/admin/tenants", s.handleCreateTenant)
	})

	// Embedded React SPA fallback for all non-/api/* and non-/v1/* GET routes
	spa := newSPAHandler()
	r.NotFound(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, "/api/") || strings.HasPrefix(req.URL.Path, "/v1/") {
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
	if r.Header.Get("X-Siembox-Demo") == "1" && s.cfg.DemoWorkspace {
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
	if qTok := strings.TrimSpace(r.URL.Query().Get("token")); qTok != "" {
		return qTok
	}
	return ""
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

func requireMutate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principalFromContext(r.Context())
		if p == nil {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !p.CanMutate() {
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
