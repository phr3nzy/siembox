package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
)

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	var principal *tenant.Principal
	if tok := extractToken(r); tok != "" || r.Header.Get("X-Siembox-Demo") == "1" {
		if p, err := s.resolvePrincipal(r, true); err == nil {
			if p != nil && p.Scope == model.ScopeAgent {
				writeJSONError(w, http.StatusForbidden, "agent keys are restricted to /mcp")
				return
			}
			principal = p
		}
	}

	demoKey := ""
	if s.cfg.DemoWorkspace {
		demoKey = tenant.DemoPublicAPIKey
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"demo_enabled": s.cfg.DemoWorkspace,
		"demo_api_key": demoKey,
		"single_org":   s.cfg.SingleOrg,
		"principal":    principal,
	})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"principal": p})
}

const (
	loginIPRateLimit      = 20
	loginAccountRateLimit = 10
	loginRateWindow       = time.Minute
	maxRateLimiterKeys    = 4096
)

type slidingWindowLimiter struct {
	mu     sync.Mutex
	window time.Duration
	limit  int
	hits   map[string][]time.Time
}

func newSlidingWindowLimiter(limit int, window time.Duration) *slidingWindowLimiter {
	return &slidingWindowLimiter{
		window: window,
		limit:  limit,
		hits:   make(map[string][]time.Time, 64),
	}
}

func (l *slidingWindowLimiter) allow(key string, now time.Time) (bool, int) {
	if l == nil || l.limit <= 0 || l.window <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := now.Add(-l.window)
	prev := l.hits[key]
	keep := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			keep = append(keep, ts)
		}
	}
	if len(keep) >= l.limit {
		l.hits[key] = keep
		wait := keep[0].Add(l.window).Sub(now)
		sec := int((wait + time.Second - 1) / time.Second)
		if sec < 1 {
			sec = 1
		}
		return false, sec
	}
	keep = append(keep, now)
	l.hits[key] = keep

	if len(l.hits) > maxRateLimiterKeys {
		for k, times := range l.hits {
			if len(times) == 0 || !times[len(times)-1].After(cutoff) {
				delete(l.hits, k)
			}
		}
	}
	return true, 0
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.loginIPLimiter != nil {
		ip := s.clientIP(r)
		if ip == "" {
			ip = "unknown"
		}
		if ok, retryAfter := s.loginIPLimiter.allow(ip, time.Now()); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSONError(w, http.StatusTooManyRequests, "too many login attempts; please retry later")
			return
		}
	}

	// Reject ScopeAgent keys even if supplied via Authorization header on /api/v1/auth/login.
	if hdrTok := extractBearerToken(r); strings.HasPrefix(hdrTok, "sbx_agt_") {
		if p, err := s.coord.Tenants().VerifyAPIKey(r.Context(), hdrTok); err == nil && p != nil && p.Scope == model.ScopeAgent {
			s.recordAudit(r, p, "auth.login", "session", p.KeyID, "denied", nil, map[string]any{"reason": "agent_key_disallowed_on_login"})
			writeJSONError(w, http.StatusForbidden, "agent keys are restricted to /mcp")
			return
		}
	}

	var body struct {
		TenantSlug string `json:"tenant_slug"`
		Email      string `json:"email"`
		Password   string `json:"password"`
		APIKey     string `json:"api_key"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}

	if apiKey := strings.TrimSpace(body.APIKey); apiKey != "" {
		p, err := s.coord.Tenants().VerifyAPIKey(r.Context(), apiKey)
		if err != nil {
			if errors.Is(err, tenant.ErrUnauthorized) {
				writeJSONError(w, http.StatusUnauthorized, "invalid api key")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if p.Scope == model.ScopeAgent {
			s.recordAudit(r, p, "auth.login", "session", p.KeyID, "denied", nil, map[string]any{"reason": "agent_key_disallowed_on_login"})
			writeJSONError(w, http.StatusForbidden, "agent keys are restricted to /mcp")
			return
		}
		s.recordAudit(r, p, "auth.login", "session", p.KeyID, "ok", nil, map[string]any{"method": "api_key"})
		writeJSON(w, http.StatusOK, map[string]any{
			"token":     apiKey,
			"principal": p,
		})
		return
	}

	tenantSlug := strings.ToLower(strings.TrimSpace(body.TenantSlug))
	if !s.cfg.SingleOrg {
		if tenantSlug == "" {
			// Reject before any user lookup to prevent cross-tenant email existence leakage.
			writeJSONError(w, http.StatusBadRequest, "tenant_slug is required in multi-tenant mode")
			return
		}
	} else if tenantSlug == "" {
		tenantSlug = "default"
	}

	normEmail := strings.ToLower(strings.TrimSpace(body.Email))
	if normEmail != "" && s.loginAccountLimiter != nil {
		if ok, retryAfter := s.loginAccountLimiter.allow(tenantSlug+"\x00"+normEmail, time.Now()); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSONError(w, http.StatusTooManyRequests, "too many login attempts for account; please retry later")
			return
		}
	}

	u, tok, err := s.coord.Tenants().AuthenticateUserInTenant(r.Context(), tenantSlug, body.Email, body.Password)
	if err != nil {
		if errors.Is(err, tenant.ErrUnauthorized) {
			writeJSONError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		if errors.Is(err, tenant.ErrAuthBusy) {
			w.Header().Set("Retry-After", "1")
			writeJSONError(w, http.StatusServiceUnavailable, "authentication service busy, please retry")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	ten, err := s.coord.Meta().GetTenant(r.Context(), u.TenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	role := model.NormalizeRole(u.Role)
	scope := model.ScopeQuery
	if ten.IsDemo {
		scope = model.ScopeReadOnlyDemo
	} else if role == model.RoleOwner || role == model.RoleAdmin {
		scope = model.ScopeAdmin
	}

	p := &tenant.Principal{
		TenantID: ten.ID,
		Scope:    scope,
		UserID:   u.ID,
		Email:    u.Email,
		Role:     role,
		IsDemo:   ten.IsDemo,
	}
	s.recordAudit(r, p, "auth.login", "session", u.ID, "ok", nil, map[string]any{
		"email":       u.Email,
		"role":        role,
		"tenant_slug": ten.Slug,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"token":     tok,
		"principal": p,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if tok := extractToken(r); tok != "" {
		if strings.HasPrefix(tok, "sbx_agt_") {
			if p, err := s.coord.Tenants().VerifyAPIKey(r.Context(), tok); err == nil && p != nil && p.Scope == model.ScopeAgent {
				writeJSONError(w, http.StatusForbidden, "agent keys are restricted to /mcp")
				return
			}
		}
		if strings.HasPrefix(tok, "sbx_ses_") {
			if p, err := s.coord.Tenants().VerifySession(r.Context(), tok); err == nil && p != nil {
				s.recordAudit(r, p, "auth.logout", "session", p.UserID, "ok", nil, nil)
			}
			_ = s.coord.Tenants().LogoutSession(r.Context(), tok)
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	keys, err := s.coord.Meta().ListAPIKeysForTenant(r.Context(), p.TenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if keys == nil {
		keys = []model.APIKey{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var body struct {
		Name             string         `json:"name"`
		Scope            model.KeyScope `json:"scope"`
		AgentName        string         `json:"agent_name"`
		AgentPermissions string         `json:"agent_permissions"`
		ExpiresAt        int64          `json:"expires_at"`
		ExpiresInDays    int            `json:"expires_in_days"`
		RateLimitRPM     int            `json:"rate_limit_rpm"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	body.Scope = model.KeyScope(strings.ToLower(strings.TrimSpace(string(body.Scope))))
	if body.Scope == model.ScopeAdmin && !p.CanManageOwners() {
		s.recordAudit(r, p, "api_key.create", "api_key", body.Name, "denied", nil, map[string]any{"scope": body.Scope})
		writeJSONError(w, http.StatusForbidden, "owner role required to mint admin keys")
		return
	}
	if body.ExpiresAt < 0 || body.ExpiresInDays < 0 {
		writeJSONError(w, http.StatusBadRequest, "expires_at and expires_in_days must not be negative")
		return
	}
	expiresAt := body.ExpiresAt
	if expiresAt == 0 && body.ExpiresInDays > 0 {
		expiresAt = time.Now().UTC().Add(time.Duration(body.ExpiresInDays) * 24 * time.Hour).UnixNano()
	}
	plainKey, rec, err := s.coord.Tenants().CreateAPIKeyWithOptions(r.Context(), p.TenantID, body.Name, body.Scope, tenant.APIKeyOptions{
		AgentName:        body.AgentName,
		AgentPermissions: body.AgentPermissions,
		ExpiresAt:        expiresAt,
		RateLimitRPM:     body.RateLimitRPM,
		CreatedByUserID:  p.UserID,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, p, "api_key.create", "api_key", rec.ID, "ok", nil, map[string]any{
		"name":              rec.Name,
		"scope":             rec.Scope,
		"prefix":            rec.Prefix,
		"agent_name":        rec.AgentName,
		"agent_permissions": rec.AgentPermissions,
		"rate_limit_rpm":    rec.RateLimitRPM,
		"expires_at":        rec.ExpiresAt,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"plain_key": plainKey,
		"record":    rec,
	})
}

func (s *Server) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	target, err := s.coord.Meta().GetAPIKey(r.Context(), p.TenantID, id)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "api key not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if target.Scope == model.ScopeAdmin && !p.CanManageOwners() {
		s.recordAudit(r, p, "api_key.revoke", "api_key", target.ID, "denied", map[string]any{"scope": target.Scope}, nil)
		writeJSONError(w, http.StatusForbidden, "owner role required to revoke admin keys")
		return
	}
	if err := s.coord.Meta().RevokeAPIKey(r.Context(), p.TenantID, id); err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "api key not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, p, "api_key.revoke", "api_key", id, "ok", map[string]any{"scope": target.Scope, "name": target.Name}, nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListTenants(w http.ResponseWriter, r *http.Request) {
	tenants, err := s.coord.Meta().ListTenants(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if tenants == nil {
		tenants = []model.Tenant{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenants": tenants})
}

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	ten, err := s.coord.Tenants().CreateTenant(r.Context(), body.Slug, body.Name)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"tenant": ten})
}
