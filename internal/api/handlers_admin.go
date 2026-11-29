package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
)

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	var principal *tenant.Principal
	if extractToken(r) != "" || r.Header.Get("X-Siembox-Demo") == "1" {
		if p, err := s.resolvePrincipal(r, true); err == nil {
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

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		APIKey   string `json:"api_key"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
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
		writeJSON(w, http.StatusOK, map[string]any{
			"token":     apiKey,
			"principal": p,
		})
		return
	}

	u, tok, err := s.coord.Tenants().AuthenticateUser(r.Context(), body.Email, body.Password)
	if err != nil {
		if errors.Is(err, tenant.ErrUnauthorized) {
			writeJSONError(w, http.StatusUnauthorized, "invalid email or password")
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

	scope := model.ScopeQuery
	if u.Role == "admin" && !ten.IsDemo {
		scope = model.ScopeAdmin
	} else if ten.IsDemo {
		scope = model.ScopeReadOnlyDemo
	}

	p := &tenant.Principal{
		TenantID: ten.ID,
		Scope:    scope,
		UserID:   u.ID,
		Email:    u.Email,
		Role:     u.Role,
		IsDemo:   ten.IsDemo,
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token":     tok,
		"principal": p,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if tok := extractToken(r); strings.HasPrefix(tok, "sbx_ses_") {
		_ = s.coord.Tenants().LogoutSession(r.Context(), tok)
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
		Name  string         `json:"name"`
		Scope model.KeyScope `json:"scope"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	plainKey, rec, err := s.coord.Tenants().CreateAPIKey(r.Context(), p.TenantID, body.Name, body.Scope)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"plain_key": plainKey,
		"record":    rec,
	})
}

func (s *Server) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if err := s.coord.Meta().RevokeAPIKey(r.Context(), p.TenantID, id); err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "api key not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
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
	if err := decodeJSON(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	ten, err := s.coord.Tenants().CreateTenant(r.Context(), body.Slug, body.Name)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"tenant": ten})
}
