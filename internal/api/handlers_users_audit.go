package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
)

func clientIPFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func marshalAuditPayload(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func (s *Server) recordAudit(r *http.Request, p *tenant.Principal, action, resourceType, resourceID, status string, before, after any) {
	if s == nil || s.coord == nil || s.coord.Meta() == nil || p == nil || p.TenantID == "" || p.IsDemo {
		return
	}
	actorType := "system"
	actorID := ""
	actorName := ""
	role := p.Role
	switch {
	case p.UserID != "":
		actorType = "user"
		actorID = p.UserID
		actorName = p.Email
		if role == "" {
			role = string(p.Scope)
		}
	case p.Scope == model.ScopeAgent:
		actorType = "agent"
		actorID = p.KeyID
		actorName = firstNonEmptyAPI(p.AgentName, p.KeyID)
		role = firstNonEmptyAPI(p.AgentPermissions, "read")
	case p.KeyID != "":
		actorType = "api_key"
		actorID = p.KeyID
		actorName = p.KeyID
		if role == "" {
			role = string(p.Scope)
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
		Status:       firstNonEmptyAPI(status, "ok"),
		IP:           clientIPFromRequest(r),
		BeforeJSON:   marshalAuditPayload(before),
		AfterJSON:    marshalAuditPayload(after),
	})
}

func isPrivilegedRole(role string) bool {
	r := model.NormalizeRole(role)
	return r == model.RoleOwner || r == model.RoleAdmin
}

// handleListUsers serves GET /api/v1/admin/users (owner, admin, or read-only demo showcase).
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if !p.CanAdmin() && !p.IsDemo {
		writeJSONError(w, http.StatusForbidden, "admin scope required")
		return
	}
	users, err := s.coord.Meta().ListUsers(r.Context(), p.TenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if users == nil {
		users = []model.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

// handleCreateUser serves POST /api/v1/admin/users with strict owner/admin privilege boundary enforcement.
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}

	role := model.NormalizeRole(body.Role)
	if role == "" {
		role = model.RoleViewer
	}
	if !model.ValidRole(role) {
		writeJSONError(w, http.StatusBadRequest, "invalid role (expected owner, admin, operator, analyst, or viewer)")
		return
	}
	if isPrivilegedRole(role) && !p.CanManageOwners() {
		s.recordAudit(r, p, "user.create", "user", strings.ToLower(strings.TrimSpace(body.Email)), "denied", nil, map[string]any{"requested_role": role})
		writeJSONError(w, http.StatusForbidden, "owner role required to create owner or admin accounts")
		return
	}

	u, err := s.coord.Tenants().CreateUser(r.Context(), p.TenantID, body.Email, body.Password, role)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, p, "user.create", "user", u.ID, "ok", nil, map[string]any{
		"email": u.Email,
		"role":  u.Role,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

// handleUpdateUser serves PATCH /api/v1/admin/users/{id}.
func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	userID := strings.TrimSpace(chi.URLParam(r, "id"))
	if userID == "" {
		writeJSONError(w, http.StatusBadRequest, "user id is required")
		return
	}

	target, err := s.coord.Meta().GetUserByTenant(r.Context(), p.TenantID, userID)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "user not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var body struct {
		Role     string `json:"role"`
		Disabled *bool  `json:"disabled"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}

	newRole := model.NormalizeRole(target.Role)
	if strings.TrimSpace(body.Role) != "" {
		newRole = model.NormalizeRole(body.Role)
		if !model.ValidRole(newRole) {
			writeJSONError(w, http.StatusBadRequest, "invalid role (expected owner, admin, operator, analyst, or viewer)")
			return
		}
	}

	// Privilege boundary: non-owners cannot edit existing owner/admin users or promote anyone to owner/admin.
	if (isPrivilegedRole(target.Role) || isPrivilegedRole(newRole)) && !p.CanManageOwners() {
		s.recordAudit(r, p, "user.update", "user", target.ID, "denied",
			map[string]any{"role": target.Role},
			map[string]any{"requested_role": newRole},
		)
		writeJSONError(w, http.StatusForbidden, "owner role required to manage owner or admin accounts")
		return
	}

	newDisabledAt := target.DisabledAt
	if body.Disabled != nil {
		if *body.Disabled {
			if newDisabledAt == 0 {
				newDisabledAt = time.Now().UTC().UnixNano()
			}
		} else {
			newDisabledAt = 0
		}
	}

	// Last active owner safeguard: prevent demoting or disabling the sole remaining active owner.
	if model.NormalizeRole(target.Role) == model.RoleOwner && target.DisabledAt == 0 {
		if newRole != model.RoleOwner || newDisabledAt > 0 {
			owners, err := s.coord.Meta().CountActiveOwners(r.Context(), p.TenantID)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if owners <= 1 {
				writeJSONError(w, http.StatusConflict, "cannot demote or disable the last active owner")
				return
			}
		}
	}

	before := map[string]any{
		"email":       target.Email,
		"role":        target.Role,
		"disabled_at": target.DisabledAt,
	}

	// Hash optional password update before mutating user state so invalid input never leaves partial updates.
	var newPasswordHash string
	if strings.TrimSpace(body.Password) != "" {
		hash, err := tenant.HashPassword(body.Password)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		newPasswordHash = hash
	}

	if err := s.coord.Meta().UpdateUser(r.Context(), p.TenantID, target.ID, newRole, newDisabledAt); err != nil {
		if errors.Is(err, meta.ErrLastActiveOwner) {
			writeJSONError(w, http.StatusConflict, "cannot demote or disable the last active owner")
			return
		}
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "user not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if newPasswordHash != "" {
		if err := s.coord.Meta().UpdateUserPassword(r.Context(), p.TenantID, target.ID, newPasswordHash); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	updated, err := s.coord.Meta().GetUserByTenant(r.Context(), p.TenantID, target.ID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, p, "user.update", "user", updated.ID, "ok", before, map[string]any{
		"email":            updated.Email,
		"role":             updated.Role,
		"disabled_at":      updated.DisabledAt,
		"password_changed": strings.TrimSpace(body.Password) != "",
	})
	writeJSON(w, http.StatusOK, map[string]any{"user": updated})
}

// handleDeleteUser serves DELETE /api/v1/admin/users/{id}.
func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	userID := strings.TrimSpace(chi.URLParam(r, "id"))
	if userID == "" {
		writeJSONError(w, http.StatusBadRequest, "user id is required")
		return
	}

	target, err := s.coord.Meta().GetUserByTenant(r.Context(), p.TenantID, userID)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "user not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if isPrivilegedRole(target.Role) && !p.CanManageOwners() {
		s.recordAudit(r, p, "user.delete", "user", target.ID, "denied", map[string]any{"email": target.Email, "role": target.Role}, nil)
		writeJSONError(w, http.StatusForbidden, "owner role required to delete owner or admin accounts")
		return
	}

	if model.NormalizeRole(target.Role) == model.RoleOwner && target.DisabledAt == 0 {
		owners, err := s.coord.Meta().CountActiveOwners(r.Context(), p.TenantID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if owners <= 1 {
			writeJSONError(w, http.StatusConflict, "cannot delete the last active owner")
			return
		}
	}

	if err := s.coord.Meta().DeleteUser(r.Context(), p.TenantID, target.ID); err != nil {
		if errors.Is(err, meta.ErrLastActiveOwner) {
			writeJSONError(w, http.StatusConflict, "cannot delete the last active owner")
			return
		}
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "user not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, p, "user.delete", "user", target.ID, "ok", map[string]any{
		"email": target.Email,
		"role":  target.Role,
	}, nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleListAuditLogs serves GET /api/v1/admin/audit.
func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	q := r.URL.Query()
	limit := int(parseInt64Param(q.Get("limit"), 200))
	if limit <= 0 {
		limit = 200
	}
	entries, err := s.coord.Meta().ListAuditLogs(r.Context(), p.TenantID, model.AuditFilter{
		ActorType:    strings.TrimSpace(q.Get("actor_type")),
		ActorID:      strings.TrimSpace(q.Get("actor_id")),
		Action:       strings.TrimSpace(q.Get("action")),
		ResourceType: strings.TrimSpace(q.Get("resource_type")),
		Status:       strings.TrimSpace(q.Get("status")),
		MinTS:        parseInt64Param(q.Get("start_ns"), 0),
		MaxTS:        parseInt64Param(q.Get("end_ns"), 0),
		Limit:        limit,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if entries == nil {
		entries = []model.AuditLog{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// handleVerifyAuditChain serves GET /api/v1/admin/audit/verify.
func (s *Server) handleVerifyAuditChain(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	res, err := s.coord.Meta().VerifyAuditChain(r.Context(), p.TenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
