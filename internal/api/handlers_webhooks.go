package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siem"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

func sanitizeWebhookForAPI(w model.AlertWebhook) model.AlertWebhook {
	w.HasSecret = w.HasSecret || w.Secret != ""
	w.Secret = ""
	w.URL = siem.MaskWebhookURL(w.Provider, w.URL)
	if w.Events == nil {
		w.Events = []string{}
	}
	return w
}

func (s *Server) handleListAlertWebhooks(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	hooks, err := s.coord.Meta().ListAlertWebhooks(r.Context(), p.TenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]model.AlertWebhook, 0, len(hooks))
	for _, h := range hooks {
		out = append(out, sanitizeWebhookForAPI(h))
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": out})
}

func (s *Server) handleCreateAlertWebhook(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var body struct {
		Name        string   `json:"name"`
		Provider    string   `json:"provider"`
		URL         string   `json:"url"`
		Secret      string   `json:"secret"`
		MinSeverity string   `json:"min_severity"`
		Events      []string `json:"events"`
		Enabled     *bool    `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	if err := siem.ValidateWebhookURL(body.URL, s.cfg.AllowPrivateWebhooks); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	created, err := s.coord.Meta().CreateAlertWebhook(r.Context(), model.AlertWebhook{
		TenantID:    p.TenantID,
		Name:        body.Name,
		Provider:    body.Provider,
		URL:         body.URL,
		Secret:      body.Secret,
		MinSeverity: body.MinSeverity,
		Events:      body.Events,
		Enabled:     enabled,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	sanitized := sanitizeWebhookForAPI(*created)
	s.recordAudit(r, p, "webhook.create", "alert_webhook", created.ID, "ok", nil, map[string]any{
		"name":         sanitized.Name,
		"provider":     sanitized.Provider,
		"url":          sanitized.URL,
		"min_severity": sanitized.MinSeverity,
		"enabled":      sanitized.Enabled,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"webhook": sanitized})
}

func (s *Server) handleDeleteAlertWebhook(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if err := s.coord.Meta().DeleteAlertWebhook(r.Context(), p.TenantID, id); err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "webhook not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, p, "webhook.delete", "alert_webhook", id, "ok", nil, nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTestAlertWebhook(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	hook, err := s.coord.Meta().GetAlertWebhook(r.Context(), p.TenantID, id)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "webhook not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	testCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	testPayload := map[string]any{
		"title":    "Siembox Virtual Commander Test Sitrep",
		"severity": "high",
		"detail":   "Synthetic verification alert from Siembox Command Center.",
		"tenant":   p.TenantID,
		"sent_at":  time.Now().UTC().Format(time.RFC3339),
	}
	code, sendErr := s.coord.WebhookDispatcher().DispatchEvent(testCtx, *hook, "test", testPayload)
	errText := ""
	if sendErr != nil {
		errText = sendErr.Error()
	}
	_ = s.coord.Meta().RecordWebhookDelivery(r.Context(), p.TenantID, hook.ID, code, errText, time.Now().UTC().UnixNano())

	if sendErr != nil {
		s.recordAudit(r, p, "webhook.test", "alert_webhook", hook.ID, "error", nil, map[string]any{"status_code": code, "error": errText})
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":          false,
			"status_code": code,
			"error":       errText,
		})
		return
	}
	s.recordAudit(r, p, "webhook.test", "alert_webhook", hook.ID, "ok", nil, map[string]any{"status_code": code})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"status_code": code,
	})
}
