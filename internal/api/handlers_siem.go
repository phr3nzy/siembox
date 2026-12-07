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

func (s *Server) handleListSignals(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	q := r.URL.Query()
	limit := parseIntParam(q.Get("limit"), 100, 1000)
	filter := model.SignalFilter{
		Status:   strings.TrimSpace(q.Get("status")),
		Severity: strings.TrimSpace(q.Get("severity")),
		RuleID:   strings.TrimSpace(q.Get("rule_id")),
		EntityID: strings.TrimSpace(q.Get("entity_id")),
		Limit:    limit,
	}
	sigs, err := s.coord.SIEM().ListSignals(r.Context(), p.TenantID, filter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sigs == nil {
		sigs = []model.SecuritySignal{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"signals": sigs})
}

func (s *Server) handleUpdateSignalStatus(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	var body struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	if err := s.coord.SIEM().UpdateSignalStatus(r.Context(), p.TenantID, id, body.Status); err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "signal not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, p, "signal.triage", "signal", id, "ok", nil, map[string]any{"status": body.Status})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type mitreTechDTO struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	RuleCount     int    `json:"rule_count"`
	ActiveSignals int    `json:"active_signals"`
}

type mitreTacticDTO struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Techniques []mitreTechDTO `json:"techniques"`
}

func (s *Server) handleGetMITRE(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	cov, err := s.coord.SIEM().MITREMatrix(r.Context(), p.TenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tactics := make([]mitreTacticDTO, 0, len(cov.Tactics))
	for _, tac := range cov.Tactics {
		techs := make([]mitreTechDTO, 0, len(tac.Techniques))
		for _, tech := range tac.Techniques {
			techs = append(techs, mitreTechDTO{
				ID:            tech.ID,
				Name:          tech.Name,
				RuleCount:     tech.RuleCount,
				ActiveSignals: tech.SignalCount,
			})
		}
		tactics = append(tactics, mitreTacticDTO{
			ID:         tac.ID,
			Name:       tac.Name,
			Techniques: techs,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tactics": tactics})
}

func (s *Server) handleListEntities(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	limit := parseIntParam(r.URL.Query().Get("limit"), 50, 500)
	ents, err := s.coord.SIEM().TopRiskyEntities(r.Context(), p.TenantID, limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if ents == nil {
		ents = []model.EntityRisk{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entities": ents})
}

type siemRuleDTO struct {
	ID              string   `json:"id"`
	Title           string   `json:"title"`
	Level           string   `json:"level"`
	Enabled         bool     `json:"enabled"`
	Builtin         bool     `json:"builtin"`
	Type            string   `json:"type"`
	MITRETactics    []string `json:"mitre_tactics,omitempty"`
	MITRETechniques []string `json:"mitre_techniques,omitempty"`
	YAMLBody        string   `json:"yaml_body"`
}

func toRuleDTO(r siem.RuleInfo) siemRuleDTO {
	return siemRuleDTO{
		ID:              r.ID,
		Title:           r.Title,
		Level:           r.Severity,
		Enabled:         r.Enabled,
		Builtin:         r.Builtin,
		Type:            r.CorrelationType,
		MITRETactics:    r.MITRETactics,
		MITRETechniques: r.MITRETechniques,
		YAMLBody:        r.YAMLBody,
	}
}

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	rules, err := s.coord.SIEM().ListRules(r.Context(), p.TenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]siemRuleDTO, 0, len(rules))
	for _, rl := range rules {
		out = append(out, toRuleDTO(rl))
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out})
}

func (s *Server) handleSaveRule(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var body struct {
		YAMLBody string `json:"yaml_body"`
		Enabled  *bool  `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	info, err := s.coord.SIEM().UpsertTenantRule(r.Context(), p.TenantID, []byte(body.YAMLBody), enabled)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, p, "rule.save", "siem_rule", info.ID, "ok", nil, map[string]any{"title": info.Title, "enabled": info.Enabled})
	writeJSON(w, http.StatusOK, map[string]any{"rule": toRuleDTO(*info)})
}

const maxReplayEvents = 1000

func (s *Server) handleReplayRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		YAMLBody string             `json:"yaml_body"`
		Logs     []model.LogRecord  `json:"logs"`
		Spans    []model.SpanRecord `json:"spans"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	if len(body.Logs)+len(body.Spans) > maxReplayEvents {
		writeJSONError(w, http.StatusBadRequest, "replay batch exceeds 1000 event limit")
		return
	}
	replayCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	res, err := s.coord.SIEM().Replay(replayCtx, []byte(body.YAMLBody), body.Logs, body.Spans)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeJSONError(w, http.StatusGatewayTimeout, "rule replay timed out")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if res.Signals == nil {
		res.Signals = []model.SecuritySignal{}
	}
	if res.Diagnostics == nil {
		res.Diagnostics = []string{}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListCases(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	cases, err := s.coord.SIEM().ListCases(r.Context(), p.TenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if cases == nil {
		cases = []model.Case{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"cases": cases})
}

func (s *Server) handleCreateCase(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var body struct {
		Title       string   `json:"title"`
		Description string   `json:"description"`
		Severity    string   `json:"severity"`
		Assignee    string   `json:"assignee"`
		SignalIDs   []string `json:"signal_ids"`
		TraceIDs    []string `json:"trace_ids"`
		IOCTags     []string `json:"ioc_tags"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}

	c, err := s.coord.SIEM().CreateCaseFromSignals(
		r.Context(),
		p.TenantID,
		body.Title,
		body.Description,
		body.SignalIDs,
		body.IOCTags,
	)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated := false
	if strings.TrimSpace(body.Assignee) != "" {
		c.Assignee = strings.TrimSpace(body.Assignee)
		updated = true
	}
	if len(body.SignalIDs) == 0 && strings.TrimSpace(body.Severity) != "" {
		c.Severity = strings.ToLower(strings.TrimSpace(body.Severity))
		updated = true
	}
	for _, tr := range body.TraceIDs {
		tr = strings.TrimSpace(tr)
		if tr == "" {
			continue
		}
		if !containsString(c.TraceIDs, tr) {
			c.TraceIDs = append(c.TraceIDs, tr)
			updated = true
		}
	}
	if updated {
		if err := s.coord.Meta().UpdateCase(r.Context(), *c); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	s.recordAudit(r, p, "case.create", "case", c.ID, "ok", nil, map[string]any{"title": c.Title, "severity": c.Severity, "assignee": c.Assignee})
	writeJSON(w, http.StatusCreated, map[string]any{"case": c})
}

func (s *Server) handleGetCase(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	c, comments, err := s.coord.SIEM().GetCase(r.Context(), p.TenantID, id)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "case not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if comments == nil {
		comments = []model.CaseComment{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"case":     c,
		"comments": comments,
	})
}

func (s *Server) handleUpdateCaseStatus(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	var body struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	actor := p.Email
	if actor == "" {
		actor = string(p.Scope)
	}
	if err := s.coord.SIEM().UpdateCaseStatus(r.Context(), p.TenantID, id, actor, body.Status); err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "case not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, p, "case.update", "case", id, "ok", nil, map[string]any{"status": body.Status})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAddCaseComment(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	var body struct {
		Author string `json:"author"`
		Body   string `json:"body"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	author := strings.TrimSpace(p.Email)
	if author == "" {
		author = "operator"
	}
	cmt, err := s.coord.SIEM().AddCaseComment(r.Context(), p.TenantID, id, author, body.Body)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "case not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, p, "case.comment", "case", id, "ok", nil, map[string]any{
		"comment_id": cmt.ID,
		"author":     author,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"comment": cmt})
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
