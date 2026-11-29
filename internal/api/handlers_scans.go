package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/traces"
)

func (s *Server) buildRuntimeExposureIndex(ctx context.Context, tenantID string) (map[string]bool, map[string]int) {
	activeServices := make(map[string]bool)
	signalsByEntity := make(map[string]int)

	if spans, err := s.coord.FetchTenantSpans(ctx, tenantID, 0, 0); err == nil {
		topo := traces.BuildServiceTopology(spans)
		for _, n := range topo.Nodes {
			if n.Service != "" {
				activeServices[strings.ToLower(n.Service)] = true
			}
		}
	}

	if sigs, err := s.coord.SIEM().ListSignals(ctx, tenantID, model.SignalFilter{Limit: 500}); err == nil {
		for _, sig := range sigs {
			if sig.Status == model.SignalStatusBenign {
				continue
			}
			if svc := strings.ToLower(strings.TrimSpace(sig.Attrs["service"])); svc != "" {
				activeServices[svc] = true
				signalsByEntity[svc]++
			}
			if sig.EntityType == "service" && sig.EntityID != "" {
				key := strings.ToLower(strings.TrimSpace(sig.EntityID))
				activeServices[key] = true
				signalsByEntity[key]++
			}
		}
	}

	return activeServices, signalsByEntity
}

func enrichFindingRuntimeCorrelation(
	findings []model.ScanFinding,
	activeServices map[string]bool,
	signalsByService map[string]int,
) int {
	exposedOpen := 0
	for i := range findings {
		svcKey := strings.ToLower(strings.TrimSpace(findings[i].Service))
		if svcKey != "" && activeServices[svcKey] {
			findings[i].RuntimeExposed = true
			findings[i].RuntimeSignalCount = signalsByService[svcKey]
			if findings[i].Status == model.FindingStatusOpen || findings[i].Status == model.FindingStatusTriaging {
				exposedOpen++
			}
		}
	}
	return exposedOpen
}

func (s *Server) handleGetScanSummary(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	ctx := r.Context()

	sum, err := s.coord.Meta().GetScanSummary(ctx, p.TenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	activeServices, signalsBySvc := s.buildRuntimeExposureIndex(ctx, p.TenantID)
	if len(activeServices) > 0 {
		openFindings, fErr := s.coord.Meta().ListScanFindings(ctx, p.TenantID, model.FindingFilter{
			Limit: 5000,
		})
		if fErr == nil {
			sum.RuntimeExposedCount = enrichFindingRuntimeCorrelation(openFindings, activeServices, signalsBySvc)
		}
	}

	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleListScanRuns(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	q := r.URL.Query()
	limit := int(parseInt64Param(q.Get("limit"), 50))
	runs, err := s.coord.Meta().ListScanRuns(
		r.Context(),
		p.TenantID,
		strings.TrimSpace(q.Get("repo")),
		strings.TrimSpace(q.Get("scanner")),
		limit,
	)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if runs == nil {
		runs = []model.ScanRun{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) handleListScanFindings(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	ctx := r.Context()
	q := r.URL.Query()
	limit := int(parseInt64Param(q.Get("limit"), 200))

	filter := model.FindingFilter{
		Status:   strings.TrimSpace(q.Get("status")),
		Severity: strings.TrimSpace(q.Get("severity")),
		Scanner:  strings.TrimSpace(q.Get("scanner")),
		Category: strings.TrimSpace(q.Get("category")),
		Repo:     strings.TrimSpace(q.Get("repo")),
		Branch:   strings.TrimSpace(q.Get("branch")),
		Service:  strings.TrimSpace(q.Get("service")),
		Search:   strings.TrimSpace(q.Get("search")),
		Limit:    limit,
	}

	findings, err := s.coord.Meta().ListScanFindings(ctx, p.TenantID, filter)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if findings == nil {
		findings = []model.ScanFinding{}
	}

	activeServices, signalsBySvc := s.buildRuntimeExposureIndex(ctx, p.TenantID)
	enrichFindingRuntimeCorrelation(findings, activeServices, signalsBySvc)

	writeJSON(w, http.StatusOK, map[string]any{"findings": findings})
}

func (s *Server) handleUpdateScanFindingStatus(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	var body struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	if err := s.coord.Meta().UpdateFindingStatus(r.Context(), p.TenantID, id, body.Status); err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "finding not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
