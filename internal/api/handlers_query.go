package api

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/traces"
)

type serviceRED struct {
	Service   string  `json:"service"`
	Requests  int64   `json:"requests"`
	Errors    int64   `json:"errors"`
	ErrorRate float64 `json:"error_rate"`
	P95MS     float64 `json:"p95_ms"`
}

type overviewResponse struct {
	TenantID          string             `json:"tenant_id"`
	IngestEPS         float64            `json:"ingest_eps"`
	IngestBytesPerSec float64            `json:"ingest_bytes_per_sec"`
	StorageBytes      int64              `json:"storage_bytes"`
	QuotaBytes        int64              `json:"quota_bytes"`
	HotRingBytes      int64              `json:"hot_ring_bytes"`
	SegmentCount      int                `json:"segment_count"`
	SignalsBySeverity map[string]int     `json:"signals_by_severity"`
	OpenCases         int                `json:"open_cases"`
	TopEntities       []model.EntityRisk `json:"top_entities"`
	Services          []serviceRED       `json:"services"`
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	ctx := r.Context()
	section := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("section")))

	wantPosture := section == "" || section == "posture"
	wantEntities := section == "" || section == "entities"
	wantServices := section == "" || section == "services"
	if !wantPosture && !wantEntities && !wantServices {
		writeJSONError(w, http.StatusBadRequest, "invalid overview section")
		return
	}

	var (
		storageBytes int64
		quotaBytes   int64
		segCount     int
		hotBytes     int64
		eps, bps     float64
		openCases    int
	)
	sevCounts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
	}

	if wantPosture {
		storageBytes, _ = s.coord.Meta().TenantStorageBytes(ctx, p.TenantID)
		quotaBytes = s.cfg.TenantDiskQuotaBytes
		if ten, err := s.coord.Meta().GetTenant(ctx, p.TenantID); err == nil && ten.QuotaBytes > 0 {
			quotaBytes = ten.QuotaBytes
		}
		segs, _ := s.coord.Meta().ListSegments(ctx, p.TenantID, "", 0, math.MaxInt64)
		segCount = len(segs)
		hotStats := s.coord.Ring().Stats()
		hotBytes = hotStats.TenantBytes[p.TenantID]
		eps, bps = s.coord.IngestRates(p.TenantID)

		if sigs, err := s.coord.SIEM().ListSignals(ctx, p.TenantID, model.SignalFilter{Limit: 1000}); err == nil {
			for _, sig := range sigs {
				if sig.Status == model.SignalStatusBenign {
					continue
				}
				sev := strings.ToLower(strings.TrimSpace(sig.Severity))
				sevCounts[sev]++
			}
		}

		if cases, err := s.coord.SIEM().ListCases(ctx, p.TenantID); err == nil {
			for _, c := range cases {
				if c.Status == model.CaseStatusOpen || c.Status == model.CaseStatusInvestigating {
					openCases++
				}
			}
		}
	}

	topEntities := []model.EntityRisk{}
	if wantEntities {
		entLimit := int(parseInt64Param(r.URL.Query().Get("limit"), 10))
		if entLimit <= 0 {
			entLimit = 10
		}
		if loaded, err := s.coord.SIEM().TopRiskyEntities(ctx, p.TenantID, entLimit); err == nil && loaded != nil {
			topEntities = loaded
		}
	}

	services := []serviceRED{}
	if wantServices {
		spans, _ := s.coord.FetchTenantSpans(ctx, p.TenantID, 0, 0)
		topo := traces.BuildServiceTopology(spans)
		services = make([]serviceRED, 0, len(topo.Nodes))
		for _, n := range topo.Nodes {
			var errRate float64
			if n.SpanCount > 0 {
				errRate = float64(n.Errors) / float64(n.SpanCount)
			}
			services = append(services, serviceRED{
				Service:   n.Service,
				Requests:  n.SpanCount,
				Errors:    n.Errors,
				ErrorRate: errRate,
				P95MS:     n.P95MS,
			})
		}
	}

	writeJSON(w, http.StatusOK, overviewResponse{
		TenantID:          p.TenantID,
		IngestEPS:         eps,
		IngestBytesPerSec: bps,
		StorageBytes:      storageBytes,
		QuotaBytes:        quotaBytes,
		HotRingBytes:      hotBytes,
		SegmentCount:      segCount,
		SignalsBySeverity: sevCounts,
		OpenCases:         openCases,
		TopEntities:       topEntities,
		Services:          services,
	})
}

func (s *Server) handleQuery(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var req model.QueryRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeJSONError(w, "invalid query JSON: ", err)
		return
	}
	res, err := s.coord.SIQL().Execute(r.Context(), p.TenantID, req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if res.Columns == nil {
		res.Columns = []string{}
	}
	if res.Rows == nil {
		res.Rows = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListTraces(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	q := r.URL.Query()

	startNS := parseInt64Param(q.Get("start_ns"), 0)
	endNS := parseInt64Param(q.Get("end_ns"), 0)
	limit := int(parseInt64Param(q.Get("limit"), 50))
	if limit <= 0 {
		limit = 50
	}
	serviceFilter := strings.TrimSpace(q.Get("service"))
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
	minDurMS := parseFloat64Param(q.Get("min_duration_ms"), 0)

	spans, err := s.coord.FetchTenantSpans(r.Context(), p.TenantID, startNS, endNS)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	all := traces.SummarizeTraces(spans, 0)
	filtered := make([]traces.TraceSummary, 0, len(all))
	for _, ts := range all {
		if serviceFilter != "" && !summaryHasService(ts, serviceFilter) {
			continue
		}
		if minDurMS > 0 && ts.DurationMS < minDurMS {
			continue
		}
		switch statusFilter {
		case "error", "err":
			if ts.ErrorCount == 0 {
				continue
			}
		case "ok":
			if ts.ErrorCount > 0 {
				continue
			}
		}
		filtered = append(filtered, ts)
		if len(filtered) >= limit {
			break
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"traces": filtered})
}

func summaryHasService(ts traces.TraceSummary, svc string) bool {
	if ts.RootService == svc {
		return true
	}
	for _, s := range ts.Services {
		if s == svc {
			return true
		}
	}
	return false
}

func (s *Server) handleGetTrace(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	traceID := strings.TrimSpace(chi.URLParam(r, "traceID"))
	if traceID == "" {
		writeJSONError(w, http.StatusBadRequest, "trace_id is required")
		return
	}

	spans, logs, err := s.coord.LookupTrace(r.Context(), p.TenantID, traceID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(spans) == 0 && len(logs) == 0 {
		writeJSONError(w, http.StatusNotFound, "trace not found")
		return
	}

	wf := traces.BuildWaterfall(spans, logs)
	if wf.CriticalPathSpanIDs == nil {
		wf.CriticalPathSpanIDs = []string{}
	}
	if wf.Spans == nil {
		wf.Spans = []model.SpanRecord{}
	}
	if wf.Logs == nil {
		wf.Logs = []model.LogRecord{}
	}
	writeJSON(w, http.StatusOK, wf)
}

type topologyNodeDTO struct {
	Service string  `json:"service"`
	Calls   int64   `json:"calls"`
	Errors  int64   `json:"errors"`
	P50MS   float64 `json:"p50_ms"`
	P95MS   float64 `json:"p95_ms"`
	P99MS   float64 `json:"p99_ms"`
}

type topologyEdgeDTO struct {
	Source string  `json:"source"`
	Target string  `json:"target"`
	Calls  int64   `json:"calls"`
	Errors int64   `json:"errors"`
	P95MS  float64 `json:"p95_ms"`
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	q := r.URL.Query()
	startNS := parseInt64Param(q.Get("start_ns"), 0)
	endNS := parseInt64Param(q.Get("end_ns"), 0)

	spans, err := s.coord.FetchTenantSpans(r.Context(), p.TenantID, startNS, endNS)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	graph := traces.BuildServiceTopology(spans)
	nodes := make([]topologyNodeDTO, 0, len(graph.Nodes))
	for _, n := range graph.Nodes {
		nodes = append(nodes, topologyNodeDTO{
			Service: n.Service,
			Calls:   n.SpanCount,
			Errors:  n.Errors,
			P50MS:   n.P50MS,
			P95MS:   n.P95MS,
			P99MS:   n.P99MS,
		})
	}
	edges := make([]topologyEdgeDTO, 0, len(graph.Edges))
	for _, e := range graph.Edges {
		edges = append(edges, topologyEdgeDTO{
			Source: e.Source,
			Target: e.Target,
			Calls:  e.Calls,
			Errors: e.Errors,
			P95MS:  e.P95MS,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": nodes,
		"edges": edges,
	})
}

func (s *Server) handleListMetricNames(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	names := s.coord.Metrics().ListNames(p.TenantID)
	if names == nil {
		names = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"names": names})
}

type metricPointDTO struct {
	Timestamp       int64   `json:"timestamp"`
	Value           float64 `json:"value"`
	P50             float64 `json:"p50"`
	P95             float64 `json:"p95"`
	P99             float64 `json:"p99"`
	ExemplarTraceID string  `json:"exemplar_trace_id,omitempty"`
	ExemplarSpanID  string  `json:"exemplar_span_id,omitempty"`
}

type metricSeriesDTO struct {
	Service string           `json:"service"`
	Points  []metricPointDTO `json:"points"`
}

func (s *Server) handleMetricSeries(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	q := r.URL.Query()
	name := strings.TrimSpace(q.Get("name"))
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "metric name is required")
		return
	}

	nowNS := time.Now().UTC().UnixNano()
	endNS := parseInt64Param(q.Get("end_ns"), nowNS)
	if endNS <= 0 {
		endNS = nowNS
	}
	startNS := parseInt64Param(q.Get("start_ns"), endNS-int64(time.Hour))
	if startNS < 0 {
		startNS = 0
	}

	stepDur := time.Minute
	if rawStep := strings.TrimSpace(q.Get("step")); rawStep != "" {
		d, err := time.ParseDuration(rawStep)
		if err != nil || d <= 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid step duration")
			return
		}
		stepDur = d
	}

	rawSeries := s.coord.Metrics().QuerySeries(p.TenantID, name, startNS, endNS, stepDur)
	out := make([]metricSeriesDTO, 0, len(rawSeries))
	for _, sr := range rawSeries {
		pts := make([]metricPointDTO, 0, len(sr.Points))
		for _, pt := range sr.Points {
			pts = append(pts, metricPointDTO{
				Timestamp:       pt.Timestamp,
				Value:           pt.Value,
				P50:             pt.Min + 0.5*(pt.Value-pt.Min),
				P95:             pt.Max,
				P99:             pt.Max,
				ExemplarTraceID: pt.ExemplarTraceID,
				ExemplarSpanID:  pt.ExemplarSpanID,
			})
		}
		out = append(out, metricSeriesDTO{
			Service: sr.Service,
			Points:  pts,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"name":   name,
		"series": out,
	})
}

func parseInt64Param(raw string, def int64) int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return def
	}
	return v
}

func parseFloat64Param(raw string, def float64) float64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return def
	}
	return v
}
