package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/phr3nzy/siembox/internal/hotring"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siql"
	"github.com/phr3nzy/siembox/internal/traces"
)

type serviceRED struct {
	Service   string  `json:"service"`
	Requests  int64   `json:"requests"`
	Errors    int64   `json:"errors"`
	ErrorRate float64 `json:"error_rate"`
	P50MS     float64 `json:"p50_ms"`
	P95MS     float64 `json:"p95_ms"`
	P99MS     float64 `json:"p99_ms"`
}

type overviewStreamDTO struct {
	Signal           model.SignalType `json:"signal"`
	IngestEPS        float64          `json:"ingest_eps"`
	TotalRows        int64            `json:"total_rows"`
	ColdRows         int64            `json:"cold_rows"`
	L0Rows           int64            `json:"l0_rows"`
	L0RawBytes       int64            `json:"l0_raw_bytes"`
	HotRows          int64            `json:"hot_rows"`
	RawBytes         int64            `json:"raw_bytes"`
	StorageBytes     int64            `json:"storage_bytes"`
	SavedBytes       int64            `json:"saved_bytes"`
	CompressionRatio float64          `json:"compression_ratio"`
	CompressionPct   float64          `json:"compression_pct"`
	SegmentCount     int              `json:"segment_count"`
	L0Segments       int              `json:"l0_segments"`
	L1Segments       int              `json:"l1_segments"`
	RetentionDays    int              `json:"retention_days"`
	MinTS            int64            `json:"min_ts"`
	MaxTS            int64            `json:"max_ts"`
}

type overviewResponse struct {
	TenantID             string              `json:"tenant_id"`
	IngestEPS            float64             `json:"ingest_eps"`
	IngestBytesPerSec    float64             `json:"ingest_bytes_per_sec"`
	IngestLogsEPS        float64             `json:"ingest_logs_eps"`
	IngestSpansEPS       float64             `json:"ingest_spans_eps"`
	IngestMetricsEPS     float64             `json:"ingest_metrics_eps"`
	StorageBytes         int64               `json:"storage_bytes"`
	StorageRawBytes      int64               `json:"storage_raw_bytes"`
	StorageSavedBytes    int64               `json:"storage_saved_bytes"`
	CompressionRatio     float64             `json:"compression_ratio"`
	CompressionPct       float64             `json:"compression_pct"`
	QuotaBytes           int64               `json:"quota_bytes"`
	HotRingBytes         int64               `json:"hot_ring_bytes"`
	HotRingCapBytes      int64               `json:"hot_ring_cap_bytes"`
	HotEvents            int64               `json:"hot_events"`
	LiveSubscribers      int                 `json:"live_subscribers"`
	WALBytes             int64               `json:"wal_bytes"`
	L0BufferedRows       int64               `json:"l0_buffered_rows"`
	L0BufferedBytes      int64               `json:"l0_buffered_bytes"`
	SegmentCount         int                 `json:"segment_count"`
	L0Segments           int                 `json:"l0_segments"`
	L1Segments           int                 `json:"l1_segments"`
	ColdRows             int64               `json:"cold_rows"`
	SignalsBySeverity    map[string]int      `json:"signals_by_severity"`
	SignalsByStatus      map[string]int      `json:"signals_by_status"`
	EnabledRules         int                 `json:"enabled_rules"`
	TotalRules           int                 `json:"total_rules"`
	CorrelationKeys      int                 `json:"correlation_keys"`
	TrackedEntities      int                 `json:"tracked_entities"`
	OpenCases            int                 `json:"open_cases"`
	CasesByStatus        map[string]int      `json:"cases_by_status"`
	ActiveServices       int                 `json:"active_services"`
	ActiveHosts          int                 `json:"active_hosts"`
	MetricSeries         int                 `json:"metric_series"`
	MetricNames          int                 `json:"metric_names"`
	RetentionLogsDays    int                 `json:"retention_logs_days"`
	RetentionMetricsDays int                 `json:"retention_metrics_days"`
	Streams              []overviewStreamDTO `json:"streams"`
	TopEntities          []model.EntityRisk  `json:"top_entities"`
	Services             []serviceRED        `json:"services"`
	ServiceEdges         int                 `json:"service_edges"`
}

func computeCompressionMetrics(rawBytes, storageBytes int64) (savedBytes int64, ratio float64, pct float64) {
	if storageBytes <= 0 || rawBytes <= 0 {
		return 0, 0, 0
	}
	ratio = float64(rawBytes) / float64(storageBytes)
	if rawBytes > storageBytes {
		savedBytes = rawBytes - storageBytes
		pct = (float64(savedBytes) / float64(rawBytes)) * 100.0
	}
	return savedBytes, ratio, pct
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
		storageBytes         int64
		storageRawBytes      int64
		storageSavedBytes    int64
		compressionRatio     float64
		compressionPct       float64
		quotaBytes           int64
		segCount             int
		l0Segments           int
		l1Segments           int
		coldRows             int64
		hotBytes             int64
		hotCapBytes          int64
		hotEvents            int64
		liveSubs             int
		walBytes             int64
		l0Rows               int64
		l0Bytes              int64
		eps, bps             float64
		logsEPS              float64
		spansEPS             float64
		metricsEPS           float64
		enabledRules         int
		totalRules           int
		corrKeys             int
		trackedEntities      int
		openCases            int
		activeServices       int
		activeHosts          int
		metricSeries         int
		metricNames          int
		retentionLogsDays    int
		retentionSpansDays   int
		retentionMetricsDays int
		serviceEdges         int
	)
	sevCounts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
	}
	sigStatus := map[string]int{
		model.SignalStatusOpen:      0,
		model.SignalStatusTriaging:  0,
		model.SignalStatusEscalated: 0,
		model.SignalStatusBenign:    0,
	}
	caseStatus := map[string]int{
		model.CaseStatusOpen:          0,
		model.CaseStatusInvestigating: 0,
		model.CaseStatusResolved:      0,
		model.CaseStatusFalsePositive: 0,
	}
	streams := []overviewStreamDTO{}

	if wantPosture {
		quotaBytes = s.cfg.TenantDiskQuotaBytes
		if ten, err := s.coord.Meta().GetTenant(ctx, p.TenantID); err == nil && ten.QuotaBytes > 0 {
			quotaBytes = ten.QuotaBytes
		}
		retentionLogsDays = s.cfg.RetentionLogsDays
		if retentionLogsDays <= 0 {
			retentionLogsDays = 30
		}
		retentionSpansDays = retentionLogsDays
		retentionMetricsDays = s.cfg.RetentionMetricsDays
		if retentionMetricsDays <= 0 {
			retentionMetricsDays = 90
		}
		if ts, tErr := s.coord.Meta().GetTenantSettings(ctx, p.TenantID); tErr == nil && ts != nil {
			if ts.RetentionLogsDays > 0 {
				retentionLogsDays = ts.RetentionLogsDays
			}
			if ts.RetentionSpansDays > 0 {
				retentionSpansDays = ts.RetentionSpansDays
			}
			if ts.RetentionMetricsDays > 0 {
				retentionMetricsDays = ts.RetentionMetricsDays
			}
		}

		segSum, _ := s.coord.Meta().GetTenantStorageSummary(ctx, p.TenantID)
		if segSum != nil {
			storageBytes = segSum.StorageBytes
			storageRawBytes = segSum.RawBytes
			segCount = segSum.SegmentCount
			l0Segments = segSum.L0Segments
			l1Segments = segSum.L1Segments
			coldRows = segSum.RowCount
			storageSavedBytes, compressionRatio, compressionPct = computeCompressionMetrics(storageRawBytes, storageBytes)
		}

		var ringStats hotring.TenantRingStats
		activeServices, activeHosts, metricSeries, metricNames, ringStats = s.coord.TenantActiveInventory(p.TenantID)
		hotBytes = ringStats.Bytes
		hotCapBytes = ringStats.CapBytes
		liveSubs = ringStats.Subscribers
		for _, c := range ringStats.SignalCounts {
			hotEvents += c
		}

		l0St := s.coord.TenantL0Stats(p.TenantID)
		l0Rows = l0St.BufferedRows
		l0Bytes = l0St.BufferedBytes
		walBytes = l0St.WALBytes

		rates := s.coord.IngestRateBreakdown(p.TenantID)
		eps = rates.EPS
		bps = rates.BytesPerSec
		logsEPS = rates.LogsEPS
		spansEPS = rates.SpansEPS
		metricsEPS = rates.MetricsEPS

		streamDefs := []struct {
			sig        model.SignalType
			eps        float64
			l0Rows     int64
			l0RawBytes int64
			retDay     int
		}{
			{sig: model.SignalLogs, eps: logsEPS, l0Rows: l0St.LogsRows, l0RawBytes: l0St.LogsRawBytes, retDay: retentionLogsDays},
			{sig: model.SignalSpans, eps: spansEPS, l0Rows: l0St.SpansRows, l0RawBytes: l0St.SpansRawBytes, retDay: retentionSpansDays},
			{sig: model.SignalMetrics, eps: metricsEPS, l0Rows: l0St.MetricsRows, l0RawBytes: l0St.MetricsRawBytes, retDay: retentionMetricsDays},
		}
		streams = make([]overviewStreamDTO, 0, len(streamDefs))
		for _, sd := range streamDefs {
			var coldCnt, rawB, storB, minTS, maxTS int64
			var sCnt, sL0, sL1 int
			if segSum != nil {
				if st, ok := segSum.BySignal[sd.sig]; ok {
					coldCnt = st.RowCount
					rawB = st.RawBytes
					storB = st.StorageBytes
					sCnt = st.SegmentCount
					sL0 = st.L0Segments
					sL1 = st.L1Segments
					minTS = st.MinTS
					maxTS = st.MaxTS
				}
			}
			savedB, sRatio, sPct := computeCompressionMetrics(rawB, storB)
			streams = append(streams, overviewStreamDTO{
				Signal:           sd.sig,
				IngestEPS:        sd.eps,
				TotalRows:        coldCnt + sd.l0Rows,
				ColdRows:         coldCnt,
				L0Rows:           sd.l0Rows,
				L0RawBytes:       sd.l0RawBytes,
				HotRows:          ringStats.SignalCounts[sd.sig],
				RawBytes:         rawB,
				StorageBytes:     storB,
				SavedBytes:       savedB,
				CompressionRatio: sRatio,
				CompressionPct:   sPct,
				SegmentCount:     sCnt,
				L0Segments:       sL0,
				L1Segments:       sL1,
				RetentionDays:    sd.retDay,
				MinTS:            minTS,
				MaxTS:            maxTS,
			})
		}

		if grouped, err := s.coord.Meta().CountActiveSignalsBySeverity(ctx, p.TenantID); err == nil {
			sevCounts = grouped
		}
		if stGrouped, err := s.coord.Meta().CountSignalsByStatus(ctx, p.TenantID); err == nil {
			sigStatus = stGrouped
		}
		enabledRules, totalRules, corrKeys, _ = s.coord.SIEM().TenantRuntimeStats(ctx, p.TenantID)
		trackedEntities, _ = s.coord.Meta().CountTrackedEntities(ctx, p.TenantID)

		if cGrouped, err := s.coord.Meta().CountCasesByStatus(ctx, p.TenantID); err == nil {
			caseStatus = cGrouped
			openCases = caseStatus[model.CaseStatusOpen] + caseStatus[model.CaseStatusInvestigating]
		} else {
			openCases, _ = s.coord.Meta().CountOpenCases(ctx, p.TenantID)
		}
	}

	topEntities := []model.EntityRisk{}
	if wantEntities {
		entLimit := parseIntParam(r.URL.Query().Get("limit"), 10, 500)
		if loaded, err := s.coord.SIEM().TopRiskyEntities(ctx, p.TenantID, entLimit); err == nil && loaded != nil {
			topEntities = loaded
		}
	}

	services := []serviceRED{}
	if wantServices {
		topo, _ := s.coord.ServiceTopology(ctx, p.TenantID, 0, 0)
		if topo == nil {
			topo = &traces.ServiceGraph{}
		}
		serviceEdges = len(topo.Edges)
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
				P50MS:     n.P50MS,
				P95MS:     n.P95MS,
				P99MS:     n.P99MS,
			})
		}
	}

	writeJSON(w, http.StatusOK, overviewResponse{
		TenantID:             p.TenantID,
		IngestEPS:            eps,
		IngestBytesPerSec:    bps,
		IngestLogsEPS:        logsEPS,
		IngestSpansEPS:       spansEPS,
		IngestMetricsEPS:     metricsEPS,
		StorageBytes:         storageBytes,
		StorageRawBytes:      storageRawBytes,
		StorageSavedBytes:    storageSavedBytes,
		CompressionRatio:     compressionRatio,
		CompressionPct:       compressionPct,
		QuotaBytes:           quotaBytes,
		HotRingBytes:         hotBytes,
		HotRingCapBytes:      hotCapBytes,
		HotEvents:            hotEvents,
		LiveSubscribers:      liveSubs,
		WALBytes:             walBytes,
		L0BufferedRows:       l0Rows,
		L0BufferedBytes:      l0Bytes,
		SegmentCount:         segCount,
		L0Segments:           l0Segments,
		L1Segments:           l1Segments,
		ColdRows:             coldRows,
		SignalsBySeverity:    sevCounts,
		SignalsByStatus:      sigStatus,
		EnabledRules:         enabledRules,
		TotalRules:           totalRules,
		CorrelationKeys:      corrKeys,
		TrackedEntities:      trackedEntities,
		OpenCases:            openCases,
		CasesByStatus:        caseStatus,
		ActiveServices:       activeServices,
		ActiveHosts:          activeHosts,
		MetricSeries:         metricSeries,
		MetricNames:          metricNames,
		RetentionLogsDays:    retentionLogsDays,
		RetentionMetricsDays: retentionMetricsDays,
		Streams:              streams,
		TopEntities:          topEntities,
		Services:             services,
		ServiceEdges:         serviceEdges,
	})
}

func (s *Server) handleQuery(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var req model.QueryRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeJSONError(w, "invalid query JSON: ", err)
		return
	}
	if ast, parseErr := siql.Parse(req.Query); parseErr == nil && ast.Source == model.SignalAudit {
		if !p.CanQueryAudit() {
			writeJSONError(w, http.StatusForbidden, "audit queries require owner, admin, or analyst role")
			return
		}
	}
	qCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := s.coord.SIQL().Execute(qCtx, p.TenantID, req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeJSONError(w, http.StatusGatewayTimeout, "query timed out")
			return
		}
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
	limit := parseIntParam(q.Get("limit"), 50, 1000)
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
	P50MS  float64 `json:"p50_ms"`
	P95MS  float64 `json:"p95_ms"`
	P99MS  float64 `json:"p99_ms"`
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	q := r.URL.Query()
	startNS := parseInt64Param(q.Get("start_ns"), 0)
	endNS := parseInt64Param(q.Get("end_ns"), 0)

	graph, err := s.coord.ServiceTopology(r.Context(), p.TenantID, startNS, endNS)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if graph == nil {
		graph = &traces.ServiceGraph{}
	}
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
			P50MS:  e.P50MS,
			P95MS:  e.P95MS,
			P99MS:  e.P99MS,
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
	Min             float64 `json:"min,omitempty"`
	Max             float64 `json:"max,omitempty"`
	Count           uint64  `json:"count,omitempty"`
	P50             float64 `json:"p50,omitempty"`
	P95             float64 `json:"p95,omitempty"`
	P99             float64 `json:"p99,omitempty"`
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
				Min:             pt.Min,
				Max:             pt.Max,
				Count:           pt.Count,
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

func parseIntParam(raw string, def, max int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return def
	}
	if max > 0 && v > max {
		return max
	}
	return v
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
