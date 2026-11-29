package sdk

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

// Client is an idiomatic Go SDK client for Siembox OTLP ingestion, NDJSON ingestion, and SiQL queries.
type Client struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
	useGzip    bool
}

// Option customizes a Siembox SDK Client.
type Option func(*Client)

// WithHTTPClient configures a custom *http.Client for requests.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithGzip enables or disables gzip request compression for OTLP and NDJSON uploads.
func WithGzip(enabled bool) Option {
	return func(c *Client) {
		c.useGzip = enabled
	}
}

// New constructs a Siembox SDK Client targeting baseURL (e.g. "https://ingest.siembox.com") with apiKey.
func New(baseURL, apiKey string, opts ...Option) *Client {
	c := &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		apiKey:  strings.TrimSpace(apiKey),
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// QueryOption configures optional bounds for Client.Query.
type QueryOption func(*model.QueryRequest)

// WithTimeRange scopes a SiQL query to [startNS, endNS] in epoch nanoseconds.
func WithTimeRange(startNS, endNS int64) QueryOption {
	return func(r *model.QueryRequest) {
		r.StartNS = startNS
		r.EndNS = endNS
	}
}

// WithLimit caps the maximum number of returned rows.
func WithLimit(limit int) QueryOption {
	return func(r *model.QueryRequest) {
		r.Limit = limit
	}
}

// SendLogs encodes and exports normalized LogRecords over OTLP/HTTP Protobuf (/v1/logs).
func (c *Client) SendLogs(ctx context.Context, logs []model.LogRecord) error {
	if len(logs) == 0 {
		return nil
	}
	type resKey struct{ service, host string }
	grouped := make(map[resKey][]*logspb.LogRecord)
	var order []resKey

	for _, rec := range logs {
		svc := rec.Service
		if svc == "" {
			svc = "unknown"
		}
		k := resKey{service: svc, host: rec.Host}
		if _, ok := grouped[k]; !ok {
			order = append(order, k)
		}
		ts := rec.Timestamp
		if ts <= 0 {
			ts = time.Now().UTC().UnixNano()
		}
		obs := rec.IngestTS
		if obs <= 0 {
			obs = ts
		}
		sevNum := logspb.SeverityNumber(rec.SeverityNum)
		if sevNum == 0 {
			sevNum = severityToOTLPNum(rec.Severity)
		}
		grouped[k] = append(grouped[k], &logspb.LogRecord{
			TimeUnixNano:         uint64(ts),
			ObservedTimeUnixNano: uint64(obs),
			SeverityNumber:       sevNum,
			SeverityText:         rec.Severity,
			Body:                 &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: rec.Body}},
			Attributes:           mapToOTLPKVs(rec.Attrs),
			TraceId:              decodeHexID(rec.TraceID, 16),
			SpanId:               decodeHexID(rec.SpanID, 8),
		})
	}

	req := &collogspb.ExportLogsServiceRequest{
		ResourceLogs: make([]*logspb.ResourceLogs, 0, len(order)),
	}
	for _, k := range order {
		req.ResourceLogs = append(req.ResourceLogs, &logspb.ResourceLogs{
			Resource: &resourcepb.Resource{
				Attributes: resourceAttrs(k.service, k.host),
			},
			ScopeLogs: []*logspb.ScopeLogs{{
				LogRecords: grouped[k],
			}},
		})
	}

	raw, err := proto.Marshal(req)
	if err != nil {
		return fmt.Errorf("sdk: marshal OTLP logs: %w", err)
	}
	return c.postBytes(ctx, "/v1/logs", "application/x-protobuf", raw)
}

// SendSpans encodes and exports normalized SpanRecords over OTLP/HTTP Protobuf (/v1/traces).
func (c *Client) SendSpans(ctx context.Context, spans []model.SpanRecord) error {
	if len(spans) == 0 {
		return nil
	}
	type resKey struct{ service, host string }
	grouped := make(map[resKey][]*tracepb.Span)
	var order []resKey

	for _, sp := range spans {
		svc := sp.Service
		if svc == "" {
			svc = "unknown"
		}
		k := resKey{service: svc, host: sp.Host}
		if _, ok := grouped[k]; !ok {
			order = append(order, k)
		}
		startNS := sp.Timestamp
		if startNS <= 0 {
			startNS = time.Now().UTC().UnixNano()
		}
		endNS := sp.EndTimestamp
		if endNS < startNS {
			endNS = startNS + sp.DurationNS
		}
		if endNS < startNS {
			endNS = startNS
		}

		var evs []*tracepb.Span_Event
		for _, ev := range sp.Events {
			evTS := ev.Timestamp
			if evTS <= 0 {
				evTS = startNS
			}
			evs = append(evs, &tracepb.Span_Event{
				TimeUnixNano: uint64(evTS),
				Name:         ev.Name,
				Attributes:   mapToOTLPKVs(ev.Attrs),
			})
		}

		grouped[k] = append(grouped[k], &tracepb.Span{
			TraceId:           decodeHexID(sp.TraceID, 16),
			SpanId:            decodeHexID(sp.SpanID, 8),
			ParentSpanId:      decodeHexID(sp.ParentSpanID, 8),
			Name:              sp.Operation,
			Kind:              spanKindToOTLP(sp.Kind),
			StartTimeUnixNano: uint64(startNS),
			EndTimeUnixNano:   uint64(endNS),
			Attributes:        mapToOTLPKVs(sp.Attrs),
			Events:            evs,
			Status: &tracepb.Status{
				Code:    spanStatusToOTLP(sp.StatusCode),
				Message: sp.StatusMsg,
			},
		})
	}

	req := &coltracepb.ExportTraceServiceRequest{
		ResourceSpans: make([]*tracepb.ResourceSpans, 0, len(order)),
	}
	for _, k := range order {
		req.ResourceSpans = append(req.ResourceSpans, &tracepb.ResourceSpans{
			Resource: &resourcepb.Resource{
				Attributes: resourceAttrs(k.service, k.host),
			},
			ScopeSpans: []*tracepb.ScopeSpans{{
				Spans: grouped[k],
			}},
		})
	}

	raw, err := proto.Marshal(req)
	if err != nil {
		return fmt.Errorf("sdk: marshal OTLP spans: %w", err)
	}
	return c.postBytes(ctx, "/v1/traces", "application/x-protobuf", raw)
}

// SendMetrics encodes and exports MetricPoints over OTLP/HTTP Protobuf (/v1/metrics).
func (c *Client) SendMetrics(ctx context.Context, points []model.MetricPoint) error {
	if len(points) == 0 {
		return nil
	}
	type resKey struct{ service, host string }
	grouped := make(map[resKey][]*metricspb.Metric)
	var order []resKey

	for _, pt := range points {
		svc := pt.Service
		if svc == "" {
			svc = "unknown"
		}
		k := resKey{service: svc, host: pt.Host}
		if _, ok := grouped[k]; !ok {
			order = append(order, k)
		}

		ts := pt.Timestamp
		if ts <= 0 {
			ts = time.Now().UTC().UnixNano()
		}
		var exemplars []*metricspb.Exemplar
		if pt.ExemplarTraceID != "" {
			exemplars = []*metricspb.Exemplar{{
				TimeUnixNano: uint64(ts),
				Value:        &metricspb.Exemplar_AsDouble{AsDouble: pt.Value},
				TraceId:      decodeHexID(pt.ExemplarTraceID, 16),
				SpanId:       decodeHexID(pt.ExemplarSpanID, 8),
			}}
		}

		var m *metricspb.Metric
		switch pt.Kind {
		case model.MetricKindHistogram:
			sumVal := pt.Sum
			if sumVal == 0 && pt.Value != 0 {
				cnt := pt.Count
				if cnt == 0 {
					cnt = 1
				}
				sumVal = pt.Value * float64(cnt)
			}
			cnt := pt.Count
			if cnt == 0 {
				cnt = 1
			}
			m = &metricspb.Metric{
				Name: pt.Name,
				Data: &metricspb.Metric_Histogram{
					Histogram: &metricspb.Histogram{
						DataPoints: []*metricspb.HistogramDataPoint{{
							Attributes:     mapToOTLPKVs(pt.Attrs),
							TimeUnixNano:   uint64(ts),
							Count:          cnt,
							Sum:            proto.Float64(sumVal),
							ExplicitBounds: pt.Buckets,
							BucketCounts:   pt.BucketCounts,
							Exemplars:      exemplars,
						}},
					},
				},
			}
		case model.MetricKindCounter:
			m = &metricspb.Metric{
				Name: pt.Name,
				Data: &metricspb.Metric_Sum{
					Sum: &metricspb.Sum{
						IsMonotonic: true,
						DataPoints: []*metricspb.NumberDataPoint{{
							Attributes:   mapToOTLPKVs(pt.Attrs),
							TimeUnixNano: uint64(ts),
							Value:        &metricspb.NumberDataPoint_AsDouble{AsDouble: pt.Value},
							Exemplars:    exemplars,
						}},
					},
				},
			}
		default:
			m = &metricspb.Metric{
				Name: pt.Name,
				Data: &metricspb.Metric_Gauge{
					Gauge: &metricspb.Gauge{
						DataPoints: []*metricspb.NumberDataPoint{{
							Attributes:   mapToOTLPKVs(pt.Attrs),
							TimeUnixNano: uint64(ts),
							Value:        &metricspb.NumberDataPoint_AsDouble{AsDouble: pt.Value},
							Exemplars:    exemplars,
						}},
					},
				},
			}
		}
		grouped[k] = append(grouped[k], m)
	}

	req := &colmetricspb.ExportMetricsServiceRequest{
		ResourceMetrics: make([]*metricspb.ResourceMetrics, 0, len(order)),
	}
	for _, k := range order {
		req.ResourceMetrics = append(req.ResourceMetrics, &metricspb.ResourceMetrics{
			Resource: &resourcepb.Resource{
				Attributes: resourceAttrs(k.service, k.host),
			},
			ScopeMetrics: []*metricspb.ScopeMetrics{{
				Metrics: grouped[k],
			}},
		})
	}

	raw, err := proto.Marshal(req)
	if err != nil {
		return fmt.Errorf("sdk: marshal OTLP metrics: %w", err)
	}
	return c.postBytes(ctx, "/v1/metrics", "application/x-protobuf", raw)
}

// SendNDJSON sends raw newline-delimited JSON logs to /api/v1/ingest/ndjson.
func (c *Client) SendNDJSON(ctx context.Context, rawNDJSON []byte) error {
	if len(bytes.TrimSpace(rawNDJSON)) == 0 {
		return nil
	}
	return c.postBytes(ctx, "/api/v1/ingest/ndjson", "application/x-ndjson", rawNDJSON)
}

// ScanUploadResponse describes the outcome returned by POST /api/v1/ingest/scan.
type ScanUploadResponse struct {
	Run              model.ScanRun `json:"run"`
	IngestedFindings int           `json:"ingested_findings"`
	NewFindings      int           `json:"new_findings"`
	ResolvedFindings int           `json:"resolved_findings"`
	CriticalCount    int           `json:"critical_count"`
	HighCount        int           `json:"high_count"`
	MediumCount      int           `json:"medium_count"`
	LowCount         int           `json:"low_count"`
	SecretCount      int           `json:"secret_count"`
	GateFailed       bool          `json:"gate_failed"`
}

// UploadScan uploads a SARIF 2.1.0, Trivy, Semgrep, or Gitleaks JSON report to POST /api/v1/ingest/scan.
func (c *Client) UploadScan(ctx context.Context, meta model.ScanIngestMetadata, rawReport []byte) (*ScanUploadResponse, error) {
	if strings.TrimSpace(c.baseURL) == "" {
		return nil, errors.New("sdk: baseURL is required")
	}
	if len(bytes.TrimSpace(rawReport)) == 0 {
		return nil, errors.New("sdk: scan report payload is empty")
	}

	q := url.Values{}
	if meta.Format != "" {
		q.Set("format", meta.Format)
	}
	if meta.Scanner != "" {
		q.Set("scanner", meta.Scanner)
	}
	if meta.Repo != "" {
		q.Set("repo", meta.Repo)
	}
	if meta.Branch != "" {
		q.Set("branch", meta.Branch)
	}
	if meta.CommitSHA != "" {
		q.Set("commit", meta.CommitSHA)
	}
	if meta.PipelineID != "" {
		q.Set("pipeline_id", meta.PipelineID)
	}
	if meta.Service != "" {
		q.Set("service", meta.Service)
	}
	if meta.Environment != "" {
		q.Set("env", meta.Environment)
	}
	if meta.Target != "" {
		q.Set("target", meta.Target)
	}
	if meta.ImageDigest != "" {
		q.Set("image_digest", meta.ImageDigest)
	}
	if meta.Reconcile != nil {
		q.Set("reconcile", strconv.FormatBool(*meta.Reconcile))
	}
	if meta.GateFailed != nil {
		q.Set("gate_failed", strconv.FormatBool(*meta.GateFailed))
	}

	path := "/api/v1/ingest/scan"
	if encQ := q.Encode(); encQ != "" {
		path += "?" + encQ
	}

	bodyBytes := rawReport
	var encoding string
	if c.useGzip {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(rawReport); err != nil {
			return nil, err
		}
		if err := gz.Close(); err != nil {
			return nil, err
		}
		bodyBytes = buf.Bytes()
		encoding = "gzip"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseAPIError(resp.StatusCode, respBytes)
	}

	var out ScanUploadResponse
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return nil, fmt.Errorf("sdk: decode scan response: %w", err)
	}
	return &out, nil
}

// ListFindings queries deduplicated security scan findings via GET /api/v1/scans/findings.
func (c *Client) ListFindings(ctx context.Context, filter model.FindingFilter) ([]model.ScanFinding, error) {
	if strings.TrimSpace(c.baseURL) == "" {
		return nil, errors.New("sdk: baseURL is required")
	}
	q := url.Values{}
	if filter.Status != "" {
		q.Set("status", filter.Status)
	}
	if filter.Severity != "" {
		q.Set("severity", filter.Severity)
	}
	if filter.Scanner != "" {
		q.Set("scanner", filter.Scanner)
	}
	if filter.Category != "" {
		q.Set("category", filter.Category)
	}
	if filter.Repo != "" {
		q.Set("repo", filter.Repo)
	}
	if filter.Branch != "" {
		q.Set("branch", filter.Branch)
	}
	if filter.Service != "" {
		q.Set("service", filter.Service)
	}
	if filter.Search != "" {
		q.Set("search", filter.Search)
	}
	if filter.Limit > 0 {
		q.Set("limit", strconv.Itoa(filter.Limit))
	}

	path := "/api/v1/scans/findings"
	if encQ := q.Encode(); encQ != "" {
		path += "?" + encQ
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseAPIError(resp.StatusCode, respBytes)
	}

	var env struct {
		Findings []model.ScanFinding `json:"findings"`
	}
	if err := json.Unmarshal(respBytes, &env); err != nil {
		return nil, fmt.Errorf("sdk: decode findings response: %w", err)
	}
	return env.Findings, nil
}

// Query executes a SiQL query via POST /api/v1/query.
func (c *Client) Query(ctx context.Context, siqlQuery string, opts ...QueryOption) (*model.QueryResult, error) {
	if strings.TrimSpace(c.baseURL) == "" {
		return nil, errors.New("sdk: baseURL is required")
	}
	reqBody := model.QueryRequest{
		Query: siqlQuery,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&reqBody)
		}
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/query", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseAPIError(resp.StatusCode, respBytes)
	}

	var out model.QueryResult
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return nil, fmt.Errorf("sdk: decode query response: %w", err)
	}
	return &out, nil
}

func (c *Client) postBytes(ctx context.Context, path, contentType string, payload []byte) error {
	if strings.TrimSpace(c.baseURL) == "" {
		return errors.New("sdk: baseURL is required")
	}
	bodyBytes := payload
	var encoding string
	if c.useGzip {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(payload); err != nil {
			return err
		}
		if err := gz.Close(); err != nil {
			return err
		}
		bodyBytes = buf.Bytes()
		encoding = "gzip"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(resp.StatusCode, respBytes)
	}
	return nil
}

func parseAPIError(status int, body []byte) error {
	var errObj struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &errObj); err == nil && errObj.Error != "" {
		return fmt.Errorf("sdk: HTTP %d: %s", status, errObj.Error)
	}
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		msg = http.StatusText(status)
	}
	return fmt.Errorf("sdk: HTTP %d: %s", status, msg)
}

func resourceAttrs(service, host string) []*commonpb.KeyValue {
	kvs := []*commonpb.KeyValue{
		{Key: "service.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: service}}},
	}
	if host != "" {
		kvs = append(kvs, &commonpb.KeyValue{
			Key:   "host.name",
			Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: host}},
		})
	}
	return kvs
}

func mapToOTLPKVs(m map[string]string) []*commonpb.KeyValue {
	if len(m) == 0 {
		return nil
	}
	out := make([]*commonpb.KeyValue, 0, len(m))
	for k, v := range m {
		out = append(out, &commonpb.KeyValue{
			Key:   k,
			Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: v}},
		})
	}
	return out
}

func decodeHexID(raw string, expectedBytes int) []byte {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err == nil && len(b) > 0 {
		if len(b) == expectedBytes {
			return b
		}
		if len(b) < expectedBytes {
			padded := make([]byte, expectedBytes)
			copy(padded[expectedBytes-len(b):], b)
			return padded
		}
		return b[:expectedBytes]
	}
	return nil
}

func severityToOTLPNum(sev string) logspb.SeverityNumber {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "TRACE":
		return logspb.SeverityNumber_SEVERITY_NUMBER_TRACE
	case "DEBUG":
		return logspb.SeverityNumber_SEVERITY_NUMBER_DEBUG
	case "INFO":
		return logspb.SeverityNumber_SEVERITY_NUMBER_INFO
	case "WARN", "WARNING":
		return logspb.SeverityNumber_SEVERITY_NUMBER_WARN
	case "ERROR":
		return logspb.SeverityNumber_SEVERITY_NUMBER_ERROR
	case "FATAL", "CRITICAL":
		return logspb.SeverityNumber_SEVERITY_NUMBER_FATAL
	default:
		return logspb.SeverityNumber_SEVERITY_NUMBER_INFO
	}
}

func spanKindToOTLP(kind string) tracepb.Span_SpanKind {
	switch strings.ToUpper(strings.TrimSpace(kind)) {
	case "INTERNAL":
		return tracepb.Span_SPAN_KIND_INTERNAL
	case "SERVER":
		return tracepb.Span_SPAN_KIND_SERVER
	case "CLIENT":
		return tracepb.Span_SPAN_KIND_CLIENT
	case "PRODUCER":
		return tracepb.Span_SPAN_KIND_PRODUCER
	case "CONSUMER":
		return tracepb.Span_SPAN_KIND_CONSUMER
	default:
		return tracepb.Span_SPAN_KIND_INTERNAL
	}
}

func spanStatusToOTLP(code string) tracepb.Status_StatusCode {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "OK":
		return tracepb.Status_STATUS_CODE_OK
	case "ERROR":
		return tracepb.Status_STATUS_CODE_ERROR
	default:
		return tracepb.Status_STATUS_CODE_UNSET
	}
}
