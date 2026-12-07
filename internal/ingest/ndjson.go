package ingest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
)

// NDJSONHandler serves HTTP newline-delimited JSON and Cloudflare Logpush ingestion.
type NDJSONHandler struct {
	base *OTLPHTTPHandler
}

// NewNDJSONHandler constructs an authenticated, bounded NDJSON / Cloudflare Logpush HTTP handler.
func NewNDJSONHandler(sink Sink, tenants *tenant.Service, metaStore *meta.Store) *NDJSONHandler {
	return &NDJSONHandler{base: NewOTLPHTTPHandler(sink, tenants, metaStore)}
}

// ServeHTTP delegates to HandleNDJSONHTTP.
func (h *NDJSONHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.base.HandleNDJSONHTTP(w, r)
}

// HandleNDJSONHTTP ingests newline-delimited JSON objects and Cloudflare Logpush HTTP events.
func (h *NDJSONHandler) HandleNDJSONHTTP(w http.ResponseWriter, r *http.Request) {
	h.base.HandleNDJSONHTTP(w, r)
}

// HandleNDJSONHTTP ingests newline-delimited JSON objects and cloud batch envelopes.
func (h *OTLPHTTPHandler) HandleNDJSONHTTP(w http.ResponseWriter, r *http.Request) {
	tenantID, payload, ok := h.authenticateAndReadBody(w, r)
	if !ok {
		return
	}

	lines, err := ExpandJSONPayload(payload)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid NDJSON payload: %v", err))
		return
	}

	now := time.Now().UTC()
	rows := make([]model.LogRecord, 0, len(lines))
	for i, line := range lines {
		rec, pErr := ParseNDJSONLine(tenantID, line, now)
		if pErr != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid NDJSON on record %d: %v", i+1, pErr))
			return
		}
		rows = append(rows, rec)
	}

	if len(rows) > 0 && h.sink != nil {
		if err := h.sink.IngestLogs(r.Context(), tenantID, rows); err != nil {
			writeSinkIngestError(w, err)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]int{"ingested": len(rows)})
}

// ParseNDJSONLine normalizes a single JSON log line (including Cloudflare Logpush HTTP fields).
func ParseNDJSONLine(tenantID string, rawLine []byte, now time.Time) (model.LogRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ingestNS := now.UnixNano()

	dec := json.NewDecoder(bytes.NewReader(rawLine))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return model.LogRecord{}, err
	}

	attrs := make(map[string]string, 16)
	flattenJSONMap("", obj, attrs)

	ts := extractTimestampNS(attrs, ingestNS)
	traceID := firstAttr(attrs, "trace_id", "traceId", "trace.id")
	spanID := firstAttr(attrs, "span_id", "spanId", "span.id")
	service := firstAttr(attrs, "service.name", "service", "app")
	host := firstAttr(attrs, "host", "host.name", "hostname", "host.hostname")
	body := firstAttr(attrs, "body", "message", "msg", "log", "displayMessage")
	sevRaw := firstAttr(attrs, "severity", "level", "lvl", "log.level")

	enrichStructuredLogAttrs(attrs, &service, &host, &body, &sevRaw, &traceID, &spanID, true)

	if service == "" {
		service = "ndjson"
	}
	if body == "" {
		body = string(rawLine)
	}
	sev := normalizeOTLPSeverity(sevRaw, 0)
	sevNum := defaultSeverityNum(sev)

	// Remove promoted canonical top-level fields from Attrs to avoid redundant storage.
	for _, k := range []string{
		"timestamp", "ts", "time", "@timestamp", "EdgeStartTimestamp",
		"trace_id", "traceId", "span_id", "spanId",
		"service", "service.name", "app",
		"host", "host.name", "hostname",
		"body", "message", "msg", "log",
		"severity", "level", "lvl",
	} {
		delete(attrs, k)
	}

	return model.LogRecord{
		TenantID:    tenantID,
		Timestamp:   ts,
		IngestTS:    ingestNS,
		TraceID:     traceID,
		SpanID:      spanID,
		Severity:    sev,
		SeverityNum: sevNum,
		Service:     service,
		Host:        host,
		Body:        body,
		Attrs:       nilIfEmpty(attrs),
	}, nil
}

const maxJSONFlattenDepth = 32

func flattenJSONMap(prefix string, m map[string]any, dst map[string]string) {
	flattenJSONMapDepth(prefix, m, dst, 0)
}

func flattenJSONMapDepth(prefix string, m map[string]any, dst map[string]string, depth int) {
	if depth >= maxJSONFlattenDepth {
		return
	}
	for k, v := range m {
		if v == nil {
			continue
		}
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		switch val := v.(type) {
		case string:
			dst[key] = val
		case json.Number:
			dst[key] = val.String()
		case bool:
			dst[key] = strconv.FormatBool(val)
		case map[string]any:
			if depth+1 >= maxJSONFlattenDepth {
				continue
			}
			flattenJSONMapDepth(key, val, dst, depth+1)
		default:
			b, err := json.Marshal(val)
			if err == nil {
				dst[key] = string(b)
			}
		}
	}
}

func extractTimestampNS(attrs map[string]string, fallback int64) int64 {
	raw := firstAttr(
		attrs,
		"timestamp", "ts", "time", "@timestamp", "EdgeStartTimestamp",
		"eventTime", "receiveTimestamp", "published", "stageTimestamp", "requestReceivedTimestamp", "EventCreationTime",
	)
	if raw == "" {
		return fallback
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UnixNano()
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
		switch {
		case n >= 1_000_000_000_000_000_000: // nanoseconds
			return n
		case n >= 1_000_000_000_000_000: // microseconds
			return n * 1_000
		case n >= 1_000_000_000_000: // milliseconds
			return n * 1_000_000
		default: // seconds
			return n * 1_000_000_000
		}
	}
	return fallback
}

func firstAttr(attrs map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(attrs[k]); v != "" {
			return v
		}
	}
	return ""
}

func popAttr(attrs map[string]string, key string) (string, bool) {
	v, ok := attrs[key]
	if !ok {
		return "", false
	}
	delete(attrs, key)
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	return v, true
}

// enrichStructuredLogAttrs runs all registered multi-cloud and universal log normalizers
// plus any configured custom YAML mappers against a parsed log attribute map.
func enrichStructuredLogAttrs(
	attrs map[string]string,
	service, host, body, sevRaw, traceID, spanID *string,
	synthesizeBody bool,
) {
	if len(attrs) == 0 {
		return
	}
	ctx := &LogContext{
		Attrs:          attrs,
		Service:        service,
		Host:           host,
		Body:           body,
		SeverityRaw:    sevRaw,
		TraceID:        traceID,
		SpanID:         spanID,
		SynthesizeBody: synthesizeBody,
	}
	for _, n := range builtinLogNormalizers {
		n.Normalize(ctx)
	}
	if customPtr := customLogMappers.Load(); customPtr != nil {
		for _, n := range *customPtr {
			n.Normalize(ctx)
		}
	}
}
