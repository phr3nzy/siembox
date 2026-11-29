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

// HandleNDJSONHTTP ingests newline-delimited JSON objects and Cloudflare Logpush HTTP events.
func (h *OTLPHTTPHandler) HandleNDJSONHTTP(w http.ResponseWriter, r *http.Request) {
	tenantID, payload, ok := h.authenticateAndReadBody(w, r)
	if !ok {
		return
	}

	now := time.Now().UTC()
	lineHint := bytes.Count(payload, []byte{'\n'}) + 1
	rows := make([]model.LogRecord, 0, lineHint)
	rem := payload
	lineNum := 0
	for len(rem) > 0 {
		lineNum++
		var rawLine []byte
		if idx := bytes.IndexByte(rem, '\n'); idx >= 0 {
			rawLine = rem[:idx]
			rem = rem[idx+1:]
		} else {
			rawLine = rem
			rem = nil
		}
		trimmed := bytes.TrimSpace(rawLine)
		if len(trimmed) == 0 {
			continue
		}
		rec, err := ParseNDJSONLine(tenantID, trimmed, now)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid NDJSON on line %d: %v", lineNum, err))
			return
		}
		rows = append(rows, rec)
	}

	if len(rows) > 0 && h.sink != nil {
		if err := h.sink.IngestLogs(r.Context(), tenantID, rows); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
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

	attrs := make(map[string]string, len(obj))
	flattenJSONMap("", obj, attrs)

	ts := extractTimestampNS(attrs, ingestNS)
	traceID := firstAttr(attrs, "trace_id", "traceId")
	spanID := firstAttr(attrs, "span_id", "spanId")
	service := firstAttr(attrs, "service", "service.name", "app")
	host := firstAttr(attrs, "host", "host.name", "hostname")
	body := firstAttr(attrs, "body", "message", "msg", "log")
	sevRaw := firstAttr(attrs, "severity", "level", "lvl")

	// Apply Cloudflare Logpush HTTP semantic field mappings.
	isCF := false
	if v, ok := popAttr(attrs, "ClientIP"); ok {
		attrs["src_ip"] = v
		isCF = true
	}
	if v, ok := popAttr(attrs, "ClientRequestHost"); ok {
		attrs["http.host"] = v
		if host == "" {
			host = v
		}
		isCF = true
	}
	if v, ok := popAttr(attrs, "EdgeResponseStatus"); ok {
		attrs["http.status_code"] = v
		isCF = true
	}
	if v, ok := popAttr(attrs, "RayID"); ok {
		attrs["cf.ray_id"] = v
		isCF = true
	}
	if v, ok := popAttr(attrs, "WAFAction"); ok {
		attrs["cf.waf_action"] = v
		isCF = true
	}
	if v, ok := popAttr(attrs, "ClientRequestMethod"); ok {
		attrs["http.method"] = v
		isCF = true
	}
	if v, ok := popAttr(attrs, "ClientRequestURI"); ok {
		attrs["http.target"] = v
		isCF = true
	}
	if v, ok := popAttr(attrs, "ClientRequestUserAgent"); ok {
		attrs["http.user_agent"] = v
		isCF = true
	}

	if isCF {
		if service == "" {
			service = "cloudflare-edge"
		}
		if body == "" {
			method := attrs["http.method"]
			uri := attrs["http.target"]
			status := attrs["http.status_code"]
			body = strings.TrimSpace(fmt.Sprintf("%s %s %s", method, uri, status))
		}
		if sevRaw == "" {
			status, _ := strconv.Atoi(attrs["http.status_code"])
			waf := strings.ToLower(attrs["cf.waf_action"])
			switch {
			case status >= 500:
				sevRaw = "ERROR"
			case waf == "block" || waf == "challenge" || waf == "managed_challenge" || status >= 400:
				sevRaw = "WARN"
			default:
				sevRaw = "INFO"
			}
		}
	}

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

func flattenJSONMap(prefix string, m map[string]any, dst map[string]string) {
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
			flattenJSONMap(key, val, dst)
		default:
			b, err := json.Marshal(val)
			if err == nil {
				dst[key] = string(b)
			}
		}
	}
}

func extractTimestampNS(attrs map[string]string, fallback int64) int64 {
	raw := firstAttr(attrs, "timestamp", "ts", "time", "@timestamp", "EdgeStartTimestamp")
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
