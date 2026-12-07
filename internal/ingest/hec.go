package ingest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
)

// HECHandler serves Splunk HTTP Event Collector (HEC) compatible endpoints:
// POST /services/collector/event, POST /services/collector, POST /services/collector/raw,
// and GET /services/collector/health.
type HECHandler struct {
	base *OTLPHTTPHandler
}

// NewHECHandler constructs an authenticated, rate-limited Splunk HEC HTTP handler.
func NewHECHandler(sink Sink, tenants *tenant.Service, metaStore *meta.Store) *HECHandler {
	return &HECHandler{base: NewOTLPHTTPHandler(sink, tenants, metaStore)}
}

// HandleHECHealth returns Splunk HEC health readiness status.
func (h *HECHandler) HandleHECHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(map[string]any{"text": "HEC is healthy", "code": 17})
	}
}

type hecEventPayload struct {
	Time       any               `json:"time"`
	Host       string            `json:"host"`
	Source     string            `json:"source"`
	SourceType string            `json:"sourcetype"`
	Index      string            `json:"index"`
	Fields     map[string]any    `json:"fields"`
	Event      json.RawMessage   `json:"event"`
}

// HandleHECEvent ingests Splunk HEC JSON event objects (newline-delimited or concatenated).
func (h *HECHandler) HandleHECEvent(w http.ResponseWriter, r *http.Request) {
	tenantID, payload, ok := h.authenticateHEC(w, r)
	if !ok {
		return
	}

	now := time.Now().UTC()
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()

	var rows []model.LogRecord
	idx := 0
	for {
		var ev hecEventPayload
		if err := dec.Decode(&ev); err != nil {
			if err == io.EOF {
				break
			}
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid HEC JSON event #%d: %v", idx+1, err))
			return
		}
		idx++
		if idx > maxBatchEvents {
			writeJSONError(w, http.StatusBadRequest, "HEC batch exceeds max event limit")
			return
		}
		rec, err := parseHECRecord(tenantID, ev, now)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid HEC event #%d: %v", idx, err))
			return
		}
		rows = append(rows, rec)
	}

	if len(rows) > 0 && h.base.sink != nil {
		if err := h.base.sink.IngestLogs(r.Context(), tenantID, rows); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"text": "Success", "code": 0, "ingested": len(rows)})
}

// HandleHECRaw ingests Splunk HEC raw event streams with source/sourcetype/host query metadata.
func (h *HECHandler) HandleHECRaw(w http.ResponseWriter, r *http.Request) {
	tenantID, payload, ok := h.authenticateHEC(w, r)
	if !ok {
		return
	}

	q := r.URL.Query()
	qHost := strings.TrimSpace(q.Get("host"))
	qSource := strings.TrimSpace(q.Get("source"))
	qSourceType := strings.TrimSpace(q.Get("sourcetype"))
	qIndex := strings.TrimSpace(q.Get("index"))
	now := time.Now().UTC()

	var rows []model.LogRecord
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		records, err := ExpandJSONPayload(trimmed)
		if err == nil {
			for i, line := range records {
				rec, pErr := ParseNDJSONLine(tenantID, line, now)
				if pErr != nil {
					writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid HEC raw JSON line %d: %v", i+1, pErr))
					return
				}
				applyHECMeta(&rec, qHost, qSource, qSourceType, qIndex, nil)
				rows = append(rows, rec)
			}
			goto flush
		}
	}

	{
		rem := payload
		for len(rem) > 0 {
			var rawLine []byte
			if idx := bytes.IndexByte(rem, '\n'); idx >= 0 {
				rawLine = rem[:idx]
				rem = rem[idx+1:]
			} else {
				rawLine = rem
				rem = nil
			}
			line := bytes.TrimSpace(rawLine)
			if len(line) == 0 {
				continue
			}
			if len(rows) >= maxBatchEvents {
				writeJSONError(w, http.StatusBadRequest, "HEC raw batch exceeds max event limit")
				return
			}
			var rec model.LogRecord
			if line[0] == '{' {
				parsed, pErr := ParseNDJSONLine(tenantID, line, now)
				if pErr == nil {
					rec = parsed
				} else {
					rec = ParseSyslog(tenantID, string(line), now)
				}
			} else {
				rec = ParseSyslog(tenantID, string(line), now)
			}
			applyHECMeta(&rec, qHost, qSource, qSourceType, qIndex, nil)
			rows = append(rows, rec)
		}
	}

flush:
	if len(rows) > 0 && h.base.sink != nil {
		if err := h.base.sink.IngestLogs(r.Context(), tenantID, rows); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"text": "Success", "code": 0, "ingested": len(rows)})
}

func (h *HECHandler) authenticateHEC(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	reqCopy := r
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Splunk ") {
		cloned := r.Clone(r.Context())
		cloned.Header.Set("Authorization", "Bearer "+strings.TrimSpace(auth[7:]))
		reqCopy = cloned
	}
	return h.base.authenticateAndReadBody(w, reqCopy)
}

func parseHECRecord(tenantID string, ev hecEventPayload, now time.Time) (model.LogRecord, error) {
	trimmedEv := bytes.TrimSpace(ev.Event)
	var rec model.LogRecord

	switch {
	case len(trimmedEv) > 0 && trimmedEv[0] == '{':
		parsed, err := ParseNDJSONLine(tenantID, trimmedEv, now)
		if err != nil {
			return model.LogRecord{}, err
		}
		rec = parsed
	case len(trimmedEv) > 0 && trimmedEv[0] == '"':
		var text string
		if err := json.Unmarshal(trimmedEv, &text); err != nil {
			return model.LogRecord{}, err
		}
		tTrim := strings.TrimSpace(text)
		if strings.HasPrefix(tTrim, "{") {
			if parsed, err := ParseNDJSONLine(tenantID, []byte(tTrim), now); err == nil {
				rec = parsed
			} else {
				rec = ParseSyslog(tenantID, text, now)
			}
		} else {
			rec = ParseSyslog(tenantID, text, now)
			if rec.Service == "syslog" && ev.SourceType == "" {
				rec.Service = "hec"
			}
		}
	default:
		rec = model.LogRecord{
			TenantID:    tenantID,
			Timestamp:   now.UnixNano(),
			IngestTS:    now.UnixNano(),
			Severity:    "INFO",
			SeverityNum: 9,
			Service:     "hec",
			Body:        string(trimmedEv),
		}
	}

	if tsNS, ok := parseHECTimestamp(ev.Time); ok {
		rec.Timestamp = tsNS
	}
	applyHECMeta(&rec, ev.Host, ev.Source, ev.SourceType, ev.Index, ev.Fields)
	return rec, nil
}

func applyHECMeta(rec *model.LogRecord, host, source, sourcetype, index string, fields map[string]any) {
	if host != "" && rec.Host == "" {
		rec.Host = host
	}
	if rec.Attrs == nil && (source != "" || sourcetype != "" || index != "" || len(fields) > 0) {
		rec.Attrs = make(map[string]string, 4)
	}
	if source != "" {
		rec.Attrs["hec.source"] = source
	}
	if sourcetype != "" {
		rec.Attrs["hec.sourcetype"] = sourcetype
		if rec.Service == "" || rec.Service == "ndjson" || rec.Service == "hec" || rec.Service == "syslog" {
			rec.Service = cleanHECSourceType(sourcetype)
		}
	}
	if index != "" {
		rec.Attrs["hec.index"] = index
	}
	if len(fields) > 0 {
		flattenJSONMap("", fields, rec.Attrs)
		// Allow custom YAML mappers matching hec.sourcetype or fields to refine normalized attrs.
		sev := rec.Severity
		enrichStructuredLogAttrs(rec.Attrs, &rec.Service, &rec.Host, &rec.Body, &sev, &rec.TraceID, &rec.SpanID, true)
		if sev != "" {
			rec.Severity = normalizeOTLPSeverity(sev, 0)
			rec.SeverityNum = defaultSeverityNum(rec.Severity)
		}
	} else if sourcetype != "" {
		// Re-run custom mappers matching hec.sourcetype if installed.
		sev := rec.Severity
		enrichStructuredLogAttrs(rec.Attrs, &rec.Service, &rec.Host, &rec.Body, &sev, &rec.TraceID, &rec.SpanID, false)
	}
	rec.Attrs = nilIfEmpty(rec.Attrs)
}

func cleanHECSourceType(st string) string {
	s := strings.TrimSpace(strings.ReplaceAll(st, ":", "-"))
	s = strings.Trim(s, "-_")
	if s == "" {
		return "hec"
	}
	return strings.ToLower(s)
}

func parseHECTimestamp(v any) (int64, bool) {
	if v == nil {
		return 0, false
	}
	switch t := v.(type) {
	case json.Number:
		if f, err := t.Float64(); err == nil && f > 0 {
			return epochFloatToNS(f), true
		}
	case float64:
		if t > 0 {
			return epochFloatToNS(t), true
		}
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0, false
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 {
			return epochFloatToNS(f), true
		}
		if parsed, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return parsed.UnixNano(), true
		}
	}
	return 0, false
}

func epochFloatToNS(f float64) int64 {
	switch {
	case f >= 1e17:
		return int64(f)
	case f >= 1e14:
		return int64(f * 1e3)
	case f >= 1e11:
		return int64(f * 1e6)
	default:
		return int64(f * 1e9)
	}
}
