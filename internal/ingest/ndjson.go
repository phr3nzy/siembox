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
		attrs["waf.action"] = strings.ToUpper(v)
		attrs["waf.webacl"] = "cloudflare-edge"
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

// enrichStructuredLogAttrs promotes AWS WAFv2, AWS CloudTrail, Falco CloudTrail,
// AWS EventBridge ECS, NestJS Pino / SecurityAuditListener, and CloudWatch log-group
// attributes into canonical Siembox semantic fields without dropping source evidence.
func enrichStructuredLogAttrs(
	attrs map[string]string,
	service, host, body, sevRaw, traceID, spanID *string,
	synthesizeBody bool,
) {
	if len(attrs) == 0 {
		return
	}

	setIfMissing := func(dstKey, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		if strings.TrimSpace(attrs[dstKey]) == "" {
			attrs[dstKey] = val
		}
	}

	isDefaultService := func(s string) bool {
		s = strings.TrimSpace(s)
		return s == "" || s == "unknown" || s == "ndjson"
	}

	// Trace & Span IDs from Pino / Next.js / OTel JSON logs
	if *traceID == "" {
		*traceID = firstAttr(attrs, "trace_id", "traceId")
	}
	if *spanID == "" {
		*spanID = firstAttr(attrs, "span_id", "spanId")
	}
	if *sevRaw == "" {
		*sevRaw = firstAttr(attrs, "severity", "level", "lvl", "priority")
	}
	if *host == "" {
		*host = firstAttr(attrs, "host", "host.name", "hostname")
	}

	// NestJS Pino (pino-http) & application security audit fields
	setIfMissing("activity_name", attrs["activityName"])
	setIfMissing("event.category", attrs["eventCategory"])
	setIfMissing("actor_id", attrs["actorId"])
	setIfMissing("merchant_id", attrs["merchantId"])
	setIfMissing("correlation_id", firstAttr(attrs, "correlationId", "req.id"))
	setIfMissing("security_audit", attrs["securityAudit"])
	setIfMissing("nestjs.context", attrs["context"])
	setIfMissing("previous_role", attrs["previousRole"])
	setIfMissing("failure_type", attrs["failureType"])
	setIfMissing("failure_reason", attrs["failureReason"])
	setIfMissing("http.method", attrs["req.method"])
	setIfMissing("http.target", attrs["req.url"])
	setIfMissing("http.host", attrs["req.headers.host"])
	setIfMissing("http.user_agent", attrs["req.headers.user-agent"])
	setIfMissing("http.status_code", attrs["res.statusCode"])
	setIfMissing("http.request.header.x_middleware_subrequest", attrs["req.headers.x-middleware-subrequest"])
	if xff := strings.TrimSpace(attrs["req.headers.x-forwarded-for"]); xff != "" {
		if comma := strings.IndexByte(xff, ','); comma >= 0 {
			xff = strings.TrimSpace(xff[:comma])
		}
		setIfMissing("src_ip", strings.TrimPrefix(xff, "::ffff:"))
	}
	if raddr := strings.TrimSpace(attrs["req.remoteAddress"]); raddr != "" {
		setIfMissing("src_ip", strings.TrimPrefix(raddr, "::ffff:"))
	}
	setIfMissing("error.type", firstAttr(attrs, "err.type", "err.name"))
	setIfMissing("error.message", attrs["err.message"])
	if errMsg := strings.TrimSpace(attrs["err.message"]); errMsg != "" {
		if *body == "" {
			*body = errMsg
		} else if !strings.Contains(*body, errMsg) {
			*body = *body + ": " + errMsg
		}
	}
	if attrs["user.name"] == "" && attrs["actor_id"] != "" {
		attrs["user.name"] = attrs["actor_id"]
	}

	// AWS WAFv2 Regional / CloudFront JSON logs
	if attrs["webaclId"] != "" || attrs["httpRequest.clientIp"] != "" || attrs["terminatingRuleId"] != "" {
		setIfMissing("src_ip", attrs["httpRequest.clientIp"])
		wafAction := strings.ToUpper(strings.TrimSpace(attrs["action"]))
		setIfMissing("aws.waf.action", wafAction)
		setIfMissing("waf.action", wafAction)
		setIfMissing("aws.waf.rule_id", attrs["terminatingRuleId"])
		setIfMissing("aws.waf.rule_type", attrs["terminatingRuleType"])
		setIfMissing("aws.waf.webacl_id", attrs["webaclId"])
		setIfMissing("waf.webacl", attrs["webaclId"])
		setIfMissing("http.method", attrs["httpRequest.httpMethod"])
		setIfMissing("http.target", attrs["httpRequest.uri"])
		setIfMissing("geo.country", attrs["httpRequest.country"])
		if rawHdrs := strings.TrimSpace(attrs["httpRequest.headers"]); strings.HasPrefix(rawHdrs, "[") {
			var hdrs []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			}
			if err := json.Unmarshal([]byte(rawHdrs), &hdrs); err == nil {
				for _, h := range hdrs {
					switch strings.ToLower(strings.TrimSpace(h.Name)) {
					case "host":
						setIfMissing("http.host", h.Value)
					case "user-agent":
						setIfMissing("http.user_agent", h.Value)
					}
				}
			}
		}
		if isDefaultService(*service) {
			*service = "aws-waf"
		}
		if *sevRaw == "" {
			act := strings.ToUpper(attrs["aws.waf.action"])
			if act == "BLOCK" || act == "CAPTCHA" || act == "CHALLENGE" {
				*sevRaw = "WARN"
			} else {
				*sevRaw = "INFO"
			}
		}
		if synthesizeBody && *body == "" {
			*body = strings.TrimSpace(fmt.Sprintf("AWS WAF %s %s %s (%s)",
				attrs["aws.waf.action"], attrs["http.method"], attrs["http.target"], attrs["aws.waf.rule_id"]))
		}
	}

	// AWS CloudTrail & Falco CloudTrail JSON logs
	if attrs["eventSource"] != "" || attrs["eventName"] != "" || attrs["output_fields.ct.name"] != "" || attrs["source"] == "aws_cloudtrail" {
		setIfMissing("cloud.event_name", firstAttr(attrs, "eventName", "output_fields.ct.name"))
		setIfMissing("cloud.event_source", attrs["eventSource"])
		setIfMissing("src_ip", firstAttr(attrs, "sourceIPAddress", "output_fields.ct.srcip"))
		setIfMissing("user.name", firstAttr(attrs, "userIdentity.userName", "userIdentity.sessionContext.sessionIssuer.userName", "output_fields.ct.user", "userIdentity.arn"))
		setIfMissing("user.type", firstAttr(attrs, "userIdentity.type", "output_fields.ct.user.identitytype"))
		setIfMissing("cloud.mfa_used", attrs["additionalEventData.MFAUsed"])
		setIfMissing("cloud.error_code", firstAttr(attrs, "errorCode", "output_fields.ct.error"))
		setIfMissing("falco.rule", attrs["rule"])
		if isDefaultService(*service) {
			if attrs["rule"] != "" {
				*service = "falco-cloudtrail"
			} else {
				*service = "aws-cloudtrail"
			}
		}
		if synthesizeBody && *body == "" {
			if out := strings.TrimSpace(attrs["output"]); out != "" {
				*body = out
			}
		}
	}

	// AWS EventBridge ECS Task / Deployment State Changes
	if attrs["source"] == "aws.ecs" || attrs["detail.clusterArn"] != "" {
		setIfMissing("ecs.detail_type", attrs["detail-type"])
		setIfMissing("ecs.event_name", attrs["detail.eventName"])
		setIfMissing("ecs.last_status", attrs["detail.lastStatus"])
		setIfMissing("ecs.stop_code", attrs["detail.stopCode"])
		setIfMissing("ecs.stopped_reason", attrs["detail.stoppedReason"])
		setIfMissing("ecs.service_group", attrs["detail.group"])
		if isDefaultService(*service) {
			if grp := strings.TrimPrefix(attrs["detail.group"], "service:"); grp != "" {
				*service = grp
			} else {
				*service = "aws-ecs"
			}
		}
		if *sevRaw == "" && (attrs["ecs.stop_code"] == "EssentialContainerExited" || attrs["ecs.event_name"] == "SERVICE_DEPLOYMENT_FAILED") {
			*sevRaw = "ERROR"
		}
	}

	// Derive clean service name from CloudWatch log group when OTel resource service.name is unset
	if isDefaultService(*service) {
		if lg := strings.TrimSpace(attrs["cloudwatch.log.group.name"]); lg != "" {
			clean := strings.Trim(lg, "/")
			if idx := strings.LastIndexByte(clean, '/'); idx >= 0 && idx+1 < len(clean) {
				*service = clean[idx+1:]
			} else {
				*service = clean
			}
		}
	}

	if synthesizeBody && *body == "" {
		if act := attrs["activity_name"]; act != "" {
			*body = act
		}
	}
}
