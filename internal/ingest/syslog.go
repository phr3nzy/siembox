package ingest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
)

// SyslogHandler serves HTTP line-delimited RFC5424, RFC3164, and ArcSight CEF log ingestion.
type SyslogHandler struct {
	base *OTLPHTTPHandler
}

// NewSyslogHandler constructs an authenticated, bounded Syslog/CEF HTTP handler.
func NewSyslogHandler(sink Sink, tenants *tenant.Service, metaStore *meta.Store) *SyslogHandler {
	return &SyslogHandler{base: NewOTLPHTTPHandler(sink, tenants, metaStore)}
}

// ServeHTTP delegates to HandleSyslogHTTP.
func (h *SyslogHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.base.HandleSyslogHTTP(w, r)
}

// HandleSyslogHTTP ingests newline-delimited RFC5424, RFC3164, or CEF lines over HTTP.
func (h *SyslogHandler) HandleSyslogHTTP(w http.ResponseWriter, r *http.Request) {
	h.base.HandleSyslogHTTP(w, r)
}

// HandleSyslogHTTP ingests newline-delimited RFC5424, RFC3164, or CEF lines over HTTP.
func (h *OTLPHTTPHandler) HandleSyslogHTTP(w http.ResponseWriter, r *http.Request) {
	tenantID, payload, ok := h.authenticateAndReadBody(w, r)
	if !ok {
		return
	}

	now := time.Now().UTC()
	lineHint := bytes.Count(payload, []byte{'\n'}) + 1
	if lineHint > maxBatchEvents {
		lineHint = maxBatchEvents
	}
	rows := make([]model.LogRecord, 0, lineHint)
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
		trimmed := bytes.TrimSpace(bytes.TrimRight(rawLine, "\r"))
		if len(trimmed) == 0 {
			continue
		}
		if len(rows) >= maxBatchEvents {
			writeJSONError(w, http.StatusBadRequest, "syslog batch exceeds max event limit")
			return
		}
		rows = append(rows, ParseSyslog(tenantID, string(trimmed), now))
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

func setRecAttr(rec *model.LogRecord, k, v string) {
	if rec.Attrs == nil {
		rec.Attrs = make(map[string]string, 4)
	}
	rec.Attrs[k] = v
}

// ParseSyslog parses RFC5424, RFC3164, and ArcSight CEF log lines into a normalized LogRecord.
func ParseSyslog(tenantID string, line string, now time.Time) model.LogRecord {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ingestNS := now.UnixNano()
	raw := strings.TrimSpace(strings.TrimRight(line, "\r\n"))

	rec := model.LogRecord{
		TenantID:    tenantID,
		Timestamp:   ingestNS,
		IngestTS:    ingestNS,
		Severity:    "INFO",
		SeverityNum: 9,
		Service:     "syslog",
		Body:        raw,
	}
	if raw == "" {
		return rec
	}

	rest := raw
	if strings.HasPrefix(rest, "<") {
		if end := strings.IndexByte(rest, '>'); end > 1 && end <= 5 {
			if pri, err := strconv.Atoi(rest[1:end]); err == nil && pri >= 0 {
				facility := pri / 8
				sevCode := pri % 8
				setRecAttr(&rec, "syslog.facility", strconv.Itoa(facility))
				rec.Severity, rec.SeverityNum = mapSyslogSeverity(sevCode)
				rest = strings.TrimLeft(rest[end+1:], " ")
			}
		}
	}

	if strings.HasPrefix(rest, "CEF:") {
		applyCEF(&rec, rest)
		rec.Attrs = nilIfEmpty(rec.Attrs)
		return rec
	}
	if strings.HasPrefix(rest, "LEEF:") {
		applyLEEF(&rec, rest)
		rec.Attrs = nilIfEmpty(rec.Attrs)
		return rec
	}

	// Detect RFC5424: version token "1 " immediately following <PRI>
	if strings.HasPrefix(rest, "1 ") {
		if parseRFC5424(&rec, rest[2:], now) {
			if strings.HasPrefix(rec.Body, "CEF:") {
				applyCEF(&rec, rec.Body)
			} else if strings.HasPrefix(rec.Body, "LEEF:") {
				applyLEEF(&rec, rec.Body)
			}
			rec.Attrs = nilIfEmpty(rec.Attrs)
			return rec
		}
	}

	parseRFC3164(&rec, rest, now)
	if strings.HasPrefix(rec.Body, "CEF:") {
		applyCEF(&rec, rec.Body)
	} else if strings.HasPrefix(rec.Body, "LEEF:") {
		applyLEEF(&rec, rec.Body)
	}
	rec.Attrs = nilIfEmpty(rec.Attrs)
	return rec
}

func parseRFC5424(rec *model.LogRecord, s string, now time.Time) bool {
	tsTok, rest, ok := nextSpaceToken(s)
	if !ok {
		return false
	}
	if tsTok != "-" {
		t, err := time.Parse(time.RFC3339Nano, tsTok)
		if err != nil {
			return false
		}
		rec.Timestamp = t.UnixNano()
	} else {
		rec.Timestamp = now.UnixNano()
	}

	hostTok, rest, ok := nextSpaceToken(rest)
	if !ok {
		return false
	}
	if hostTok != "-" {
		rec.Host = hostTok
	}

	appTok, rest, ok := nextSpaceToken(rest)
	if !ok {
		return false
	}
	if appTok != "-" {
		rec.Service = appTok
	}

	procTok, rest, ok := nextSpaceToken(rest)
	if !ok {
		return false
	}
	if procTok != "-" {
		setRecAttr(rec, "syslog.procid", procTok)
	}

	msgIDTok, rest, ok := nextSpaceTokenAllowEnd(rest)
	if !ok {
		return false
	}
	if msgIDTok != "-" {
		setRecAttr(rec, "syslog.msgid", msgIDTok)
	}

	rest = strings.TrimLeft(rest, " ")
	if strings.HasPrefix(rest, "- ") {
		rest = rest[2:]
	} else if rest == "-" {
		rest = ""
	} else if strings.HasPrefix(rest, "[") {
		if rec.Attrs == nil {
			rec.Attrs = make(map[string]string, 4)
		}
		rest = parseRFC5424StructuredData(rec.Attrs, rest)
	}

	rest = strings.TrimPrefix(rest, "\xef\xbb\xbf")
	rec.Body = rest
	return true
}

func parseRFC5424StructuredData(attrs map[string]string, s string) string {
	i := 0
	for i < len(s) && s[i] == '[' {
		i++ // skip '['
		// Read SD-ID up to ' ' or ']'
		sdStart := i
		for i < len(s) && s[i] != ' ' && s[i] != ']' {
			i++
		}
		_ = s[sdStart:i]
		for i < len(s) && s[i] != ']' {
			for i < len(s) && s[i] == ' ' {
				i++
			}
			if i >= len(s) || s[i] == ']' {
				break
			}
			kStart := i
			for i < len(s) && s[i] != '=' && s[i] != ']' && s[i] != ' ' {
				i++
			}
			key := s[kStart:i]
			if i < len(s) && s[i] == '=' {
				i++
				if i < len(s) && s[i] == '"' {
					i++
					var val strings.Builder
					for i < len(s) {
						if s[i] == '\\' && i+1 < len(s) {
							i++
							val.WriteByte(s[i])
							i++
							continue
						}
						if s[i] == '"' {
							i++
							break
						}
						val.WriteByte(s[i])
						i++
					}
					if key != "" {
						attrs[key] = val.String()
					}
				}
			} else {
				for i < len(s) && s[i] != ' ' && s[i] != ']' {
					i++
				}
			}
		}
		if i < len(s) && s[i] == ']' {
			i++
		}
	}
	return strings.TrimLeft(s[i:], " ")
}

func parseRFC3164(rec *model.LogRecord, s string, now time.Time) {
	rest := s
	// Try RFC3164 month-day-time header: "Nov 28 14:31:10 " or "Nov  8 14:31:10 "
	if len(rest) >= 16 {
		stampCandidate := rest[:15]
		if t, err := time.Parse("Jan _2 15:04:05", stampCandidate); err == nil && rest[15] == ' ' {
			year := now.UTC().Year()
			ts := time.Date(year, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
			if ts.After(now.Add(24 * time.Hour)) {
				ts = ts.AddDate(-1, 0, 0)
			}
			rec.Timestamp = ts.UnixNano()
			rest = strings.TrimLeft(rest[16:], " ")
		} else if tok, afterTS, ok := nextSpaceToken(rest); ok {
			if isoT, err := time.Parse(time.RFC3339Nano, tok); err == nil {
				rec.Timestamp = isoT.UnixNano()
				rest = afterTS
			}
		}
	}

	hostTok, afterHost, ok := nextSpaceToken(rest)
	if !ok {
		rec.Body = rest
		return
	}
	rec.Host = hostTok
	rest = afterHost

	if strings.HasPrefix(rest, "CEF:") || strings.HasPrefix(rest, "LEEF:") {
		rec.Body = rest
		return
	}

	// Parse TAG[PID]: MSG or TAG: MSG
	if colonIdx := strings.IndexByte(rest, ':'); colonIdx > 0 {
		tagPart := rest[:colonIdx]
		if !strings.ContainsAny(tagPart, " \t") {
			msg := strings.TrimLeft(rest[colonIdx+1:], " ")
			if brOpen := strings.IndexByte(tagPart, '['); brOpen > 0 && strings.HasSuffix(tagPart, "]") {
				rec.Service = tagPart[:brOpen]
				setRecAttr(rec, "syslog.pid", tagPart[brOpen+1:len(tagPart)-1])
			} else {
				rec.Service = tagPart
			}
			rec.Body = msg
			return
		}
	}
	rec.Body = rest
}

func applyCEF(rec *model.LogRecord, cefRaw string) {
	if !strings.HasPrefix(cefRaw, "CEF:") {
		return
	}
	fields := splitCEFPipes(cefRaw[4:], 8)
	if len(fields) < 7 {
		return
	}
	version, vendor, product, devVer, sigID, name, sevRaw := fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6]
	var ext string
	if len(fields) >= 8 {
		ext = fields[7]
	}

	setRecAttr(rec, "cef.version", version)
	if vendor != "" {
		rec.Attrs["cef.vendor"] = vendor
	}
	if product != "" {
		rec.Attrs["cef.product"] = product
		if rec.Service == "" || rec.Service == "syslog" {
			rec.Service = strings.ToLower(product)
		}
	}
	if devVer != "" {
		rec.Attrs["cef.device_version"] = devVer
	}
	if sigID != "" {
		rec.Attrs["cef.signature_id"] = sigID
	}
	if name != "" {
		rec.Attrs["cef.name"] = name
		rec.Body = name
	}
	if sevRaw != "" {
		rec.Attrs["cef.severity"] = sevRaw
		rec.Severity, rec.SeverityNum = mapCEFSeverity(sevRaw)
	}

	for k, v := range parseCEFExtension(ext) {
		rec.Attrs[k] = v
	}
	if src := rec.Attrs["src"]; src != "" && rec.Attrs["src_ip"] == "" {
		rec.Attrs["src_ip"] = src
	}
	if rec.Host == "" {
		if dhost := rec.Attrs["dvchost"]; dhost != "" {
			rec.Host = dhost
		} else if dhost := rec.Attrs["dhost"]; dhost != "" {
			rec.Host = dhost
		}
	}
}

func applyLEEF(rec *model.LogRecord, leefRaw string) {
	if !strings.HasPrefix(leefRaw, "LEEF:") {
		return
	}
	parts := strings.SplitN(leefRaw[5:], "|", 7)
	if len(parts) < 5 {
		return
	}
	version := strings.TrimSpace(parts[0])
	vendor := strings.TrimSpace(parts[1])
	product := strings.TrimSpace(parts[2])
	devVer := strings.TrimSpace(parts[3])
	eventID := strings.TrimSpace(parts[4])

	delim := "\t"
	ext := ""
	if strings.HasPrefix(version, "2.") && len(parts) >= 7 {
		if d := parseLEEFDelimiter(parts[5]); d != "" {
			delim = d
		}
		ext = parts[6]
	} else if len(parts) >= 6 {
		ext = parts[5]
	}

	setRecAttr(rec, "leef.version", version)
	if vendor != "" {
		rec.Attrs["leef.vendor"] = vendor
	}
	if product != "" {
		rec.Attrs["leef.product"] = product
		if rec.Service == "" || rec.Service == "syslog" {
			rec.Service = strings.ToLower(strings.ReplaceAll(product, " ", "-"))
		}
	}
	if devVer != "" {
		rec.Attrs["leef.device_version"] = devVer
	}
	if eventID != "" {
		rec.Attrs["leef.event_id"] = eventID
		rec.Attrs["cloud.event_name"] = eventID
		rec.Body = eventID
	}

	for _, pair := range strings.Split(ext, delim) {
		eq := strings.IndexByte(pair, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(pair[:eq])
		v := strings.TrimSpace(pair[eq+1:])
		if k != "" && v != "" {
			rec.Attrs[k] = v
		}
	}
	promoteAttr := func(dst, src string) {
		if v := strings.TrimSpace(rec.Attrs[src]); v != "" && rec.Attrs[dst] == "" {
			rec.Attrs[dst] = v
		}
	}
	promoteAttr("src_ip", "src")
	promoteAttr("dst_ip", "dst")
	promoteAttr("network.src_port", "srcPort")
	promoteAttr("network.dst_port", "dstPort")
	promoteAttr("network.protocol", "proto")
	promoteAttr("user.name", "usrName")
	promoteAttr("event.action", "action")
	promoteAttr("http.target", "url")
	if rec.Host == "" {
		if h := rec.Attrs["devHostName"]; h != "" {
			rec.Host = h
		}
	}
	if sevRaw := rec.Attrs["sev"]; sevRaw != "" {
		rec.Severity, rec.SeverityNum = mapCEFSeverity(sevRaw)
	}
}

func parseLEEFDelimiter(tok string) string {
	s := strings.TrimSpace(tok)
	if s == "" {
		return "\t"
	}
	if strings.HasPrefix(strings.ToLower(s), "0x") && len(s) > 2 {
		if v, err := strconv.ParseUint(s[2:], 16, 8); err == nil && v > 0 {
			return string(rune(v))
		}
	}
	return s[:1]
}

func splitCEFPipes(s string, maxParts int) []string {
	var parts []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		if len(parts) == maxParts-1 {
			cur.WriteString(s[i:])
			break
		}
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '|' || s[i+1] == '\\') {
			cur.WriteByte(s[i+1])
			i++
			continue
		}
		if s[i] == '|' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(s[i])
	}
	parts = append(parts, cur.String())
	return parts
}

type cefKeyPos struct {
	keyStart int
	eqPos    int
}

// parseCEFExtension extracts key=value pairs from an ArcSight CEF extension string,
// preserving multi-word values with spaces and unescaping \=, \\, \n, and \r.
func parseCEFExtension(ext string) map[string]string {
	ext = strings.TrimSpace(ext)
	if ext == "" {
		return nil
	}

	var keys []cefKeyPos
	i := 0
	for i < len(ext) {
		for i < len(ext) && (ext[i] == ' ' || ext[i] == '\t') {
			i++
		}
		if i >= len(ext) {
			break
		}
		tokStart := i
		eqIdx := -1
		for i < len(ext) && ext[i] != ' ' && ext[i] != '\t' {
			if ext[i] == '\\' && i+1 < len(ext) {
				i += 2
				continue
			}
			if ext[i] == '=' && eqIdx == -1 {
				eqIdx = i
			}
			i++
		}
		if eqIdx > tokStart {
			keys = append(keys, cefKeyPos{keyStart: tokStart, eqPos: eqIdx})
		}
	}

	if len(keys) == 0 {
		return nil
	}

	out := make(map[string]string, len(keys))
	for idx, kp := range keys {
		key := ext[kp.keyStart:kp.eqPos]
		valStart := kp.eqPos + 1
		valEnd := len(ext)
		if idx+1 < len(keys) {
			valEnd = keys[idx+1].keyStart
			for valEnd > valStart && (ext[valEnd-1] == ' ' || ext[valEnd-1] == '\t') {
				valEnd--
			}
		}
		out[key] = unescapeCEFValue(ext[valStart:valEnd])
	}
	return out
}

func unescapeCEFValue(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			default:
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func mapSyslogSeverity(code int) (string, int32) {
	switch code {
	case 0, 1, 2:
		return "FATAL", 21
	case 3:
		return "ERROR", 17
	case 4:
		return "WARN", 13
	case 5, 6:
		return "INFO", 9
	case 7:
		return "DEBUG", 5
	default:
		return "INFO", 9
	}
}

func mapCEFSeverity(raw string) (string, int32) {
	if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil {
		switch {
		case n >= 9:
			return "FATAL", 21
		case n >= 7:
			return "ERROR", 17
		case n >= 4:
			return "WARN", 13
		default:
			return "INFO", 9
		}
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "very-high", "critical", "fatal":
		return "FATAL", 21
	case "high", "error":
		return "ERROR", 17
	case "medium", "warn", "warning":
		return "WARN", 13
	default:
		return "INFO", 9
	}
}

func nextSpaceToken(s string) (string, string, bool) {
	s = strings.TrimLeft(s, " ")
	if s == "" {
		return "", "", false
	}
	idx := strings.IndexByte(s, ' ')
	if idx < 0 {
		return "", "", false
	}
	return s[:idx], strings.TrimLeft(s[idx+1:], " "), true
}

func nextSpaceTokenAllowEnd(s string) (string, string, bool) {
	s = strings.TrimLeft(s, " ")
	if s == "" {
		return "", "", false
	}
	idx := strings.IndexByte(s, ' ')
	if idx < 0 {
		return s, "", true
	}
	return s[:idx], s[idx+1:], true
}
