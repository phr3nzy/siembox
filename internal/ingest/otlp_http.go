package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// MaxIngestBodyBytes enforces a strict 16 MiB ceiling on both wire-compressed
// request bodies and decompressed streams to prevent OOM / decompression bombs.
const MaxIngestBodyBytes = 16 << 20

var (
	errPayloadTooLarge    = errors.New("ingest: payload exceeds 16 MiB limit")
	errUnsupportedMedia   = errors.New("ingest: unsupported media or content encoding")
	errMalformedEncoding  = errors.New("ingest: malformed compressed body")
)

// Sink decouples telemetry ingestion from WAL, hotring, storage, and SIEM consumers.
type Sink interface {
	IngestLogs(ctx context.Context, tenantID string, rows []model.LogRecord) error
	IngestSpans(ctx context.Context, tenantID string, rows []model.SpanRecord) error
	IngestMetrics(ctx context.Context, tenantID string, rows []model.MetricPoint) error
}

// OTLPHTTPHandler serves HTTP telemetry ingestion endpoints (OTLP Protobuf/JSON, Syslog/CEF, NDJSON).
type OTLPHTTPHandler struct {
	sink    Sink
	tenants *tenant.Service
	meta    *meta.Store
}

// NewOTLPHTTPHandler constructs a bounded, multi-tenant HTTP ingest handler.
func NewOTLPHTTPHandler(sink Sink, tenants *tenant.Service, metaStore *meta.Store) *OTLPHTTPHandler {
	return &OTLPHTTPHandler{
		sink:    sink,
		tenants: tenants,
		meta:    metaStore,
	}
}

// HandleLogs ingests OTLP ExportLogsServiceRequest payloads over HTTP Protobuf or JSON.
func (h *OTLPHTTPHandler) HandleLogs(w http.ResponseWriter, r *http.Request) {
	tenantID, payload, pooledBuf, isJSON, ok := h.prepareOTLPRequest(w, r)
	if !ok {
		return
	}

	var (
		rows []model.LogRecord
		err  error
	)
	if !isJSON {
		rows, err = DecodeOTLPLogsProto(tenantID, payload, time.Now())
	} else {
		var req collogspb.ExportLogsServiceRequest
		err = unmarshalOTLP(payload, true, &req)
		if err == nil {
			rows = ConvertOTLPLogs(tenantID, &req, time.Now())
		}
	}
	releaseIngestBuf(pooledBuf)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid OTLP logs payload: %v", err))
		return
	}

	if len(rows) > 0 && h.sink != nil {
		if err := h.sink.IngestLogs(r.Context(), tenantID, rows); err != nil {
			writeSinkIngestError(w, err)
			return
		}
	}
	writeOTLPEmptyOK(w, isJSON)
}

// HandleTraces ingests OTLP ExportTraceServiceRequest payloads over HTTP Protobuf or JSON.
func (h *OTLPHTTPHandler) HandleTraces(w http.ResponseWriter, r *http.Request) {
	tenantID, payload, pooledBuf, isJSON, ok := h.prepareOTLPRequest(w, r)
	if !ok {
		return
	}

	var (
		rows []model.SpanRecord
		err  error
	)
	if !isJSON {
		rows, err = DecodeOTLPTracesProto(tenantID, payload, time.Now())
	} else {
		var req coltracepb.ExportTraceServiceRequest
		err = unmarshalOTLP(payload, true, &req)
		if err == nil {
			rows = ConvertOTLPTraces(tenantID, &req, time.Now())
		}
	}
	releaseIngestBuf(pooledBuf)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid OTLP traces payload: %v", err))
		return
	}

	if len(rows) > 0 && h.sink != nil {
		if err := h.sink.IngestSpans(r.Context(), tenantID, rows); err != nil {
			writeSinkIngestError(w, err)
			return
		}
	}
	writeOTLPEmptyOK(w, isJSON)
}

// HandleMetrics ingests OTLP ExportMetricsServiceRequest payloads over HTTP Protobuf or JSON.
func (h *OTLPHTTPHandler) HandleMetrics(w http.ResponseWriter, r *http.Request) {
	tenantID, payload, pooledBuf, isJSON, ok := h.prepareOTLPRequest(w, r)
	if !ok {
		return
	}

	var (
		rows []model.MetricPoint
		err  error
	)
	if !isJSON {
		rows, err = DecodeOTLPMetricsProto(tenantID, payload, time.Now())
	} else {
		var req colmetricspb.ExportMetricsServiceRequest
		err = unmarshalOTLP(payload, true, &req)
		if err == nil {
			rows = ConvertOTLPMetrics(tenantID, &req, time.Now())
		}
	}
	releaseIngestBuf(pooledBuf)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid OTLP metrics payload: %v", err))
		return
	}

	if len(rows) > 0 && h.sink != nil {
		if err := h.sink.IngestMetrics(r.Context(), tenantID, rows); err != nil {
			writeSinkIngestError(w, err)
			return
		}
	}
	writeOTLPEmptyOK(w, isJSON)
}

func (h *OTLPHTTPHandler) prepareOTLPRequest(w http.ResponseWriter, r *http.Request) (tenantID string, payload []byte, pooledBuf *[]byte, isJSON bool, ok bool) {
	tenantID, payload, pooledBuf, ok = h.authenticateAndReadBodyPooled(w, r)
	if !ok {
		return "", nil, nil, false, false
	}

	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		trimmed := bytes.TrimSpace(payload)
		isJSON = len(trimmed) > 0 && trimmed[0] == '{'
		return tenantID, payload, pooledBuf, isJSON, true
	}

	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		releaseIngestBuf(pooledBuf)
		writeJSONError(w, http.StatusUnsupportedMediaType, "invalid Content-Type header")
		return "", nil, nil, false, false
	}
	switch strings.ToLower(mediaType) {
	case "application/x-protobuf", "application/protobuf":
		return tenantID, payload, pooledBuf, false, true
	case "application/json":
		return tenantID, payload, pooledBuf, true, true
	default:
		releaseIngestBuf(pooledBuf)
		writeJSONError(w, http.StatusUnsupportedMediaType, fmt.Sprintf("unsupported Content-Type %q", mediaType))
		return "", nil, nil, false, false
	}
}

func (h *OTLPHTTPHandler) authenticateAndReadBody(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	tenantID, payload, pooledBuf, ok := h.authenticateAndReadBodyPooled(w, r)
	if !ok {
		return "", nil, false
	}
	if pooledBuf == nil {
		return tenantID, payload, true
	}
	out := make([]byte, len(payload))
	copy(out, payload)
	releaseIngestBuf(pooledBuf)
	return tenantID, out, true
}

func (h *OTLPHTTPHandler) authenticateAndReadBodyPooled(w http.ResponseWriter, r *http.Request) (string, []byte, *[]byte, bool) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return "", nil, nil, false
	}

	tenantID := "default"
	if h.tenants != nil {
		authHeader := r.Header.Get("Authorization")
		p, err := h.tenants.VerifyAPIKey(r.Context(), authHeader)
		if err != nil {
			if errors.Is(err, tenant.ErrUnauthorized) {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return "", nil, nil, false
			}
			writeJSONError(w, http.StatusInternalServerError, "authentication error")
			return "", nil, nil, false
		}
		if !p.CanIngest() {
			writeJSONError(w, http.StatusForbidden, "api key scope cannot ingest")
			return "", nil, nil, false
		}
		tenantID = p.TenantID
	}

	payload, pooledBuf, err := readBoundedBodyPooled(r)
	if err != nil {
		switch {
		case errors.Is(err, errPayloadTooLarge):
			writeJSONError(w, http.StatusRequestEntityTooLarge, err.Error())
		case errors.Is(err, errUnsupportedMedia):
			writeJSONError(w, http.StatusUnsupportedMediaType, err.Error())
		default:
			writeJSONError(w, http.StatusBadRequest, err.Error())
		}
		return "", nil, nil, false
	}

	if h.tenants != nil {
		var diskBytes int64
		if h.meta != nil {
			var err error
			diskBytes, err = h.meta.TenantStorageBytes(r.Context(), tenantID)
			if err != nil {
				releaseIngestBuf(pooledBuf)
				writeJSONError(w, http.StatusInternalServerError, "failed to check storage quota")
				return "", nil, nil, false
			}
		}
		if err := h.tenants.AllowIngest(tenantID, int64(len(payload)), diskBytes); err != nil {
			releaseIngestBuf(pooledBuf)
			switch {
			case errors.Is(err, tenant.ErrQuotaExceeded):
				writeJSONError(w, http.StatusInsufficientStorage, err.Error())
			case errors.Is(err, tenant.ErrRateLimited):
				writeJSONError(w, http.StatusTooManyRequests, err.Error())
			case errors.Is(err, tenant.ErrUnauthorized):
				writeJSONError(w, http.StatusUnauthorized, err.Error())
			default:
				writeJSONError(w, http.StatusInternalServerError, err.Error())
			}
			return "", nil, nil, false
		}
	}

	return tenantID, payload, pooledBuf, true
}

const maxPooledIngestBufCap = 1 << 20

var (
	gzipReaderPool sync.Pool
	zstdReaderPool sync.Pool
	ingestBufPool  = sync.Pool{
		New: func() any {
			b := make([]byte, 0, 16384)
			return &b
		},
	}
	bytesReaderPool = sync.Pool{
		New: func() any {
			return &bytes.Reader{}
		},
	}
)

func releaseIngestBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	if cap(*bp) <= maxPooledIngestBufCap {
		*bp = (*bp)[:0]
		ingestBufPool.Put(bp)
	}
}

func readBoundedStreamPooled(r io.Reader, hint int64, limit int) ([]byte, *[]byte, error) {
	var (
		buf []byte
		bp  *[]byte
	)
	if hint <= maxPooledIngestBufCap {
		bp = ingestBufPool.Get().(*[]byte)
		buf = (*bp)[:0]
	} else {
		initCap := int(hint) + 1
		if initCap > limit+1 {
			initCap = limit + 1
		}
		buf = make([]byte, 0, initCap)
	}
	if hint > 0 && int(hint)+1 > cap(buf) && int(hint)+1 <= limit+1 {
		nb := make([]byte, 0, int(hint)+1)
		buf = nb
	}

	for {
		if len(buf) == cap(buf) {
			if len(buf) > limit {
				releaseIngestBuf(bp)
				return nil, nil, errPayloadTooLarge
			}
			newCap := cap(buf) * 2
			if newCap > limit+1 {
				newCap = limit + 1
			}
			if newCap <= cap(buf) {
				newCap = cap(buf) + 1
			}
			nb := make([]byte, len(buf), newCap)
			copy(nb, buf)
			buf = nb
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if len(buf) > limit {
			releaseIngestBuf(bp)
			return nil, nil, errPayloadTooLarge
		}
		if err == io.EOF {
			if bp != nil {
				*bp = buf
			}
			return buf, bp, nil
		}
		if err != nil {
			releaseIngestBuf(bp)
			return nil, nil, fmt.Errorf("%w: %v", errMalformedEncoding, err)
		}
	}
}

func readBoundedStream(r io.Reader, hint int64, limit int) ([]byte, error) {
	buf, _, err := readBoundedStreamPooled(r, hint, limit)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(buf))
	copy(out, buf)
	return out, nil
}

func readBoundedBodyPooled(r *http.Request) ([]byte, *[]byte, error) {
	if r.Body == nil {
		return nil, nil, nil
	}
	defer func() { _ = r.Body.Close() }()

	if r.ContentLength > MaxIngestBodyBytes {
		return nil, nil, errPayloadTooLarge
	}

	raw, rawPoolPtr, err := readBoundedStreamPooled(r.Body, r.ContentLength, MaxIngestBodyBytes)
	if err != nil {
		return nil, nil, err
	}

	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	switch enc {
	case "", "identity":
		return raw, rawPoolPtr, nil
	case "gzip", "x-gzip":
		br := bytesReaderPool.Get().(*bytes.Reader)
		br.Reset(raw)
		var gz *gzip.Reader
		if pooled := gzipReaderPool.Get(); pooled != nil {
			gz = pooled.(*gzip.Reader)
			err = gz.Reset(br)
		} else {
			gz, err = gzip.NewReader(br)
		}
		if err != nil {
			br.Reset(nil)
			bytesReaderPool.Put(br)
			releaseIngestBuf(rawPoolPtr)
			return nil, nil, fmt.Errorf("%w: %v", errMalformedEncoding, err)
		}

		decoded, decPoolPtr, decErr := readBoundedStreamPooled(gz, int64(len(raw))*3, MaxIngestBodyBytes)
		_ = gz.Close()
		br.Reset(nil)
		bytesReaderPool.Put(br)
		releaseIngestBuf(rawPoolPtr)
		if decErr != nil {
			return nil, nil, decErr
		}
		gzipReaderPool.Put(gz)
		return decoded, decPoolPtr, nil
	case "zstd":
		br := bytesReaderPool.Get().(*bytes.Reader)
		br.Reset(raw)
		var zr *zstd.Decoder
		if pooled := zstdReaderPool.Get(); pooled != nil {
			zr = pooled.(*zstd.Decoder)
			err = zr.Reset(br)
		} else {
			zr, err = zstd.NewReader(
				br,
				zstd.WithDecoderConcurrency(1),
				zstd.WithDecoderMaxMemory(64<<20),
			)
		}
		if err != nil {
			br.Reset(nil)
			bytesReaderPool.Put(br)
			releaseIngestBuf(rawPoolPtr)
			return nil, nil, fmt.Errorf("%w: %v", errMalformedEncoding, err)
		}

		decoded, decPoolPtr, decErr := readBoundedStreamPooled(zr, int64(len(raw))*3, MaxIngestBodyBytes)
		_ = zr.Reset(nil)
		br.Reset(nil)
		bytesReaderPool.Put(br)
		releaseIngestBuf(rawPoolPtr)
		if decErr != nil {
			return nil, nil, decErr
		}
		zstdReaderPool.Put(zr)
		return decoded, decPoolPtr, nil
	default:
		releaseIngestBuf(rawPoolPtr)
		return nil, nil, errUnsupportedMedia
	}
}

func readBoundedBody(r *http.Request) ([]byte, error) {
	buf, bp, err := readBoundedBodyPooled(r)
	if err != nil {
		return nil, err
	}
	if bp == nil {
		return buf, nil
	}
	out := make([]byte, len(buf))
	copy(out, buf)
	releaseIngestBuf(bp)
	return out, nil
}

func unmarshalOTLP(payload []byte, isJSON bool, msg proto.Message) error {
	if len(bytes.TrimSpace(payload)) == 0 && isJSON {
		return nil
	}
	if !isJSON {
		return proto.Unmarshal(payload, msg)
	}
	normalized, err := normalizeOTLPJSONHexIDs(payload)
	if err != nil {
		return err
	}
	opts := protojson.UnmarshalOptions{DiscardUnknown: true}
	return opts.Unmarshal(normalized, msg)
}

// normalizeOTLPJSONHexIDs converts OTLP/JSON hex-encoded traceId (32 hex chars) and
// spanId/parentSpanId (16 hex chars) into standard base64 so protojson decodes exact
// 16-byte and 8-byte slices while leaving already-base64 protojson payloads untouched.
func normalizeOTLPJSONHexIDs(payload []byte) ([]byte, error) {
	if !bytes.Contains(payload, []byte("Id")) && !bytes.Contains(payload, []byte("_id")) {
		return payload, nil
	}

	var out []byte
	lastCopy := 0
	n := len(payload)

	for i := 0; i < n; i++ {
		if payload[i] != '"' {
			continue
		}
		strStart := i + 1
		hasEscape := false
		j := strStart
		for j < n {
			c := payload[j]
			if c == '\\' {
				hasEscape = true
				j += 2
				continue
			}
			if c == '"' {
				break
			}
			j++
		}
		if j >= n {
			break
		}
		strEnd := j

		wantHexLen := 0
		if !hasEscape {
			key := payload[strStart:strEnd]
			switch string(key) {
			case "traceId", "trace_id":
				wantHexLen = 32
			case "spanId", "span_id", "parentSpanId", "parent_span_id":
				wantHexLen = 16
			}
		}

		if wantHexLen > 0 {
			k := strEnd + 1
			for k < n && (payload[k] == ' ' || payload[k] == '\t' || payload[k] == '\r' || payload[k] == '\n') {
				k++
			}
			if k < n && payload[k] == ':' {
				k++
				for k < n && (payload[k] == ' ' || payload[k] == '\t' || payload[k] == '\r' || payload[k] == '\n') {
					k++
				}
				if k < n && payload[k] == '"' {
					valStart := k + 1
					valHasEscape := false
					v := valStart
					for v < n {
						c := payload[v]
						if c == '\\' {
							valHasEscape = true
							v += 2
							continue
						}
						if c == '"' {
							break
						}
						v++
					}
					if v < n {
						if !valHasEscape && v-valStart == wantHexLen {
							var rawBuf [16]byte
							rawLen := wantHexLen / 2
							if _, err := hex.Decode(rawBuf[:rawLen], payload[valStart:v]); err == nil {
								var b64Buf [24]byte
								b64Len := base64.StdEncoding.EncodedLen(rawLen)
								base64.StdEncoding.Encode(b64Buf[:b64Len], rawBuf[:rawLen])
								if out == nil {
									out = make([]byte, 0, n)
								}
								out = append(out, payload[lastCopy:valStart]...)
								out = append(out, b64Buf[:b64Len]...)
								lastCopy = v
							}
						}
						i = v
						continue
					}
				}
			}
		}

		i = strEnd
	}

	if out == nil {
		return payload, nil
	}
	out = append(out, payload[lastCopy:]...)
	return out, nil
}

var emptyOTLPJSONResponse = []byte("{}")

func writeOTLPEmptyOK(w http.ResponseWriter, isJSON bool) {
	if isJSON {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(emptyOTLPJSONResponse)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
}

func writeOTLPResponse(w http.ResponseWriter, isJSON bool, msg proto.Message) {
	if isJSON {
		b, err := protojson.Marshal(msg)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
		return
	}
	b, err := proto.Marshal(msg)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func isBackpressureError(err error) bool {
	if err == nil {
		return false
	}
	if strings.Contains(strings.ToLower(err.Error()), "backpressure") {
		return true
	}
	var bp interface{ Backpressure() bool }
	return errors.As(err, &bp) && bp.Backpressure()
}

func writeSinkIngestError(w http.ResponseWriter, err error) {
	if isBackpressureError(err) {
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	writeJSONError(w, http.StatusInternalServerError, err.Error())
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// ConvertOTLPLogs flattens an ExportLogsServiceRequest into canonical model.LogRecord rows.
func ConvertOTLPLogs(tenantID string, req *collogspb.ExportLogsServiceRequest, now time.Time) []model.LogRecord {
	if req == nil {
		return nil
	}
	ingestNS := now.UnixNano()
	rls := req.GetResourceLogs()
	total := 0
	for _, rl := range rls {
		for _, sl := range rl.GetScopeLogs() {
			total += len(sl.GetLogRecords())
		}
	}
	if total == 0 {
		return nil
	}
	out := make([]model.LogRecord, 0, total)

	for _, rl := range rls {
		resAttrs, resSvc, resHost := splitResourceAttrs(rl.GetResource().GetAttributes())
		for _, sl := range rl.GetScopeLogs() {
			scope := sl.GetScope()
			scopeAttrs := kvSliceToMap(scope.GetAttributes())
			scopeName := scope.GetName()
			scopeVer := scope.GetVersion()
			for _, lr := range sl.GetLogRecords() {
				attrs, svc, host := mergeAttrsWithResource(resAttrs, resSvc, resHost, scopeAttrs, scopeName, scopeVer, lr.GetAttributes())

				ts := int64(lr.GetTimeUnixNano())
				if ts <= 0 {
					ts = int64(lr.GetObservedTimeUnixNano())
				}
				if ts <= 0 {
					ts = ingestNS
				}

				sevNum := int32(lr.GetSeverityNumber())
				bodyStr := anyValueToString(lr.GetBody())
				rawSevText := lr.GetSeverityText()

				traceID := encodeOTLPID(lr.GetTraceId(), 16)
				if traceID == "" && attrs != nil {
					traceID = firstAttr(attrs, "trace_id", "traceId")
				}
				spanID := encodeOTLPID(lr.GetSpanId(), 8)
				if spanID == "" && attrs != nil {
					spanID = firstAttr(attrs, "span_id", "spanId")
				}

				trimmedBody := strings.TrimSpace(bodyStr)
				if len(trimmedBody) >= 2 && trimmedBody[0] == '{' && trimmedBody[len(trimmedBody)-1] == '}' && len(trimmedBody) <= 65536 {
					var bodyObj map[string]any
					dec := json.NewDecoder(strings.NewReader(trimmedBody))
					dec.UseNumber()
					if err := dec.Decode(&bodyObj); err == nil && len(bodyObj) > 0 {
						if attrs == nil {
							attrs = make(map[string]string, len(bodyObj))
						}
						bodyAttrs := make(map[string]string, len(bodyObj))
						flattenJSONMap("", bodyObj, bodyAttrs)
						for k, v := range bodyAttrs {
							if _, exists := attrs[k]; !exists {
								attrs[k] = v
							}
						}
					}
				}
				if len(attrs) > 0 {
					enrichStructuredLogAttrs(attrs, &svc, &host, &bodyStr, &rawSevText, &traceID, &spanID, false)
				}

				sevText := normalizeOTLPSeverity(rawSevText, sevNum)
				if sevNum == 0 {
					sevNum = defaultSeverityNum(sevText)
				}

				out = append(out, model.LogRecord{
					TenantID:    tenantID,
					Timestamp:   ts,
					IngestTS:    ingestNS,
					TraceID:     traceID,
					SpanID:      spanID,
					Severity:    sevText,
					SeverityNum: sevNum,
					Service:     svc,
					Host:        host,
					Body:        bodyStr,
					Attrs:       nilIfEmpty(attrs),
				})
			}
		}
	}
	return out
}

// ConvertOTLPTraces flattens an ExportTraceServiceRequest into canonical model.SpanRecord rows.
func ConvertOTLPTraces(tenantID string, req *coltracepb.ExportTraceServiceRequest, now time.Time) []model.SpanRecord {
	if req == nil {
		return nil
	}
	fallbackNS := now.UnixNano()
	rss := req.GetResourceSpans()
	total := 0
	for _, rs := range rss {
		for _, ss := range rs.GetScopeSpans() {
			total += len(ss.GetSpans())
		}
	}
	if total == 0 {
		return nil
	}
	out := make([]model.SpanRecord, 0, total)

	for _, rs := range rss {
		resAttrs, resSvc, resHost := splitResourceAttrs(rs.GetResource().GetAttributes())
		for _, ss := range rs.GetScopeSpans() {
			scope := ss.GetScope()
			scopeAttrs := kvSliceToMap(scope.GetAttributes())
			scopeName := scope.GetName()
			scopeVer := scope.GetVersion()
			for _, sp := range ss.GetSpans() {
				attrs, svc, host := mergeAttrsWithResource(resAttrs, resSvc, resHost, scopeAttrs, scopeName, scopeVer, sp.GetAttributes())

				startNS := int64(sp.GetStartTimeUnixNano())
				if startNS <= 0 {
					startNS = fallbackNS
				}
				endNS := int64(sp.GetEndTimeUnixNano())
				if endNS < startNS {
					endNS = startNS
				}

				op := strings.TrimSpace(sp.GetName())
				if op == "" {
					op = "unknown"
				}

				var events []model.SpanEvent
				if rawEvents := sp.GetEvents(); len(rawEvents) > 0 {
					events = make([]model.SpanEvent, 0, len(rawEvents))
					for _, ev := range rawEvents {
						evTS := int64(ev.GetTimeUnixNano())
						if evTS <= 0 {
							evTS = startNS
						}
						events = append(events, model.SpanEvent{
							Timestamp: evTS,
							Name:      ev.GetName(),
							Attrs:     nilIfEmpty(kvSliceToMap(ev.GetAttributes())),
						})
					}
				}

				out = append(out, model.SpanRecord{
					TenantID:     tenantID,
					Timestamp:    startNS,
					EndTimestamp: endNS,
					DurationNS:   endNS - startNS,
					TraceID:      encodeOTLPID(sp.GetTraceId(), 16),
					SpanID:       encodeOTLPID(sp.GetSpanId(), 8),
					ParentSpanID: encodeOTLPID(sp.GetParentSpanId(), 8),
					Service:      svc,
					Operation:    op,
					Kind:         spanKindString(sp.GetKind()),
					StatusCode:   spanStatusString(sp.GetStatus().GetCode()),
					StatusMsg:    sp.GetStatus().GetMessage(),
					Host:         host,
					Attrs:        nilIfEmpty(attrs),
					Events:       events,
				})
			}
		}
	}
	return out
}

// ConvertOTLPMetrics flattens an ExportMetricsServiceRequest into canonical model.MetricPoint rows.
func ConvertOTLPMetrics(tenantID string, req *colmetricspb.ExportMetricsServiceRequest, now time.Time) []model.MetricPoint {
	if req == nil {
		return nil
	}
	fallbackNS := now.UnixNano()
	var out []model.MetricPoint

	for _, rm := range req.GetResourceMetrics() {
		resAttrs, resSvc, resHost := splitResourceAttrs(rm.GetResource().GetAttributes())
		for _, sm := range rm.GetScopeMetrics() {
			scope := sm.GetScope()
			scopeAttrs := kvSliceToMap(scope.GetAttributes())
			scopeName := scope.GetName()
			scopeVer := scope.GetVersion()
			for _, m := range sm.GetMetrics() {
				name := strings.TrimSpace(m.GetName())
				if name == "" {
					continue
				}
				switch data := m.GetData().(type) {
				case *metricspb.Metric_Gauge:
					for _, dp := range data.Gauge.GetDataPoints() {
						out = append(out, convertNumberPoint(tenantID, name, model.MetricKindGauge, resAttrs, resSvc, resHost, scopeAttrs, scopeName, scopeVer, dp, fallbackNS))
					}
				case *metricspb.Metric_Sum:
					for _, dp := range data.Sum.GetDataPoints() {
						out = append(out, convertNumberPoint(tenantID, name, model.MetricKindCounter, resAttrs, resSvc, resHost, scopeAttrs, scopeName, scopeVer, dp, fallbackNS))
					}
				case *metricspb.Metric_Histogram:
					for _, dp := range data.Histogram.GetDataPoints() {
						attrs, svc, host := mergeAttrsWithResource(resAttrs, resSvc, resHost, scopeAttrs, scopeName, scopeVer, dp.GetAttributes())
						ts := int64(dp.GetTimeUnixNano())
						if ts <= 0 {
							ts = fallbackNS
						}
						cnt := dp.GetCount()
						sum := dp.GetSum()
						var val float64
						if cnt > 0 {
							val = sum / float64(cnt)
						}
						exTrace, exSpan := bestExemplar(dp.GetExemplars())
						out = append(out, model.MetricPoint{
							TenantID:        tenantID,
							Timestamp:       ts,
							Name:            name,
							Kind:            model.MetricKindHistogram,
							Value:           val,
							Count:           cnt,
							Sum:             sum,
							Buckets:         append([]float64(nil), dp.GetExplicitBounds()...),
							BucketCounts:    append([]uint64(nil), dp.GetBucketCounts()...),
							Service:         svc,
							Host:            host,
							Attrs:           nilIfEmpty(attrs),
							ExemplarTraceID: exTrace,
							ExemplarSpanID:  exSpan,
						})
					}
				case *metricspb.Metric_Summary:
					for _, dp := range data.Summary.GetDataPoints() {
						attrs, svc, host := mergeAttrsWithResource(resAttrs, resSvc, resHost, scopeAttrs, scopeName, scopeVer, dp.GetAttributes())
						ts := int64(dp.GetTimeUnixNano())
						if ts <= 0 {
							ts = fallbackNS
						}
						cnt := dp.GetCount()
						sum := dp.GetSum()
						var val float64
						if cnt > 0 {
							val = sum / float64(cnt)
						}
						out = append(out, model.MetricPoint{
							TenantID:  tenantID,
							Timestamp: ts,
							Name:      name,
							Kind:      model.MetricKindGauge,
							Value:     val,
							Count:     cnt,
							Sum:       sum,
							Service:   svc,
							Host:      host,
							Attrs:     nilIfEmpty(attrs),
						})
					}
				}
			}
		}
	}
	return out
}

func convertNumberPoint(
	tenantID, name, kind string,
	resAttrs map[string]string,
	resSvc, resHost string,
	scopeAttrs map[string]string,
	scopeName, scopeVer string,
	dp *metricspb.NumberDataPoint,
	fallbackNS int64,
) model.MetricPoint {
	attrs, svc, host := mergeAttrsWithResource(resAttrs, resSvc, resHost, scopeAttrs, scopeName, scopeVer, dp.GetAttributes())
	ts := int64(dp.GetTimeUnixNano())
	if ts <= 0 {
		ts = fallbackNS
	}
	var val float64
	switch v := dp.GetValue().(type) {
	case *metricspb.NumberDataPoint_AsDouble:
		val = v.AsDouble
	case *metricspb.NumberDataPoint_AsInt:
		val = float64(v.AsInt)
	}
	exTrace, exSpan := bestExemplar(dp.GetExemplars())
	return model.MetricPoint{
		TenantID:        tenantID,
		Timestamp:       ts,
		Name:            name,
		Kind:            kind,
		Value:           val,
		Count:           1,
		Sum:             val,
		Service:         svc,
		Host:            host,
		Attrs:           nilIfEmpty(attrs),
		ExemplarTraceID: exTrace,
		ExemplarSpanID:  exSpan,
	}
}

func bestExemplar(exemplars []*metricspb.Exemplar) (string, string) {
	var (
		bestTrace string
		bestSpan  string
		bestVal   float64
		hasBest   bool
	)
	for _, ex := range exemplars {
		tid := encodeOTLPID(ex.GetTraceId(), 16)
		if tid == "" {
			continue
		}
		sid := encodeOTLPID(ex.GetSpanId(), 8)
		var v float64
		switch ev := ex.GetValue().(type) {
		case *metricspb.Exemplar_AsDouble:
			v = ev.AsDouble
		case *metricspb.Exemplar_AsInt:
			v = float64(ev.AsInt)
		}
		if !hasBest || v >= bestVal {
			bestTrace = tid
			bestSpan = sid
			bestVal = v
			hasBest = true
		}
	}
	return bestTrace, bestSpan
}

func encodeOTLPID(b []byte, expectedLen int) string {
	if len(b) == 0 {
		return ""
	}
	allZero := true
	for _, c := range b {
		if c != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return ""
	}
	if len(b) == expectedLen {
		return hex.EncodeToString(b)
	}
	if len(b) < expectedLen && expectedLen <= 16 {
		var padded [16]byte
		copy(padded[expectedLen-len(b):expectedLen], b)
		return hex.EncodeToString(padded[:expectedLen])
	}
	if len(b) < expectedLen {
		padded := make([]byte, expectedLen)
		copy(padded[expectedLen-len(b):], b)
		return hex.EncodeToString(padded)
	}
	return hex.EncodeToString(b[:expectedLen])
}

func splitResourceAttrs(kvs []*commonpb.KeyValue) (attrs map[string]string, service string, host string) {
	if len(kvs) == 0 {
		return nil, "", ""
	}
	for _, kv := range kvs {
		if kv == nil || kv.Key == "" {
			continue
		}
		if kv.Key == "service.name" {
			service = strings.TrimSpace(anyValueToString(kv.Value))
			continue
		}
		if kv.Key == "host.name" {
			host = strings.TrimSpace(anyValueToString(kv.Value))
			continue
		}
		if attrs == nil {
			attrs = make(map[string]string, len(kvs))
		}
		attrs[kv.Key] = anyValueToString(kv.Value)
	}
	return attrs, service, host
}

func kvSliceToMap(kvs []*commonpb.KeyValue) map[string]string {
	if len(kvs) == 0 {
		return nil
	}
	m := make(map[string]string, len(kvs))
	for _, kv := range kvs {
		if kv == nil || kv.Key == "" {
			continue
		}
		m[kv.Key] = anyValueToString(kv.Value)
	}
	return m
}

func mergeAttrsWithResource(
	resAttrs map[string]string,
	resSvc, resHost string,
	scopeAttrs map[string]string,
	scopeName, scopeVersion string,
	recKVs []*commonpb.KeyValue,
) (map[string]string, string, string) {
	svc := resSvc
	host := resHost

	var out map[string]string
	if len(resAttrs) > 0 || len(scopeAttrs) > 0 || len(recKVs) > 0 || scopeName != "" || scopeVersion != "" {
		out = make(map[string]string, 16)
		for k, v := range resAttrs {
			out[k] = v
		}
		if scopeName != "" {
			out["otel.scope.name"] = scopeName
		}
		if scopeVersion != "" {
			out["otel.scope.version"] = scopeVersion
		}
		for k, v := range scopeAttrs {
			if k == "service.name" {
				if s := strings.TrimSpace(v); s != "" {
					svc = s
				}
				continue
			}
			if k == "host.name" {
				if h := strings.TrimSpace(v); h != "" {
					host = h
				}
				continue
			}
			out[k] = v
		}
		for _, kv := range recKVs {
			if kv == nil || kv.Key == "" {
				continue
			}
			val := anyValueToString(kv.Value)
			if kv.Key == "service.name" {
				if s := strings.TrimSpace(val); s != "" {
					svc = s
				}
				continue
			}
			if kv.Key == "host.name" {
				if h := strings.TrimSpace(val); h != "" {
					host = h
				}
				continue
			}
			out[kv.Key] = val
		}
	}
	if svc == "" {
		svc = "unknown"
	}
	return out, svc, host
}

func nilIfEmpty(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return m
}

func anyValueToString(v *commonpb.AnyValue) string {
	if v == nil || v.Value == nil {
		return ""
	}
	switch val := v.Value.(type) {
	case *commonpb.AnyValue_StringValue:
		return val.StringValue
	case *commonpb.AnyValue_BoolValue:
		return strconv.FormatBool(val.BoolValue)
	case *commonpb.AnyValue_IntValue:
		return strconv.FormatInt(val.IntValue, 10)
	case *commonpb.AnyValue_DoubleValue:
		return strconv.FormatFloat(val.DoubleValue, 'f', -1, 64)
	case *commonpb.AnyValue_BytesValue:
		return hex.EncodeToString(val.BytesValue)
	case *commonpb.AnyValue_ArrayValue:
		if val.ArrayValue == nil {
			return "[]"
		}
		items := make([]any, 0, len(val.ArrayValue.Values))
		for _, elem := range val.ArrayValue.Values {
			items = append(items, anyValueToGo(elem))
		}
		b, _ := json.Marshal(items)
		return string(b)
	case *commonpb.AnyValue_KvlistValue:
		if val.KvlistValue == nil {
			return "{}"
		}
		obj := make(map[string]any, len(val.KvlistValue.Values))
		for _, kv := range val.KvlistValue.Values {
			if kv != nil {
				obj[kv.Key] = anyValueToGo(kv.Value)
			}
		}
		b, _ := json.Marshal(obj)
		return string(b)
	default:
		return ""
	}
}

func anyValueToGo(v *commonpb.AnyValue) any {
	if v == nil || v.Value == nil {
		return nil
	}
	switch val := v.Value.(type) {
	case *commonpb.AnyValue_StringValue:
		return val.StringValue
	case *commonpb.AnyValue_BoolValue:
		return val.BoolValue
	case *commonpb.AnyValue_IntValue:
		return val.IntValue
	case *commonpb.AnyValue_DoubleValue:
		return val.DoubleValue
	case *commonpb.AnyValue_BytesValue:
		return hex.EncodeToString(val.BytesValue)
	default:
		return anyValueToString(v)
	}
}

func normalizeOTLPSeverity(sevText string, sevNum int32) string {
	clean := strings.ToUpper(strings.TrimSpace(sevText))
	switch clean {
	case "TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL":
		return clean
	case "WARNING", "40": // Pino/Bunyan numeric level 40 = WARN
		return "WARN"
	case "CRITICAL", "EMERG", "ALERT", "CRIT", "60": // Pino/Bunyan numeric level 60 = FATAL
		return "FATAL"
	case "ERR", "50": // Pino/Bunyan numeric level 50 = ERROR
		return "ERROR"
	case "NOTICE", "INFORMATIONAL", "30": // Pino/Bunyan numeric level 30 = INFO
		return "INFO"
	case "20": // Pino/Bunyan numeric level 20 = DEBUG
		return "DEBUG"
	case "10": // Pino/Bunyan numeric level 10 = TRACE
		return "TRACE"
	}
	switch {
	case sevNum >= 21:
		return "FATAL"
	case sevNum >= 17:
		return "ERROR"
	case sevNum >= 13:
		return "WARN"
	case sevNum >= 9:
		return "INFO"
	case sevNum >= 5:
		return "DEBUG"
	case sevNum >= 1:
		return "TRACE"
	default:
		if clean != "" {
			return clean
		}
		return "INFO"
	}
}

func defaultSeverityNum(sev string) int32 {
	switch sev {
	case "TRACE":
		return 1
	case "DEBUG":
		return 5
	case "INFO":
		return 9
	case "WARN":
		return 13
	case "ERROR":
		return 17
	case "FATAL":
		return 21
	default:
		return 9
	}
}

func spanKindString(k tracepb.Span_SpanKind) string {
	switch k {
	case tracepb.Span_SPAN_KIND_INTERNAL:
		return "INTERNAL"
	case tracepb.Span_SPAN_KIND_SERVER:
		return "SERVER"
	case tracepb.Span_SPAN_KIND_CLIENT:
		return "CLIENT"
	case tracepb.Span_SPAN_KIND_PRODUCER:
		return "PRODUCER"
	case tracepb.Span_SPAN_KIND_CONSUMER:
		return "CONSUMER"
	default:
		return "UNSPECIFIED"
	}
}

func spanStatusString(c tracepb.Status_StatusCode) string {
	switch c {
	case tracepb.Status_STATUS_CODE_OK:
		return "OK"
	case tracepb.Status_STATUS_CODE_ERROR:
		return "ERROR"
	default:
		return "UNSET"
	}
}
