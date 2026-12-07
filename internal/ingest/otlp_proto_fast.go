package ingest

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/phr3nzy/siembox/internal/model"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protowire"
)

const maxOTLPWireDepth = 64

var (
	errInvalidOTLPWire = errors.New("ingest: invalid OTLP protobuf wire encoding")
	errInvalidOTLPUTF8 = errors.New("ingest: invalid UTF-8 in OTLP protobuf string")
)

func consumeProtoString(b []byte) (string, int, error) {
	v, n := protowire.ConsumeBytes(b)
	if n < 0 {
		return "", 0, protowire.ParseError(n)
	}
	if !utf8.Valid(v) {
		return "", 0, errInvalidOTLPUTF8
	}
	return string(v), n, nil
}

func skipUnknownProtoField(num protowire.Number, typ protowire.Type, b []byte) (int, error) {
	n := protowire.ConsumeFieldValue(num, typ, b)
	if n < 0 {
		return 0, protowire.ParseError(n)
	}
	return n, nil
}

func validateWireSubmessage(b []byte, depth int) error {
	if depth > maxOTLPWireDepth {
		return errInvalidOTLPWire
	}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		m, err := skipUnknownProtoField(num, typ, b)
		if err != nil {
			return err
		}
		b = b[m:]
	}
	return nil
}

// parseAnyValueString decodes common.v1.AnyValue directly to its canonical string representation.
func parseAnyValueString(b []byte, depth int) (string, error) {
	if depth > maxOTLPWireDepth {
		return "", errInvalidOTLPWire
	}
	var (
		hasVal bool
		kind   protowire.Number
		strVal string
		boolV  bool
		intV   int64
		dblV   float64
		bytesV []byte
		subB   []byte
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1: // string_value
			if typ != protowire.BytesType {
				return "", errInvalidOTLPWire
			}
			s, m, err := consumeProtoString(b)
			if err != nil {
				return "", err
			}
			b = b[m:]
			hasVal, kind, strVal = true, 1, s
		case 2: // bool_value
			if typ != protowire.VarintType {
				return "", errInvalidOTLPWire
			}
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return "", protowire.ParseError(m)
			}
			b = b[m:]
			hasVal, kind, boolV = true, 2, protowire.DecodeBool(v)
		case 3: // int_value
			if typ != protowire.VarintType {
				return "", errInvalidOTLPWire
			}
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return "", protowire.ParseError(m)
			}
			b = b[m:]
			hasVal, kind, intV = true, 3, int64(v)
		case 4: // double_value
			if typ != protowire.Fixed64Type {
				return "", errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return "", protowire.ParseError(m)
			}
			b = b[m:]
			hasVal, kind, dblV = true, 4, math.Float64frombits(v)
		case 5, 6: // array_value, kvlist_value
			if typ != protowire.BytesType {
				return "", errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return "", protowire.ParseError(m)
			}
			b = b[m:]
			if num == 5 {
				// Validate submessage if overwritten later; merge semantics are rare for oneof.
				if err := validateArrayValue(v, depth+1); err != nil {
					return "", err
				}
			} else {
				if err := validateKVListValue(v, depth+1); err != nil {
					return "", err
				}
			}
			hasVal, kind, subB = true, num, v
		case 7: // bytes_value
			if typ != protowire.BytesType {
				return "", errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return "", protowire.ParseError(m)
			}
			b = b[m:]
			hasVal, kind, bytesV = true, 7, v
		case 8: // string_value_strindex
			if typ != protowire.VarintType {
				return "", errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return "", protowire.ParseError(m)
			}
			b = b[m:]
			hasVal, kind = true, 8
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return "", err
			}
			b = b[m:]
		}
	}
	if !hasVal {
		return "", nil
	}
	switch kind {
	case 1:
		return strVal, nil
	case 2:
		return strconv.FormatBool(boolV), nil
	case 3:
		return strconv.FormatInt(intV, 10), nil
	case 4:
		return strconv.FormatFloat(dblV, 'f', -1, 64), nil
	case 5:
		arr, err := parseArrayValueGo(subB, depth+1)
		if err != nil {
			return "", err
		}
		jb, _ := json.Marshal(arr)
		return string(jb), nil
	case 6:
		obj, err := parseKVListGo(subB, depth+1)
		if err != nil {
			return "", err
		}
		jb, _ := json.Marshal(obj)
		return string(jb), nil
	case 7:
		return hex.EncodeToString(bytesV), nil
	default:
		return "", nil
	}
}

func parseAnyValueGo(b []byte, depth int) (any, error) {
	if depth > maxOTLPWireDepth {
		return nil, errInvalidOTLPWire
	}
	var (
		hasVal bool
		kind   protowire.Number
		strVal string
		boolV  bool
		intV   int64
		dblV   float64
		bytesV []byte
		subB   []byte
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			if typ != protowire.BytesType {
				return nil, errInvalidOTLPWire
			}
			s, m, err := consumeProtoString(b)
			if err != nil {
				return nil, err
			}
			b = b[m:]
			hasVal, kind, strVal = true, 1, s
		case 2:
			if typ != protowire.VarintType {
				return nil, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			hasVal, kind, boolV = true, 2, protowire.DecodeBool(v)
		case 3:
			if typ != protowire.VarintType {
				return nil, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			hasVal, kind, intV = true, 3, int64(v)
		case 4:
			if typ != protowire.Fixed64Type {
				return nil, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			hasVal, kind, dblV = true, 4, math.Float64frombits(v)
		case 5, 6:
			if typ != protowire.BytesType {
				return nil, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			hasVal, kind, subB = true, num, v
		case 7:
			if typ != protowire.BytesType {
				return nil, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			hasVal, kind, bytesV = true, 7, v
		case 8:
			if typ != protowire.VarintType {
				return nil, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			hasVal, kind = true, 8
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	if !hasVal {
		return nil, nil
	}
	switch kind {
	case 1:
		return strVal, nil
	case 2:
		return boolV, nil
	case 3:
		return intV, nil
	case 4:
		return dblV, nil
	case 5:
		arr, err := parseArrayValueGo(subB, depth+1)
		if err != nil {
			return nil, err
		}
		jb, _ := json.Marshal(arr)
		return string(jb), nil
	case 6:
		obj, err := parseKVListGo(subB, depth+1)
		if err != nil {
			return nil, err
		}
		jb, _ := json.Marshal(obj)
		return string(jb), nil
	case 7:
		return hex.EncodeToString(bytesV), nil
	default:
		return "", nil
	}
}

func validateArrayValue(b []byte, depth int) error {
	_, err := parseArrayValueGo(b, depth)
	return err
}

func validateKVListValue(b []byte, depth int) error {
	_, err := parseKVListGo(b, depth)
	return err
}

func parseArrayValueGo(b []byte, depth int) ([]any, error) {
	if depth > maxOTLPWireDepth {
		return nil, errInvalidOTLPWire
	}
	items := make([]any, 0, 4)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 {
			if typ != protowire.BytesType {
				return nil, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			elem, err := parseAnyValueGo(v, depth+1)
			if err != nil {
				return nil, err
			}
			items = append(items, elem)
		} else {
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	return items, nil
}

func parseKVListGo(b []byte, depth int) (map[string]any, error) {
	if depth > maxOTLPWireDepth {
		return nil, errInvalidOTLPWire
	}
	obj := make(map[string]any, 4)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 {
			if typ != protowire.BytesType {
				return nil, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			k, val, err := parseKeyValueGo(v, depth+1)
			if err != nil {
				return nil, err
			}
			obj[k] = val
		} else {
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	return obj, nil
}

func parseKeyValueGo(b []byte, depth int) (string, any, error) {
	if depth > maxOTLPWireDepth {
		return "", nil, errInvalidOTLPWire
	}
	var key string
	var val any
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			if typ != protowire.BytesType {
				return "", nil, errInvalidOTLPWire
			}
			s, m, err := consumeProtoString(b)
			if err != nil {
				return "", nil, err
			}
			b = b[m:]
			key = s
		case 2:
			if typ != protowire.BytesType {
				return "", nil, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return "", nil, protowire.ParseError(m)
			}
			b = b[m:]
			parsed, err := parseAnyValueGo(v, depth+1)
			if err != nil {
				return "", nil, err
			}
			val = parsed
		case 3:
			if typ != protowire.VarintType {
				return "", nil, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return "", nil, protowire.ParseError(m)
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return "", nil, err
			}
			b = b[m:]
		}
	}
	return key, val, nil
}

func parseKeyValueString(b []byte) (string, string, error) {
	var key, val string
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", "", protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			if typ != protowire.BytesType {
				return "", "", errInvalidOTLPWire
			}
			s, m, err := consumeProtoString(b)
			if err != nil {
				return "", "", err
			}
			b = b[m:]
			key = s
		case 2:
			if typ != protowire.BytesType {
				return "", "", errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return "", "", protowire.ParseError(m)
			}
			b = b[m:]
			s, err := parseAnyValueString(v, 1)
			if err != nil {
				return "", "", err
			}
			val = s
		case 3:
			if typ != protowire.VarintType {
				return "", "", errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return "", "", protowire.ParseError(m)
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return "", "", err
			}
			b = b[m:]
		}
	}
	return key, val, nil
}

func parseResourceAttrs(b []byte, attrs *map[string]string, service, host *string) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1: // attributes
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			k, val, err := parseKeyValueString(v)
			if err != nil {
				return err
			}
			if k == "" {
				continue
			}
			if k == "service.name" {
				*service = strings.TrimSpace(val)
				continue
			}
			if k == "host.name" {
				*host = strings.TrimSpace(val)
				continue
			}
			if *attrs == nil {
				*attrs = make(map[string]string, 8)
			}
			(*attrs)[k] = val
		case 2: // dropped_attributes_count
			if typ != protowire.VarintType {
				return errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
		case 3: // entity_refs
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if err := validateWireSubmessage(v, 1); err != nil {
				return err
			}
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	return nil
}

type otlpScope struct {
	name    string
	version string
	attrs   map[string]string
}

func parseInstrumentationScope(b []byte, sc *otlpScope) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1: // name
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			s, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
			sc.name = s
		case 2: // version
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			s, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
			sc.version = s
		case 3: // attributes
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			k, val, err := parseKeyValueString(v)
			if err != nil {
				return err
			}
			if k == "" {
				continue
			}
			if sc.attrs == nil {
				sc.attrs = make(map[string]string, 4)
			}
			sc.attrs[k] = val
		case 4: // dropped_attributes_count
			if typ != protowire.VarintType {
				return errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	return nil
}

const maxOTLPAttrMapHint = 4096

// attrMapPreallocHint returns a constant power-of-two map capacity hint without
// performing arithmetic on untrusted payload lengths. Go maps grow dynamically
// when a record legitimately exceeds the hint.
func attrMapPreallocHint(a, b int) int {
	switch {
	case a <= 2 && b <= 2:
		return 8
	case a <= 6 && b <= 6:
		return 16
	case a <= 12 && b <= 12:
		return 32
	case a <= 25 && b <= 25:
		return 64
	case a <= 50 && b <= 50:
		return 128
	case a <= 100 && b <= 100:
		return 256
	case a <= 400 && b <= 400:
		return 1024
	default:
		return maxOTLPAttrMapHint
	}
}

func buildScopeBase(
	resAttrs map[string]string,
	resSvc, resHost string,
	sc otlpScope,
) (baseAttrs map[string]string, svc, host string) {
	svc = resSvc
	host = resHost
	if len(resAttrs) == 0 && len(sc.attrs) == 0 && sc.name == "" && sc.version == "" {
		return nil, svc, host
	}
	baseAttrs = make(map[string]string, attrMapPreallocHint(len(resAttrs), len(sc.attrs)))
	for k, v := range resAttrs {
		baseAttrs[k] = v
	}
	if sc.name != "" {
		baseAttrs["otel.scope.name"] = sc.name
	}
	if sc.version != "" {
		baseAttrs["otel.scope.version"] = sc.version
	}
	for k, v := range sc.attrs {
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
		baseAttrs[k] = v
	}
	return baseAttrs, svc, host
}

func cloneScopeBase(base map[string]string, extraCap int) map[string]string {
	if len(base) == 0 {
		return nil
	}
	out := make(map[string]string, attrMapPreallocHint(len(base), extraCap))
	for k, v := range base {
		out[k] = v
	}
	return out
}

// DecodeOTLPLogsProto streams ExportLogsServiceRequest protobuf wire bytes directly
// into canonical model.LogRecord rows without allocating intermediate OTLP protobuf AST structs.
func DecodeOTLPLogsProto(tenantID string, payload []byte, now time.Time) ([]model.LogRecord, error) {
	ingestNS := now.UnixNano()
	var out []model.LogRecord

	b := payload
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 { // resource_logs
			if typ != protowire.BytesType {
				return nil, errInvalidOTLPWire
			}
			rlBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			if err := decodeResourceLogs(tenantID, rlBytes, ingestNS, &out); err != nil {
				return nil, err
			}
		} else {
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	return out, nil
}

func decodeResourceLogs(tenantID string, b []byte, ingestNS int64, out *[]model.LogRecord) error {
	var (
		resAttrs   map[string]string
		resSvc     string
		resHost    string
		scopeBlobs [][]byte
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1: // resource
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if err := parseResourceAttrs(v, &resAttrs, &resSvc, &resHost); err != nil {
				return err
			}
		case 2: // scope_logs
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			scopeBlobs = append(scopeBlobs, v)
		case 3: // schema_url
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			_, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	for _, sb := range scopeBlobs {
		if err := decodeScopeLogs(tenantID, sb, resAttrs, resSvc, resHost, ingestNS, out); err != nil {
			return err
		}
	}
	return nil
}

func decodeScopeLogs(
	tenantID string,
	b []byte,
	resAttrs map[string]string,
	resSvc, resHost string,
	ingestNS int64,
	out *[]model.LogRecord,
) error {
	var (
		sc       otlpScope
		recBlobs [][]byte
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1: // scope
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if err := parseInstrumentationScope(v, &sc); err != nil {
				return err
			}
		case 2: // log_records
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			recBlobs = append(recBlobs, v)
		case 3: // schema_url
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			_, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	if len(recBlobs) == 0 {
		return nil
	}
	if cap(*out)-len(*out) < len(recBlobs) {
		grown := make([]model.LogRecord, len(*out), len(*out)+len(recBlobs))
		copy(grown, *out)
		*out = grown
	}
	baseAttrs, scopeSvc, scopeHost := buildScopeBase(resAttrs, resSvc, resHost, sc)
	for _, rb := range recBlobs {
		rec, err := decodeLogRecord(tenantID, rb, baseAttrs, scopeSvc, scopeHost, ingestNS)
		if err != nil {
			return err
		}
		*out = append(*out, rec)
	}
	return nil
}

func decodeLogRecord(
	tenantID string,
	b []byte,
	baseAttrs map[string]string,
	scopeSvc, scopeHost string,
	ingestNS int64,
) (model.LogRecord, error) {
	var (
		timeNS     uint64
		obsTimeNS  uint64
		sevNum     int32
		rawSevText string
		bodyStr    string
		traceBytes []byte
		spanBytes  []byte
		svc        = scopeSvc
		host       = scopeHost
		attrs      = cloneScopeBase(baseAttrs, 6)
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return model.LogRecord{}, protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1: // time_unix_nano
			if typ != protowire.Fixed64Type {
				return model.LogRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.LogRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			timeNS = v
		case 11: // observed_time_unix_nano
			if typ != protowire.Fixed64Type {
				return model.LogRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.LogRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			obsTimeNS = v
		case 2: // severity_number
			if typ != protowire.VarintType {
				return model.LogRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return model.LogRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			sevNum = int32(v)
		case 3: // severity_text
			if typ != protowire.BytesType {
				return model.LogRecord{}, errInvalidOTLPWire
			}
			s, m, err := consumeProtoString(b)
			if err != nil {
				return model.LogRecord{}, err
			}
			b = b[m:]
			rawSevText = s
		case 5: // body
			if typ != protowire.BytesType {
				return model.LogRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.LogRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			s, err := parseAnyValueString(v, 1)
			if err != nil {
				return model.LogRecord{}, err
			}
			bodyStr = s
		case 6: // attributes
			if typ != protowire.BytesType {
				return model.LogRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.LogRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			k, val, err := parseKeyValueString(v)
			if err != nil {
				return model.LogRecord{}, err
			}
			if k == "" {
				continue
			}
			if k == "service.name" {
				if s := strings.TrimSpace(val); s != "" {
					svc = s
				}
				continue
			}
			if k == "host.name" {
				if h := strings.TrimSpace(val); h != "" {
					host = h
				}
				continue
			}
			if attrs == nil {
				attrs = make(map[string]string, 6)
			}
			attrs[k] = val
		case 7: // dropped_attributes_count
			if typ != protowire.VarintType {
				return model.LogRecord{}, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return model.LogRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
		case 8: // flags
			if typ != protowire.Fixed32Type {
				return model.LogRecord{}, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeFixed32(b)
			if m < 0 {
				return model.LogRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
		case 9: // trace_id
			if typ != protowire.BytesType {
				return model.LogRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.LogRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			traceBytes = v
		case 10: // span_id
			if typ != protowire.BytesType {
				return model.LogRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.LogRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			spanBytes = v
		case 12: // event_name
			if typ != protowire.BytesType {
				return model.LogRecord{}, errInvalidOTLPWire
			}
			_, m, err := consumeProtoString(b)
			if err != nil {
				return model.LogRecord{}, err
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return model.LogRecord{}, err
			}
			b = b[m:]
		}
	}

	if svc == "" {
		svc = "unknown"
	}
	ts := int64(timeNS)
	if ts <= 0 {
		ts = int64(obsTimeNS)
	}
	if ts <= 0 {
		ts = ingestNS
	}

	traceID := encodeOTLPID(traceBytes, 16)
	if traceID == "" && attrs != nil {
		traceID = firstAttr(attrs, "trace_id", "traceId")
	}
	spanID := encodeOTLPID(spanBytes, 8)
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

	return model.LogRecord{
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
	}, nil
}

// DecodeOTLPTracesProto streams ExportTraceServiceRequest protobuf wire bytes directly
// into canonical model.SpanRecord rows without allocating intermediate OTLP protobuf AST structs.
func DecodeOTLPTracesProto(tenantID string, payload []byte, now time.Time) ([]model.SpanRecord, error) {
	fallbackNS := now.UnixNano()
	var out []model.SpanRecord

	b := payload
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 { // resource_spans
			if typ != protowire.BytesType {
				return nil, errInvalidOTLPWire
			}
			rsBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			if err := decodeResourceSpans(tenantID, rsBytes, fallbackNS, &out); err != nil {
				return nil, err
			}
		} else {
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	return out, nil
}

func decodeResourceSpans(tenantID string, b []byte, fallbackNS int64, out *[]model.SpanRecord) error {
	var (
		resAttrs   map[string]string
		resSvc     string
		resHost    string
		scopeBlobs [][]byte
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if err := parseResourceAttrs(v, &resAttrs, &resSvc, &resHost); err != nil {
				return err
			}
		case 2:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			scopeBlobs = append(scopeBlobs, v)
		case 3:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			_, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	for _, sb := range scopeBlobs {
		if err := decodeScopeSpans(tenantID, sb, resAttrs, resSvc, resHost, fallbackNS, out); err != nil {
			return err
		}
	}
	return nil
}

func decodeScopeSpans(
	tenantID string,
	b []byte,
	resAttrs map[string]string,
	resSvc, resHost string,
	fallbackNS int64,
	out *[]model.SpanRecord,
) error {
	var (
		sc        otlpScope
		spanBlobs [][]byte
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if err := parseInstrumentationScope(v, &sc); err != nil {
				return err
			}
		case 2:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			spanBlobs = append(spanBlobs, v)
		case 3:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			_, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	if len(spanBlobs) == 0 {
		return nil
	}
	if cap(*out)-len(*out) < len(spanBlobs) {
		grown := make([]model.SpanRecord, len(*out), len(*out)+len(spanBlobs))
		copy(grown, *out)
		*out = grown
	}
	baseAttrs, scopeSvc, scopeHost := buildScopeBase(resAttrs, resSvc, resHost, sc)
	for _, sb := range spanBlobs {
		sp, err := decodeSpan(tenantID, sb, baseAttrs, scopeSvc, scopeHost, fallbackNS)
		if err != nil {
			return err
		}
		*out = append(*out, sp)
	}
	return nil
}

func decodeSpan(
	tenantID string,
	b []byte,
	baseAttrs map[string]string,
	scopeSvc, scopeHost string,
	fallbackNS int64,
) (model.SpanRecord, error) {
	var (
		traceBytes   []byte
		spanBytes    []byte
		parentBytes  []byte
		name         string
		kind         tracepb.Span_SpanKind
		startNSraw   uint64
		endNSraw     uint64
		statusCode   tracepb.Status_StatusCode
		statusMsg    string
		svc          = scopeSvc
		host         = scopeHost
		attrs        = cloneScopeBase(baseAttrs, 6)
		events       []model.SpanEvent
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return model.SpanRecord{}, protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1: // trace_id
			if typ != protowire.BytesType {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			traceBytes = v
		case 2: // span_id
			if typ != protowire.BytesType {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			spanBytes = v
		case 3: // trace_state
			if typ != protowire.BytesType {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			_, m, err := consumeProtoString(b)
			if err != nil {
				return model.SpanRecord{}, err
			}
			b = b[m:]
		case 4: // parent_span_id
			if typ != protowire.BytesType {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			parentBytes = v
		case 5: // name
			if typ != protowire.BytesType {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			s, m, err := consumeProtoString(b)
			if err != nil {
				return model.SpanRecord{}, err
			}
			b = b[m:]
			name = s
		case 6: // kind
			if typ != protowire.VarintType {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			kind = tracepb.Span_SpanKind(v)
		case 7: // start_time_unix_nano
			if typ != protowire.Fixed64Type {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			startNSraw = v
		case 8: // end_time_unix_nano
			if typ != protowire.Fixed64Type {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			endNSraw = v
		case 9: // attributes
			if typ != protowire.BytesType {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			k, val, err := parseKeyValueString(v)
			if err != nil {
				return model.SpanRecord{}, err
			}
			if k == "" {
				continue
			}
			if k == "service.name" {
				if s := strings.TrimSpace(val); s != "" {
					svc = s
				}
				continue
			}
			if k == "host.name" {
				if h := strings.TrimSpace(val); h != "" {
					host = h
				}
				continue
			}
			if attrs == nil {
				attrs = make(map[string]string, 6)
			}
			attrs[k] = val
		case 10, 12, 14: // dropped_*_count
			if typ != protowire.VarintType {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
		case 11: // events
			if typ != protowire.BytesType {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			ev, err := decodeSpanEvent(v)
			if err != nil {
				return model.SpanRecord{}, err
			}
			events = append(events, ev)
		case 13: // links
			if typ != protowire.BytesType {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			if err := validateSpanLink(v); err != nil {
				return model.SpanRecord{}, err
			}
		case 15: // status
			if typ != protowire.BytesType {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
			if err := decodeSpanStatus(v, &statusCode, &statusMsg); err != nil {
				return model.SpanRecord{}, err
			}
		case 16: // flags
			if typ != protowire.Fixed32Type {
				return model.SpanRecord{}, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeFixed32(b)
			if m < 0 {
				return model.SpanRecord{}, protowire.ParseError(m)
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return model.SpanRecord{}, err
			}
			b = b[m:]
		}
	}

	if svc == "" {
		svc = "unknown"
	}
	startNS := int64(startNSraw)
	if startNS <= 0 {
		startNS = fallbackNS
	}
	endNS := int64(endNSraw)
	if endNS < startNS {
		endNS = startNS
	}
	for i := range events {
		if events[i].Timestamp <= 0 {
			events[i].Timestamp = startNS
		}
	}
	op := strings.TrimSpace(name)
	if op == "" {
		op = "unknown"
	}

	return model.SpanRecord{
		TenantID:     tenantID,
		Timestamp:    startNS,
		EndTimestamp: endNS,
		DurationNS:   endNS - startNS,
		TraceID:      encodeOTLPID(traceBytes, 16),
		SpanID:       encodeOTLPID(spanBytes, 8),
		ParentSpanID: encodeOTLPID(parentBytes, 8),
		Service:      svc,
		Operation:    op,
		Kind:         spanKindString(kind),
		StatusCode:   spanStatusString(statusCode),
		StatusMsg:    statusMsg,
		Host:         host,
		Attrs:        nilIfEmpty(attrs),
		Events:       events,
	}, nil
}

func decodeSpanEvent(b []byte) (model.SpanEvent, error) {
	var (
		ts    uint64
		name  string
		attrs map[string]string
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return model.SpanEvent{}, protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			if typ != protowire.Fixed64Type {
				return model.SpanEvent{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.SpanEvent{}, protowire.ParseError(m)
			}
			b = b[m:]
			ts = v
		case 2:
			if typ != protowire.BytesType {
				return model.SpanEvent{}, errInvalidOTLPWire
			}
			s, m, err := consumeProtoString(b)
			if err != nil {
				return model.SpanEvent{}, err
			}
			b = b[m:]
			name = s
		case 3:
			if typ != protowire.BytesType {
				return model.SpanEvent{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.SpanEvent{}, protowire.ParseError(m)
			}
			b = b[m:]
			k, val, err := parseKeyValueString(v)
			if err != nil {
				return model.SpanEvent{}, err
			}
			if k != "" {
				if attrs == nil {
					attrs = make(map[string]string, 4)
				}
				attrs[k] = val
			}
		case 4:
			if typ != protowire.VarintType {
				return model.SpanEvent{}, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return model.SpanEvent{}, protowire.ParseError(m)
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return model.SpanEvent{}, err
			}
			b = b[m:]
		}
	}
	return model.SpanEvent{
		Timestamp: int64(ts),
		Name:      name,
		Attrs:     nilIfEmpty(attrs),
	}, nil
}

func validateSpanLink(b []byte) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1, 2: // trace_id, span_id
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			_, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
		case 3: // trace_state
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			_, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
		case 4: // attributes
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if _, _, err := parseKeyValueString(v); err != nil {
				return err
			}
		case 5: // dropped_attributes_count
			if typ != protowire.VarintType {
				return errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
		case 6: // flags
			if typ != protowire.Fixed32Type {
				return errInvalidOTLPWire
			}
			_, m := protowire.ConsumeFixed32(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	return nil
}

func decodeSpanStatus(b []byte, code *tracepb.Status_StatusCode, msg *string) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 2: // message
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			s, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
			*msg = s
		case 3: // code
			if typ != protowire.VarintType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			*code = tracepb.Status_StatusCode(v)
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	return nil
}

// DecodeOTLPMetricsProto streams ExportMetricsServiceRequest protobuf wire bytes directly
// into canonical model.MetricPoint rows without allocating intermediate OTLP protobuf AST structs.
func DecodeOTLPMetricsProto(tenantID string, payload []byte, now time.Time) ([]model.MetricPoint, error) {
	fallbackNS := now.UnixNano()
	var out []model.MetricPoint

	b := payload
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 { // resource_metrics
			if typ != protowire.BytesType {
				return nil, errInvalidOTLPWire
			}
			rmBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			if err := decodeResourceMetrics(tenantID, rmBytes, fallbackNS, &out); err != nil {
				return nil, err
			}
		} else {
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	return out, nil
}

func decodeResourceMetrics(tenantID string, b []byte, fallbackNS int64, out *[]model.MetricPoint) error {
	var (
		resAttrs   map[string]string
		resSvc     string
		resHost    string
		scopeBlobs [][]byte
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if err := parseResourceAttrs(v, &resAttrs, &resSvc, &resHost); err != nil {
				return err
			}
		case 2:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			scopeBlobs = append(scopeBlobs, v)
		case 3:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			_, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	for _, sb := range scopeBlobs {
		if err := decodeScopeMetrics(tenantID, sb, resAttrs, resSvc, resHost, fallbackNS, out); err != nil {
			return err
		}
	}
	return nil
}

func decodeScopeMetrics(
	tenantID string,
	b []byte,
	resAttrs map[string]string,
	resSvc, resHost string,
	fallbackNS int64,
	out *[]model.MetricPoint,
) error {
	var (
		sc          otlpScope
		metricBlobs [][]byte
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if err := parseInstrumentationScope(v, &sc); err != nil {
				return err
			}
		case 2:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			metricBlobs = append(metricBlobs, v)
		case 3:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			_, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	if len(metricBlobs) == 0 {
		return nil
	}
	baseAttrs, scopeSvc, scopeHost := buildScopeBase(resAttrs, resSvc, resHost, sc)
	for _, mb := range metricBlobs {
		if err := decodeMetric(tenantID, mb, baseAttrs, scopeSvc, scopeHost, fallbackNS, out); err != nil {
			return err
		}
	}
	return nil
}

func decodeMetric(
	tenantID string,
	b []byte,
	baseAttrs map[string]string,
	scopeSvc, scopeHost string,
	fallbackNS int64,
	out *[]model.MetricPoint,
) error {
	var (
		name      string
		dataKind  protowire.Number
		dataBlobs [][]byte // accumulate if oneof field repeats (merge same kind) or replace if different kind
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1: // name
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			s, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
			name = s
		case 2, 3: // description, unit
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			_, m, err := consumeProtoString(b)
			if err != nil {
				return err
			}
			b = b[m:]
		case 5, 7, 9, 11: // gauge, sum, histogram, summary
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if dataKind != num {
				dataKind = num
				dataBlobs = dataBlobs[:0]
			}
			dataBlobs = append(dataBlobs, v)
		case 10: // exponential_histogram (validate wire syntax)
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if err := validateWireSubmessage(v, 1); err != nil {
				return err
			}
			if dataKind != num {
				dataKind = num
				dataBlobs = dataBlobs[:0]
			}
		case 12: // metadata (repeated KeyValue)
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if _, _, err := parseKeyValueString(v); err != nil {
				return err
			}
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}

	trimmedName := strings.TrimSpace(name)
	for _, db := range dataBlobs {
		switch dataKind {
		case 5: // Gauge
			if err := decodeNumberMetricData(tenantID, trimmedName, model.MetricKindGauge, db, baseAttrs, scopeSvc, scopeHost, fallbackNS, out); err != nil {
				return err
			}
		case 7: // Sum
			if err := decodeNumberMetricData(tenantID, trimmedName, model.MetricKindCounter, db, baseAttrs, scopeSvc, scopeHost, fallbackNS, out); err != nil {
				return err
			}
		case 9: // Histogram
			if err := decodeHistogramData(tenantID, trimmedName, db, baseAttrs, scopeSvc, scopeHost, fallbackNS, out); err != nil {
				return err
			}
		case 11: // Summary
			if err := decodeSummaryData(tenantID, trimmedName, db, baseAttrs, scopeSvc, scopeHost, fallbackNS, out); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeNumberMetricData(
	tenantID, name, kind string,
	b []byte,
	baseAttrs map[string]string,
	scopeSvc, scopeHost string,
	fallbackNS int64,
	out *[]model.MetricPoint,
) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1: // data_points
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			pt, err := decodeNumberDataPoint(tenantID, name, kind, v, baseAttrs, scopeSvc, scopeHost, fallbackNS)
			if err != nil {
				return err
			}
			if name != "" {
				*out = append(*out, pt)
			}
		case 2, 3: // aggregation_temporality, is_monotonic
			if typ != protowire.VarintType {
				return errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	return nil
}

func decodeNumberDataPoint(
	tenantID, name, kind string,
	b []byte,
	baseAttrs map[string]string,
	scopeSvc, scopeHost string,
	fallbackNS int64,
) (model.MetricPoint, error) {
	var (
		timeNS  uint64
		val     float64
		svc     = scopeSvc
		host    = scopeHost
		attrs   = cloneScopeBase(baseAttrs, 4)
		exBest  exemplarTracker
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return model.MetricPoint{}, protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 2: // start_time_unix_nano
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
		case 3: // time_unix_nano
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			timeNS = v
		case 4: // as_double
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			val = math.Float64frombits(v)
		case 6: // as_int (sfixed64)
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			val = float64(int64(v))
		case 5: // exemplars
			if typ != protowire.BytesType {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			if err := exBest.observe(v); err != nil {
				return model.MetricPoint{}, err
			}
		case 7: // attributes
			if typ != protowire.BytesType {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			if err := applyDPAttr(v, &attrs, &svc, &host); err != nil {
				return model.MetricPoint{}, err
			}
		case 8: // flags
			if typ != protowire.VarintType {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return model.MetricPoint{}, err
			}
			b = b[m:]
		}
	}
	if svc == "" {
		svc = "unknown"
	}
	ts := int64(timeNS)
	if ts <= 0 {
		ts = fallbackNS
	}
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
		ExemplarTraceID: exBest.traceID,
		ExemplarSpanID:  exBest.spanID,
	}, nil
}

func decodeHistogramData(
	tenantID, name string,
	b []byte,
	baseAttrs map[string]string,
	scopeSvc, scopeHost string,
	fallbackNS int64,
	out *[]model.MetricPoint,
) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			pt, err := decodeHistogramDataPoint(tenantID, name, v, baseAttrs, scopeSvc, scopeHost, fallbackNS)
			if err != nil {
				return err
			}
			if name != "" {
				*out = append(*out, pt)
			}
		case 2:
			if typ != protowire.VarintType {
				return errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	return nil
}

func decodeHistogramDataPoint(
	tenantID, name string,
	b []byte,
	baseAttrs map[string]string,
	scopeSvc, scopeHost string,
	fallbackNS int64,
) (model.MetricPoint, error) {
	var (
		timeNS       uint64
		count        uint64
		sum          float64
		buckets      []float64
		bucketCounts []uint64
		svc          = scopeSvc
		host         = scopeHost
		attrs        = cloneScopeBase(baseAttrs, 4)
		exBest       exemplarTracker
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return model.MetricPoint{}, protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 2, 11, 12: // start_time_unix_nano, min, max
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
		case 3: // time_unix_nano
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			timeNS = v
		case 4: // count
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			count = v
		case 5: // sum
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			sum = math.Float64frombits(v)
		case 6: // bucket_counts (packed BytesType or unpacked Fixed64Type)
			switch typ {
			case protowire.BytesType:
				raw, m := protowire.ConsumeBytes(b)
				if m < 0 {
					return model.MetricPoint{}, protowire.ParseError(m)
				}
				b = b[m:]
				if len(raw)%8 != 0 {
					return model.MetricPoint{}, fmt.Errorf("%w: packed fixed64 length %d", errInvalidOTLPWire, len(raw))
				}
				cnt := len(raw) / 8
				if cap(bucketCounts)-len(bucketCounts) < cnt {
					grown := make([]uint64, len(bucketCounts), len(bucketCounts)+cnt)
					copy(grown, bucketCounts)
					bucketCounts = grown
				}
				for off := 0; off < len(raw); off += 8 {
					bucketCounts = append(bucketCounts, binary.LittleEndian.Uint64(raw[off:off+8]))
				}
			case protowire.Fixed64Type:
				v, m := protowire.ConsumeFixed64(b)
				if m < 0 {
					return model.MetricPoint{}, protowire.ParseError(m)
				}
				b = b[m:]
				bucketCounts = append(bucketCounts, v)
			default:
				return model.MetricPoint{}, errInvalidOTLPWire
			}
		case 7: // explicit_bounds (packed BytesType or unpacked Fixed64Type)
			switch typ {
			case protowire.BytesType:
				raw, m := protowire.ConsumeBytes(b)
				if m < 0 {
					return model.MetricPoint{}, protowire.ParseError(m)
				}
				b = b[m:]
				if len(raw)%8 != 0 {
					return model.MetricPoint{}, fmt.Errorf("%w: packed double length %d", errInvalidOTLPWire, len(raw))
				}
				cnt := len(raw) / 8
				if cap(buckets)-len(buckets) < cnt {
					grown := make([]float64, len(buckets), len(buckets)+cnt)
					copy(grown, buckets)
					buckets = grown
				}
				for off := 0; off < len(raw); off += 8 {
					buckets = append(buckets, math.Float64frombits(binary.LittleEndian.Uint64(raw[off:off+8])))
				}
			case protowire.Fixed64Type:
				v, m := protowire.ConsumeFixed64(b)
				if m < 0 {
					return model.MetricPoint{}, protowire.ParseError(m)
				}
				b = b[m:]
				buckets = append(buckets, math.Float64frombits(v))
			default:
				return model.MetricPoint{}, errInvalidOTLPWire
			}
		case 8: // exemplars
			if typ != protowire.BytesType {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			if err := exBest.observe(v); err != nil {
				return model.MetricPoint{}, err
			}
		case 9: // attributes
			if typ != protowire.BytesType {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			if err := applyDPAttr(v, &attrs, &svc, &host); err != nil {
				return model.MetricPoint{}, err
			}
		case 10: // flags
			if typ != protowire.VarintType {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return model.MetricPoint{}, err
			}
			b = b[m:]
		}
	}
	if svc == "" {
		svc = "unknown"
	}
	ts := int64(timeNS)
	if ts <= 0 {
		ts = fallbackNS
	}
	var val float64
	if count > 0 {
		val = sum / float64(count)
	}
	return model.MetricPoint{
		TenantID:        tenantID,
		Timestamp:       ts,
		Name:            name,
		Kind:            model.MetricKindHistogram,
		Value:           val,
		Count:           count,
		Sum:             sum,
		Buckets:         buckets,
		BucketCounts:    bucketCounts,
		Service:         svc,
		Host:            host,
		Attrs:           nilIfEmpty(attrs),
		ExemplarTraceID: exBest.traceID,
		ExemplarSpanID:  exBest.spanID,
	}, nil
}

func decodeSummaryData(
	tenantID, name string,
	b []byte,
	baseAttrs map[string]string,
	scopeSvc, scopeHost string,
	fallbackNS int64,
	out *[]model.MetricPoint,
) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			pt, err := decodeSummaryDataPoint(tenantID, name, v, baseAttrs, scopeSvc, scopeHost, fallbackNS)
			if err != nil {
				return err
			}
			if name != "" {
				*out = append(*out, pt)
			}
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	return nil
}

func decodeSummaryDataPoint(
	tenantID, name string,
	b []byte,
	baseAttrs map[string]string,
	scopeSvc, scopeHost string,
	fallbackNS int64,
) (model.MetricPoint, error) {
	var (
		timeNS uint64
		count  uint64
		sum    float64
		svc    = scopeSvc
		host   = scopeHost
		attrs  = cloneScopeBase(baseAttrs, 4)
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return model.MetricPoint{}, protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 2:
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
		case 3:
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			timeNS = v
		case 4:
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			count = v
		case 5:
			if typ != protowire.Fixed64Type {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			sum = math.Float64frombits(v)
		case 6: // quantile_values
			if typ != protowire.BytesType {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			if err := validateWireSubmessage(v, 1); err != nil {
				return model.MetricPoint{}, err
			}
		case 7: // attributes
			if typ != protowire.BytesType {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
			if err := applyDPAttr(v, &attrs, &svc, &host); err != nil {
				return model.MetricPoint{}, err
			}
		case 8:
			if typ != protowire.VarintType {
				return model.MetricPoint{}, errInvalidOTLPWire
			}
			_, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return model.MetricPoint{}, protowire.ParseError(m)
			}
			b = b[m:]
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return model.MetricPoint{}, err
			}
			b = b[m:]
		}
	}
	if svc == "" {
		svc = "unknown"
	}
	ts := int64(timeNS)
	if ts <= 0 {
		ts = fallbackNS
	}
	var val float64
	if count > 0 {
		val = sum / float64(count)
	}
	return model.MetricPoint{
		TenantID:  tenantID,
		Timestamp: ts,
		Name:      name,
		Kind:      model.MetricKindGauge,
		Value:     val,
		Count:     count,
		Sum:       sum,
		Service:   svc,
		Host:      host,
		Attrs:     nilIfEmpty(attrs),
	}, nil
}

func applyDPAttr(kvBytes []byte, attrs *map[string]string, svc, host *string) error {
	k, val, err := parseKeyValueString(kvBytes)
	if err != nil {
		return err
	}
	if k == "" {
		return nil
	}
	if k == "service.name" {
		if s := strings.TrimSpace(val); s != "" {
			*svc = s
		}
		return nil
	}
	if k == "host.name" {
		if h := strings.TrimSpace(val); h != "" {
			*host = h
		}
		return nil
	}
	if *attrs == nil {
		*attrs = make(map[string]string, 4)
	}
	(*attrs)[k] = val
	return nil
}

type exemplarTracker struct {
	traceID string
	spanID  string
	bestVal float64
	hasBest bool
}

func (t *exemplarTracker) observe(b []byte) error {
	var (
		traceBytes []byte
		spanBytes  []byte
		v          float64
	)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 2: // time_unix_nano
			if typ != protowire.Fixed64Type {
				return errInvalidOTLPWire
			}
			_, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
		case 3: // as_double
			if typ != protowire.Fixed64Type {
				return errInvalidOTLPWire
			}
			raw, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			v = math.Float64frombits(raw)
		case 6: // as_int (sfixed64)
			if typ != protowire.Fixed64Type {
				return errInvalidOTLPWire
			}
			raw, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			v = float64(int64(raw))
		case 4: // span_id
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			spanBytes = raw
		case 5: // trace_id
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			traceBytes = raw
		case 7: // filtered_attributes
			if typ != protowire.BytesType {
				return errInvalidOTLPWire
			}
			raw, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
			if _, _, err := parseKeyValueString(raw); err != nil {
				return err
			}
		default:
			m, err := skipUnknownProtoField(num, typ, b)
			if err != nil {
				return err
			}
			b = b[m:]
		}
	}
	tid := encodeOTLPID(traceBytes, 16)
	if tid == "" {
		return nil
	}
	sid := encodeOTLPID(spanBytes, 8)
	if !t.hasBest || v >= t.bestVal {
		t.traceID = tid
		t.spanID = sid
		t.bestVal = v
		t.hasBest = true
	}
	return nil
}
