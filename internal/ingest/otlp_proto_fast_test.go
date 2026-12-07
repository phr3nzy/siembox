package ingest_test

import (
	"fmt"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/ingest"
	"github.com/phr3nzy/siembox/internal/model"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func fullAnyValueCatalog() []*commonpb.KeyValue {
	return []*commonpb.KeyValue{
		{Key: "str", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "hello-world"}}},
		{Key: "bool_t", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_BoolValue{BoolValue: true}}},
		{Key: "bool_f", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_BoolValue{BoolValue: false}}},
		{Key: "int_neg", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: -42999111222}}},
		{Key: "dbl", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: 3.14159265}}},
		{Key: "bytes", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_BytesValue{BytesValue: []byte{0xde, 0xad, 0xbe, 0xef}}}},
		{Key: "empty_any", Value: &commonpb.AnyValue{}},
		{Key: "empty_arr", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{ArrayValue: &commonpb.ArrayValue{}}}},
		{Key: "empty_kv", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{}}}},
		{
			Key: "nested_arr",
			Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{ArrayValue: &commonpb.ArrayValue{
				Values: []*commonpb.AnyValue{
					{Value: &commonpb.AnyValue_StringValue{StringValue: "a"}},
					{Value: &commonpb.AnyValue_IntValue{IntValue: 7}},
					{Value: &commonpb.AnyValue_BoolValue{BoolValue: true}},
					{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: 2.5}},
					{Value: &commonpb.AnyValue_BytesValue{BytesValue: []byte{0x01, 0x02}}},
					{Value: &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{
						Values: []*commonpb.KeyValue{
							{Key: "z", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "last"}}},
							{Key: "a", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{ArrayValue: &commonpb.ArrayValue{
								Values: []*commonpb.AnyValue{
									{Value: &commonpb.AnyValue_IntValue{IntValue: 99}},
								},
							}}}},
						},
					}}},
				},
			}}},
		},
		{
			Key: "nested_kv",
			Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{
				Values: []*commonpb.KeyValue{
					{Key: "k1", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "v1"}}},
					{Key: "k2", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{
						Values: []*commonpb.KeyValue{
							{Key: "inner", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_BoolValue{BoolValue: false}}},
						},
					}}}},
				},
			}}},
		},
	}
}

func TestOTLPProtoFastLogsEquivalence(t *testing.T) {
	now := time.Unix(1_700_000_000, 123456789).UTC()
	req := &collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{
			{
				Resource: &resourcepb.Resource{
					Attributes: []*commonpb.KeyValue{
						kvStr("service.name", "res-svc"),
						kvStr("host.name", "res-host"),
						kvStr("env", "prod"),
					},
				},
				ScopeLogs: []*logspb.ScopeLogs{
					{
						Scope: &commonpb.InstrumentationScope{
							Name:    "my.logger",
							Version: "2.1.0",
							Attributes: []*commonpb.KeyValue{
								kvStr("scope.attr", "sval"),
								kvStr("service.name", "scope-svc"),
							},
						},
						LogRecords: []*logspb.LogRecord{
							{
								TimeUnixNano:   1_700_000_001_000_000_000,
								SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_WARN,
								SeverityText:   "WARNING",
								TraceId:        []byte{0x1, 0x2, 0x3, 0x4}, // short padded
								SpanId:         []byte{0xaa, 0xbb},
								Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: `{"msg":"structured","http.status_code":200,"custom":"x"}`}},
								Attributes:     append(fullAnyValueCatalog(), kvStr("host.name", "rec-host")),
							},
							{
								ObservedTimeUnixNano: 1_700_000_002_000_000_000,
								SeverityNumber:       logspb.SeverityNumber_SEVERITY_NUMBER_ERROR,
								TraceId:              make([]byte, 16), // all zeroes -> fallback to attr
								SpanId:               make([]byte, 8),
								Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{
									Values: []*commonpb.KeyValue{kvStr("event", "fail")},
								}}},
								Attributes: []*commonpb.KeyValue{
									kvStr("trace_id", "abcdef0123456789abcdef0123456789"),
									kvStr("spanId", "0123456789abcdef"),
									kvStr("service.name", ""), // empty must not clobber scope-svc
								},
							},
							{
								// zero timestamps -> fallback to now
								SeverityText: "40",
								Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: 12345}},
							},
						},
					},
				},
			},
		},
	}

	raw, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}

	var stdReq collogspb.ExportLogsServiceRequest
	if err := proto.Unmarshal(raw, &stdReq); err != nil {
		t.Fatalf("proto.Unmarshal: %v", err)
	}
	want := ingest.ConvertOTLPLogs("ten-eq", &stdReq, now)
	got, err := ingest.DecodeOTLPLogsProto("ten-eq", raw, now)
	if err != nil {
		t.Fatalf("DecodeOTLPLogsProto: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("logs mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}

func TestOTLPProtoFastTracesEquivalence(t *testing.T) {
	now := time.Unix(1_700_000_000, 999).UTC()
	req := &coltracepb.ExportTraceServiceRequest{
		ResourceSpans: []*tracepb.ResourceSpans{
			{
				Resource: &resourcepb.Resource{
					Attributes: []*commonpb.KeyValue{
						kvStr("service.name", "trace-svc"),
						kvStr("host.name", "trace-host"),
						kvStr("cloud.region", "us-east-1"),
					},
				},
				ScopeSpans: []*tracepb.ScopeSpans{
					{
						Scope: &commonpb.InstrumentationScope{
							Name:       "tracer",
							Version:    "0.9.0",
							Attributes: []*commonpb.KeyValue{kvStr("otel.scope.name", "overridden-scope")},
						},
						Spans: []*tracepb.Span{
							{
								TraceId:           mustHexBytes(t, "4bf92f3577b34da6a3ce929d0e0e4736"),
								SpanId:            mustHexBytes(t, "00f067aa0ba902b7"),
								ParentSpanId:      mustHexBytes(t, "1111222233334444"),
								Name:              "POST /checkout",
								Kind:              tracepb.Span_SPAN_KIND_SERVER,
								StartTimeUnixNano: 1_700_000_000_000_000_000,
								EndTimeUnixNano:   1_700_000_000_050_000_000,
								Attributes:        fullAnyValueCatalog(),
								Events: []*tracepb.Span_Event{
									{
										TimeUnixNano: 1_700_000_000_010_000_000,
										Name:         "db.query",
										Attributes:   []*commonpb.KeyValue{kvStr("db.system", "postgres"), kvInt("rows", 42)},
									},
									{
										TimeUnixNano: 0, // fallback to startNS
										Name:         "zero-ts-ev",
									},
								},
								Links: []*tracepb.Span_Link{
									{
										TraceId:    mustHexBytes(t, "4bf92f3577b34da6a3ce929d0e0e4736"),
										SpanId:     mustHexBytes(t, "00f067aa0ba902b7"),
										TraceState: "rojo=00f067aa0ba902b7",
										Attributes: []*commonpb.KeyValue{kvStr("link.kind", "parent")},
									},
								},
								Status: &tracepb.Status{
									Code:    tracepb.Status_STATUS_CODE_ERROR,
									Message: "boom",
								},
							},
							{
								TraceId: []byte{0x01},
								SpanId:  []byte{0x02},
								Name:    "   ", // becomes "unknown"
								Kind:    tracepb.Span_SPAN_KIND_CLIENT,
							},
						},
					},
				},
			},
		},
	}

	raw, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}
	var stdReq coltracepb.ExportTraceServiceRequest
	if err := proto.Unmarshal(raw, &stdReq); err != nil {
		t.Fatalf("proto.Unmarshal: %v", err)
	}
	want := ingest.ConvertOTLPTraces("ten-tr", &stdReq, now)
	got, err := ingest.DecodeOTLPTracesProto("ten-tr", raw, now)
	if err != nil {
		t.Fatalf("DecodeOTLPTracesProto: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("traces mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}

func TestOTLPProtoFastMetricsEquivalence(t *testing.T) {
	now := time.Unix(1_700_000_000, 555).UTC()
	sumVal := 125.5
	req := &colmetricspb.ExportMetricsServiceRequest{
		ResourceMetrics: []*metricspb.ResourceMetrics{
			{
				Resource: &resourcepb.Resource{
					Attributes: []*commonpb.KeyValue{
						kvStr("service.name", "metrics-svc"),
						kvStr("host.name", "m-host"),
					},
				},
				ScopeMetrics: []*metricspb.ScopeMetrics{
					{
						Scope: &commonpb.InstrumentationScope{Name: "meter", Version: "1.1"},
						Metrics: []*metricspb.Metric{
							{
								Name: "cpu.util",
								Data: &metricspb.Metric_Gauge{
									Gauge: &metricspb.Gauge{
										DataPoints: []*metricspb.NumberDataPoint{
											{
												TimeUnixNano: 1_700_000_001_000_000_000,
												Value:        &metricspb.NumberDataPoint_AsDouble{AsDouble: 0.875},
												Attributes:   fullAnyValueCatalog(),
												Exemplars: []*metricspb.Exemplar{
													{
														TraceId: mustHexBytes(t, "11111111111111111111111111111111"),
														SpanId:  mustHexBytes(t, "1111111111111111"),
														Value:   &metricspb.Exemplar_AsInt{AsInt: 10},
													},
													{
														TraceId: mustHexBytes(t, "22222222222222222222222222222222"),
														SpanId:  mustHexBytes(t, "2222222222222222"),
														Value:   &metricspb.Exemplar_AsDouble{AsDouble: 25.5},
													},
												},
											},
										},
									},
								},
							},
							{
								Name: "req.count",
								Data: &metricspb.Metric_Sum{
									Sum: &metricspb.Sum{
										IsMonotonic:            true,
										AggregationTemporality: metricspb.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE,
										DataPoints: []*metricspb.NumberDataPoint{
											{
												Value:      &metricspb.NumberDataPoint_AsInt{AsInt: 42},
												Attributes: []*commonpb.KeyValue{kvStr("host.name", "override-host")},
											},
										},
									},
								},
							},
							{
								Name: "http.latency",
								Data: &metricspb.Metric_Histogram{
									Histogram: &metricspb.Histogram{
										DataPoints: []*metricspb.HistogramDataPoint{
											{
												TimeUnixNano:   1_700_000_002_000_000_000,
												Count:          4,
												Sum:            &sumVal,
												ExplicitBounds: []float64{10, 50, 100},
												BucketCounts:   []uint64{1, 2, 0, 1},
												Attributes:     []*commonpb.KeyValue{kvStr("route", "/api")},
												Exemplars: []*metricspb.Exemplar{
													{
														TraceId: make([]byte, 16), // ignored all-zero
														Value:   &metricspb.Exemplar_AsDouble{AsDouble: 999},
													},
													{
														TraceId: mustHexBytes(t, "33333333333333333333333333333333"),
														SpanId:  mustHexBytes(t, "3333333333333333"),
														Value:   &metricspb.Exemplar_AsInt{AsInt: 77},
													},
												},
											},
										},
									},
								},
							},
							{
								Name: "legacy.summary",
								Data: &metricspb.Metric_Summary{
									Summary: &metricspb.Summary{
										DataPoints: []*metricspb.SummaryDataPoint{
											{
												Count: 5,
												Sum:   100.0,
												QuantileValues: []*metricspb.SummaryDataPoint_ValueAtQuantile{
													{Quantile: 0.99, Value: 45.0},
												},
											},
										},
									},
								},
							},
							{
								Name: "   ", // skipped
								Data: &metricspb.Metric_Gauge{
									Gauge: &metricspb.Gauge{DataPoints: []*metricspb.NumberDataPoint{{Value: &metricspb.NumberDataPoint_AsInt{AsInt: 1}}}},
								},
							},
						},
					},
				},
			},
		},
	}

	raw, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}
	var stdReq colmetricspb.ExportMetricsServiceRequest
	if err := proto.Unmarshal(raw, &stdReq); err != nil {
		t.Fatalf("proto.Unmarshal: %v", err)
	}
	want := ingest.ConvertOTLPMetrics("ten-met", &stdReq, now)
	got, err := ingest.DecodeOTLPMetricsProto("ten-met", raw, now)
	if err != nil {
		t.Fatalf("DecodeOTLPMetricsProto: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("metrics mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}

func TestOTLPProtoFastUnpackedHistogramAndMalformedInputs(t *testing.T) {
	now := time.Now().UTC()

	// Unpacked fixed64 bucket_counts (field 6) & explicit_bounds (field 7) on HistogramDataPoint
	var dpBytes []byte
	dpBytes = protowire.AppendTag(dpBytes, 4, protowire.Fixed64Type) // count
	dpBytes = protowire.AppendFixed64(dpBytes, 2)
	dpBytes = protowire.AppendTag(dpBytes, 5, protowire.Fixed64Type) // sum
	dpBytes = protowire.AppendFixed64(dpBytes, math.Float64bits(30.0))
	dpBytes = protowire.AppendTag(dpBytes, 6, protowire.Fixed64Type) // unpacked bucket_count
	dpBytes = protowire.AppendFixed64(dpBytes, 1)
	dpBytes = protowire.AppendTag(dpBytes, 6, protowire.Fixed64Type) // unpacked bucket_count
	dpBytes = protowire.AppendFixed64(dpBytes, 1)
	dpBytes = protowire.AppendTag(dpBytes, 7, protowire.Fixed64Type) // unpacked explicit_bound
	dpBytes = protowire.AppendFixed64(dpBytes, math.Float64bits(15.0))

	var histBytes []byte
	histBytes = protowire.AppendTag(histBytes, 1, protowire.BytesType)
	histBytes = protowire.AppendBytes(histBytes, dpBytes)

	var metricBytes []byte
	metricBytes = protowire.AppendTag(metricBytes, 1, protowire.BytesType)
	metricBytes = protowire.AppendString(metricBytes, "unpacked.hist")
	metricBytes = protowire.AppendTag(metricBytes, 9, protowire.BytesType)
	metricBytes = protowire.AppendBytes(metricBytes, histBytes)

	var smBytes []byte
	smBytes = protowire.AppendTag(smBytes, 2, protowire.BytesType)
	smBytes = protowire.AppendBytes(smBytes, metricBytes)

	var rmBytes []byte
	rmBytes = protowire.AppendTag(rmBytes, 2, protowire.BytesType)
	rmBytes = protowire.AppendBytes(rmBytes, smBytes)

	var reqBytes []byte
	reqBytes = protowire.AppendTag(reqBytes, 1, protowire.BytesType)
	reqBytes = protowire.AppendBytes(reqBytes, rmBytes)

	var stdReq colmetricspb.ExportMetricsServiceRequest
	if err := proto.Unmarshal(reqBytes, &stdReq); err != nil {
		t.Fatalf("proto.Unmarshal unpacked hist: %v", err)
	}
	want := ingest.ConvertOTLPMetrics("ten", &stdReq, now)
	got, err := ingest.DecodeOTLPMetricsProto("ten", reqBytes, now)
	if err != nil {
		t.Fatalf("DecodeOTLPMetricsProto unpacked hist: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unpacked hist mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}

	// Malformed & truncated payloads must error on all 3 decoders.
	validLogsRaw, _ := proto.Marshal(&collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{{
			ScopeLogs: []*logspb.ScopeLogs{{
				LogRecords: []*logspb.LogRecord{{SeverityText: "INFO", Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "hello"}}}},
			}},
		}},
	})
	for cut := 1; cut < len(validLogsRaw); cut++ {
		// Note: cutting exactly at a field boundary can still be a valid shorter proto;
		// cutting inside a length-delimited or varint field must fail identically to proto.Unmarshal.
		var std collogspb.ExportLogsServiceRequest
		stdErr := proto.Unmarshal(validLogsRaw[:cut], &std)
		_, fastErr := ingest.DecodeOTLPLogsProto("ten", validLogsRaw[:cut], now)
		if (stdErr != nil) != (fastErr != nil) {
			t.Fatalf("cut=%d error mismatch: stdErr=%v fastErr=%v", cut, stdErr, fastErr)
		}
	}

	// Wrong wire type & invalid UTF-8
	badWire := protowire.AppendTag(nil, 1, protowire.VarintType) // ResourceLogs expects BytesType
	badWire = protowire.AppendVarint(badWire, 123)
	if _, err := ingest.DecodeOTLPLogsProto("t", badWire, now); err == nil {
		t.Fatal("expected error for wrong wire type in logs")
	}
	if _, err := ingest.DecodeOTLPTracesProto("t", badWire, now); err == nil {
		t.Fatal("expected error for wrong wire type in traces")
	}
	if _, err := ingest.DecodeOTLPMetricsProto("t", badWire, now); err == nil {
		t.Fatal("expected error for wrong wire type in metrics")
	}

	// Invalid UTF-8 inside LogRecord.SeverityText (field 3)
	var badUTF8Rec []byte
	badUTF8Rec = protowire.AppendTag(badUTF8Rec, 3, protowire.BytesType)
	badUTF8Rec = protowire.AppendBytes(badUTF8Rec, []byte{0xff, 0xfe})
	var badUTF8SL []byte
	badUTF8SL = protowire.AppendTag(badUTF8SL, 2, protowire.BytesType)
	badUTF8SL = protowire.AppendBytes(badUTF8SL, badUTF8Rec)
	var badUTF8RL []byte
	badUTF8RL = protowire.AppendTag(badUTF8RL, 2, protowire.BytesType)
	badUTF8RL = protowire.AppendBytes(badUTF8RL, badUTF8SL)
	var badUTF8Req []byte
	badUTF8Req = protowire.AppendTag(badUTF8Req, 1, protowire.BytesType)
	badUTF8Req = protowire.AppendBytes(badUTF8Req, badUTF8RL)
	if _, err := ingest.DecodeOTLPLogsProto("t", badUTF8Req, now); err == nil {
		t.Fatal("expected invalid UTF-8 error")
	}
	// Truncated packed fixed64 in HistogramDataPoint
	var badPackDP []byte
	badPackDP = protowire.AppendTag(badPackDP, 6, protowire.BytesType)
	badPackDP = protowire.AppendBytes(badPackDP, []byte{1, 2, 3})
	var badPackH []byte
	badPackH = protowire.AppendTag(badPackH, 1, protowire.BytesType)
	badPackH = protowire.AppendBytes(badPackH, badPackDP)
	var badPackM []byte
	badPackM = protowire.AppendTag(badPackM, 1, protowire.BytesType)
	badPackM = protowire.AppendString(badPackM, "m")
	badPackM = protowire.AppendTag(badPackM, 9, protowire.BytesType)
	badPackM = protowire.AppendBytes(badPackM, badPackH)
	var badPackSM []byte
	badPackSM = protowire.AppendTag(badPackSM, 2, protowire.BytesType)
	badPackSM = protowire.AppendBytes(badPackSM, badPackM)
	var badPackRM []byte
	badPackRM = protowire.AppendTag(badPackRM, 2, protowire.BytesType)
	badPackRM = protowire.AppendBytes(badPackRM, badPackSM)
	var badPackReq []byte
	badPackReq = protowire.AppendTag(badPackReq, 1, protowire.BytesType)
	badPackReq = protowire.AppendBytes(badPackReq, badPackRM)
	if _, err := ingest.DecodeOTLPMetricsProto("t", badPackReq, now); err == nil {
		t.Fatal("expected error for truncated packed fixed64")
	}

	_ = model.LogRecord{}
}

func TestOTLPScopeBaseLargeAttrMaps(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()

	const resCount = 4120
	const scopeCount = 32
	resAttrs := make([]*commonpb.KeyValue, 0, resCount)
	for i := 0; i < resCount; i++ {
		resAttrs = append(resAttrs, &commonpb.KeyValue{
			Key:   fmt.Sprintf("res.k.%d", i),
			Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "v"}},
		})
	}
	scopeAttrs := make([]*commonpb.KeyValue, 0, scopeCount)
	for i := 0; i < scopeCount; i++ {
		scopeAttrs = append(scopeAttrs, &commonpb.KeyValue{
			Key:   fmt.Sprintf("scope.k.%d", i),
			Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "s"}},
		})
	}

	req := &collogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{
			{
				Resource: &resourcepb.Resource{Attributes: resAttrs},
				ScopeLogs: []*logspb.ScopeLogs{
					{
						Scope: &commonpb.InstrumentationScope{
							Name:       "svc.logger",
							Version:    "3.0.0",
							Attributes: scopeAttrs,
						},
						LogRecords: []*logspb.LogRecord{
							{
								TimeUnixNano: 1700000000123456789,
								Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "hello"}},
								Attributes: []*commonpb.KeyValue{
									{Key: "log.k", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "lv"}}},
								},
							},
						},
					},
				},
			},
			{
				ScopeLogs: []*logspb.ScopeLogs{
					{
						LogRecords: []*logspb.LogRecord{
							{
								TimeUnixNano: 1700000000123456789,
								Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "empty-scope"}},
							},
						},
					},
				},
			},
		},
	}
	raw, err := proto.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	recs, err := ingest.DecodeOTLPLogsProto("t", raw, now)
	if err != nil {
		t.Fatalf("DecodeOTLPLogsProto: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected 2 records, got %d", len(recs))
	}
	if len(recs[0].Attrs) != resCount+scopeCount+3 {
		t.Fatalf("expected %d merged attrs, got %d", resCount+scopeCount+3, len(recs[0].Attrs))
	}
	if recs[0].Attrs["res.k.4119"] != "v" || recs[0].Attrs["scope.k.31"] != "s" || recs[0].Attrs["log.k"] != "lv" {
		t.Fatalf("missing expected merged attributes")
	}
	if recs[0].Attrs["otel.scope.name"] != "svc.logger" || recs[0].Attrs["otel.scope.version"] != "3.0.0" {
		t.Fatalf("missing otel scope metadata attrs: %v", recs[0].Attrs)
	}
	if len(recs[1].Attrs) != 0 {
		t.Fatalf("expected empty attrs on second record, got %d", len(recs[1].Attrs))
	}
}
