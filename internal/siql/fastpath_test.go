package siql

import (
	"strings"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

func TestBuildVecAggPlanAndMergeVectorizedGroup(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	nowNS := now.UnixNano()

	// 1. Supported AND filters + string groupBy + bin + count/sum/avg/min/max/dc.
	ast, err := Parse(`logs | where ts >= now() - 15m and service == "waf" and severity != "DEBUG" and body contains "BLOCK" and host startswith "edge-" and trace_id endswith "ff" | stats count() as total, count(host) as host_cnt, sum(severity_num) as sev_sum, avg(severity_num) as sev_avg, min(host) as min_h, max(host) as max_h, dc(country) as countries by service, country, bin(ts, 1m)`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	plan, err := BuildPlan(ast, model.QueryRequest{}, now)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}

	var streamStages []Stage
	var statsSt StatsStage
	for _, st := range ast.Stages {
		switch s := st.(type) {
		case WhereStage:
			streamStages = append(streamStages, s)
		case StatsStage:
			statsSt = s
		}
	}

	vp, ok := buildVecAggPlan(streamStages, statsSt, nowNS)
	if !ok {
		t.Fatalf("expected buildVecAggPlan to accept valid vectorized query")
	}
	if len(vp.extraFilters) != 5 {
		t.Fatalf("expected 5 extraFilters (ts bound pushed to ScanOpts.MinTS), got %d: %+v", len(vp.extraFilters), vp.extraFilters)
	}
	if vp.binDurNS != int64(time.Minute) {
		t.Fatalf("expected binDurNS=1m, got %d", vp.binDurNS)
	}
	if len(vp.groupBy) != 3 || vp.groupBy[0] != "service" || vp.groupBy[1] != "country" || vp.groupBy[2] != "@bin" {
		t.Fatalf("unexpected groupBy: %+v", vp.groupBy)
	}

	// Verify mergeVectorizedGroup across two segments, including absent attr (nil) vs empty string ("").
	agg := newStatsAggregator(statsSt, plan)
	defer agg.release()

	bin0 := (nowNS / int64(time.Minute)) * int64(time.Minute)
	if err := agg.mergeVectorizedGroup(
		[]string{"waf", "US", ""}, []bool{true, true, true}, bin0,
		2, []int64{0, 2, 2, 2, 0, 0, 0}, []float64{0, 0, 26, 26, 0, 0, 0},
		[]any{nil, nil, nil, nil, "edge-1", nil, nil},
		[]any{nil, nil, nil, nil, nil, "edge-3", nil},
		[][]string{nil, nil, nil, nil, nil, nil, {"US", "CA"}},
	); err != nil {
		t.Fatalf("mergeVectorizedGroup 1: %v", err)
	}
	if err := agg.mergeVectorizedGroup(
		[]string{"waf", "US", ""}, []bool{true, true, true}, bin0,
		1, []int64{0, 1, 1, 1, 0, 0, 0}, []float64{0, 0, 13, 13, 0, 0, 0},
		[]any{nil, nil, nil, nil, "edge-0", nil, nil},
		[]any{nil, nil, nil, nil, nil, "edge-9", nil},
		[][]string{nil, nil, nil, nil, nil, nil, {"US", "DE"}},
	); err != nil {
		t.Fatalf("mergeVectorizedGroup 2: %v", err)
	}
	// Group with absent country (groupPresent[1]=false -> nil) vs empty country (groupPresent[1]=true, "").
	if err := agg.mergeVectorizedGroup(
		[]string{"waf", "", ""}, []bool{true, false, true}, bin0,
		1, []int64{0, 1, 1, 1, 0, 0, 0}, []float64{0, 0, 9, 9, 0, 0, 0},
		[]any{nil, nil, nil, nil, "edge-2", nil, nil},
		[]any{nil, nil, nil, nil, nil, "edge-2", nil},
		[][]string{nil, nil, nil, nil, nil, nil, {}},
	); err != nil {
		t.Fatalf("mergeVectorizedGroup absent attr: %v", err)
	}
	if err := agg.mergeVectorizedGroup(
		[]string{"waf", "", ""}, []bool{true, true, true}, bin0,
		1, []int64{0, 1, 1, 1, 0, 0, 0}, []float64{0, 0, 5, 5, 0, 0, 0},
		[]any{nil, nil, nil, nil, "edge-4", nil, nil},
		[]any{nil, nil, nil, nil, nil, "edge-4", nil},
		[][]string{nil, nil, nil, nil, nil, nil, {""}},
	); err != nil {
		t.Fatalf("mergeVectorizedGroup empty attr: %v", err)
	}

	rows, _ := agg.finalize()
	if len(rows) != 3 {
		t.Fatalf("expected 3 distinct groups (US, empty string, nil), got %d", len(rows))
	}
	// Find US group and verify merged metrics.
	var foundUS, foundNil, foundEmpty bool
	for _, r := range rows {
		m := r.toMap()
		switch m["country"] {
		case "US":
			foundUS = true
			if m["total"] != int64(3) || m["host_cnt"] != int64(3) || m["sev_sum"] != float64(39) || m["sev_avg"] != float64(13) || m["min_h"] != "edge-0" || m["max_h"] != "edge-9" || m["countries"] != int64(3) {
				t.Fatalf("unexpected US merged row: %+v", m)
			}
		case nil:
			foundNil = true
			if m["total"] != int64(1) {
				t.Fatalf("unexpected nil country row: %+v", m)
			}
		case "":
			foundEmpty = true
			if m["total"] != int64(1) {
				t.Fatalf("unexpected empty country row: %+v", m)
			}
		}
	}
	if !foundUS || !foundNil || !foundEmpty {
		t.Fatalf("missing expected group variants: US=%v nil=%v empty=%v", foundUS, foundNil, foundEmpty)
	}

	// 2. Unsupported queries must return ok=false so execution falls back safely.
	unsupported := []string{
		`logs | where service == "a" or service == "b" | stats count() by service`,
		`logs | where service in ("a", "b") | stats count() by service`,
		`logs | where body matches "^err" | stats count() by service`,
		`logs | where not (service == "a") | stats count() by service`,
		`logs | where severity_num >= 13 | stats count() by service`,
		`logs | search "err" | stats count() by service`,
		`logs | stats p95(severity_num) by service`,
		`logs | stats rate(severity_num) by service`,
		`logs | stats count() by severity_num`,
	}
	for _, q := range unsupported {
		uAST, err := Parse(q)
		if err != nil {
			t.Fatalf("Parse(%q): %v", q, err)
		}
		var uStream []Stage
		var uStats StatsStage
		for _, st := range uAST.Stages {
			switch s := st.(type) {
			case WhereStage, SearchStage, ParseStage, JSONStage:
				uStream = append(uStream, s)
			case StatsStage:
				uStats = s
			}
		}
		if _, ok := buildVecAggPlan(uStream, uStats, nowNS); ok {
			t.Fatalf("expected buildVecAggPlan=false for %q", q)
		}
	}
}

func TestContainsCaseInsensitive(t *testing.T) {
	cases := []struct {
		hay    string
		needle string
		want   bool
	}{
		{"Hello World", "world", true},
		{"Hello World", "WORLD", true},
		{"Hello World", "", true},
		{"abc", "abcd", false},
		{"ACTION=BLOCK country=US", "block", true},
		{"Über-Service", "über", true},
		{"Über-Service", "MISS", false},
	}
	for _, tc := range cases {
		got := containsCaseInsensitive(tc.hay, tc.needle)
		want := strings.Contains(strings.ToLower(tc.hay), strings.ToLower(tc.needle))
		if got != tc.want || got != want {
			t.Fatalf("containsCaseInsensitive(%q, %q) = %v, want %v", tc.hay, tc.needle, got, tc.want)
		}
	}
}

func TestHotRingDetachAndInterfaceSignatures(t *testing.T) {
	// Compile-time assertions for local optional interface signatures matching *hotring.Ring.Visit*.
	type checkLog interface {
		VisitLogs(string, int64, int64, uint64, func(*model.LogRecord) bool)
	}
	type checkSpan interface {
		VisitSpans(string, int64, int64, uint64, func(*model.SpanRecord) bool)
	}
	type checkMetric interface {
		VisitMetrics(string, int64, int64, uint64, func(*model.MetricPoint) bool)
	}
	var _ checkLog = (logRingVisitor)(nil)
	var _ checkSpan = (spanRingVisitor)(nil)
	var _ checkMetric = (metricRingVisitor)(nil)

	origAttrs := map[string]string{"country": "US"}
	r := evalRow{
		kind:  rowKindLog,
		log:   model.LogRecord{TenantID: "t1", Seq: 1, Attrs: origAttrs},
		attrs: origAttrs,
	}
	kept := r.cloneForKeep()
	kept.detachHotBorrowed()
	origAttrs["country"] = "DE"
	if kept.attrs["country"] != "US" || kept.log.Attrs["country"] != "US" {
		t.Fatalf("expected detachHotBorrowed to isolate cloned Attrs, got %+v", kept.attrs)
	}
}
