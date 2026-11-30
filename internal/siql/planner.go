package siql

import (
	"math"
	"sort"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
)

// Plan holds segment-pruning predicates and scan bounds derived from a QueryAST and QueryRequest.
type Plan struct {
	ReqMinTS   int64
	ReqMaxTS   int64
	MinTS      int64
	MaxTS      int64
	ScanOpts   storage.ScanOptions
	Impossible bool
}

// BuildPlan extracts time bounds, indexed Bloom equalities, and search tokens from ast and req.
func BuildPlan(ast *QueryAST, req model.QueryRequest, now time.Time) (*Plan, error) {
	nowNS := now.UnixNano()
	reqMinTS := req.StartNS
	if reqMinTS < 0 {
		reqMinTS = 0
	}
	reqMaxTS := req.EndNS
	if reqMaxTS <= 0 {
		reqMaxTS = math.MaxInt64
	}

	minTS := reqMinTS
	maxTS := reqMaxTS
	impossible := reqMaxTS < reqMinTS

	bloomEquals := make(map[string][]string)
	tokenSet := make(map[string]struct{})
	taintedFields := make(map[string]bool)
	taintedAll := false

	for _, st := range ast.Stages {
		switch s := st.(type) {
		case WhereStage:
			if taintedAll {
				continue
			}
			tr := extractTimeRange(s.Expr, nowNS)
			if tr.impossible {
				impossible = true
			}
			if tr.hasMin && tr.minTS > minTS {
				minTS = tr.minTS
			}
			if tr.hasMax && tr.maxTS < maxTS {
				maxTS = tr.maxTS
			}

			be, beImpossible := extractBloomEquals(s.Expr, taintedFields)
			if beImpossible {
				impossible = true
			}
			for field, vals := range be {
				if existing, ok := bloomEquals[field]; ok {
					inter := intersectStrings(existing, vals)
					if len(inter) == 0 {
						impossible = true
					}
					bloomEquals[field] = inter
				} else {
					bloomEquals[field] = vals
				}
			}
		case SearchStage:
			if taintedAll {
				continue
			}
			for _, term := range extractAndSearchTerms(s.Expr) {
				for _, tok := range storage.Tokenize(term) {
					tokenSet[tok] = struct{}{}
				}
			}
		case ParseStage:
			for _, f := range s.Fields {
				taintedFields[strings.ToLower(f)] = true
			}
		case JSONStage:
			taintedAll = true
		case StatsStage:
			taintedAll = true
		}
	}

	if maxTS < minTS {
		impossible = true
	}

	var searchTokens []string
	if len(tokenSet) > 0 {
		searchTokens = make([]string, 0, len(tokenSet))
		for tok := range tokenSet {
			searchTokens = append(searchTokens, tok)
		}
		sort.Strings(searchTokens)
	}

	skipAttrs, projFields := deriveProjectionHints(ast)

	return &Plan{
		ReqMinTS: reqMinTS,
		ReqMaxTS: reqMaxTS,
		MinTS:    minTS,
		MaxTS:    maxTS,
		ScanOpts: storage.ScanOptions{
			MinTS:           minTS,
			MaxTS:           maxTS,
			BloomEquals:     bloomEquals,
			SearchTokens:    searchTokens,
			SkipAttrs:       skipAttrs,
			ProjectedFields: projFields,
		},
		Impossible: impossible,
	}, nil
}

func deriveProjectionHints(ast *QueryAST) (skipAttrs bool, projected []string) {
	if ast == nil || (ast.Source != model.SignalLogs && ast.Source != model.SignalSpans) {
		return false, nil
	}
	// Find whether a StatsStage or FieldsStage bounds the needed columns without intervening search/parse/json.
	hasBoundedProjection := false
	refs := make(map[string]struct{})
	for _, st := range ast.Stages {
		switch s := st.(type) {
		case SearchStage, ParseStage, JSONStage:
			return false, nil
		case WhereStage:
			collectExprFields(s.Expr, refs)
		case StatsStage:
			hasBoundedProjection = true
			for _, gb := range s.GroupBy {
				if gb.IsBin {
					refs["timestamp"] = struct{}{}
				} else if gb.Field != "" {
					refs[strings.ToLower(gb.Field)] = struct{}{}
				}
			}
			for _, agg := range s.Aggs {
				if agg.Field != "" {
					refs[strings.ToLower(agg.Field)] = struct{}{}
				}
				if agg.Func == "rate" {
					refs["timestamp"] = struct{}{}
				}
			}
			// Stages after stats operate on aggregated output, not raw Parquet columns.
			goto checkRefs
		case FieldsStage:
			hasBoundedProjection = true
			for _, f := range s.Fields {
				if f != "" {
					refs[strings.ToLower(f)] = struct{}{}
				}
			}
		case SortStage:
			for _, k := range s.Keys {
				if k.Field != "" {
					refs[strings.ToLower(k.Field)] = struct{}{}
				}
			}
		}
	}
checkRefs:
	if !hasBoundedProjection {
		return false, nil
	}
	out := make([]string, 0, len(refs))
	for f := range refs {
		if strings.HasPrefix(f, "attrs") {
			return false, nil
		}
		if ast.Source == model.SignalLogs {
			switch f {
			case "tenant_id", "seq", "timestamp", "ts", "ingest_ts", "trace_id", "span_id",
				"severity", "severity_num", "service", "host", "body":
				out = append(out, f)
			default:
				return false, nil
			}
		} else {
			switch f {
			case "tenant_id", "seq", "timestamp", "ts", "end_timestamp", "duration_ns",
				"trace_id", "span_id", "parent_span_id", "service", "operation", "kind", "status_code", "host":
				out = append(out, f)
			default:
				return false, nil
			}
		}
	}
	if len(out) == 0 {
		return true, []string{"seq"}
	}
	sort.Strings(out)
	return true, out
}

func collectExprFields(expr Expr, refs map[string]struct{}) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case BinaryLogicExpr:
		collectExprFields(e.Left, refs)
		collectExprFields(e.Right, refs)
	case NotExpr:
		collectExprFields(e.Expr, refs)
	case CompareExpr:
		collectExprFields(e.Left, refs)
		collectExprFields(e.Right, refs)
	case InExpr:
		collectExprFields(e.Left, refs)
		for _, v := range e.Values {
			collectExprFields(v, refs)
		}
	case CIDRExpr:
		collectExprFields(e.Field, refs)
	case UnaryMinusExpr:
		collectExprFields(e.Expr, refs)
	case ArithExpr:
		collectExprFields(e.Left, refs)
		collectExprFields(e.Right, refs)
	case FieldExpr:
		if e.Path != "" {
			refs[strings.ToLower(e.Path)] = struct{}{}
		}
	}
}

type timeRange struct {
	hasMin     bool
	minTS      int64
	hasMax     bool
	maxTS      int64
	impossible bool
}

func extractTimeRange(expr Expr, nowNS int64) timeRange {
	switch e := expr.(type) {
	case BinaryLogicExpr:
		l := extractTimeRange(e.Left, nowNS)
		r := extractTimeRange(e.Right, nowNS)
		if e.Op == "and" {
			out := timeRange{impossible: l.impossible || r.impossible}
			if l.hasMin && r.hasMin {
				out.hasMin = true
				out.minTS = maxInt64(l.minTS, r.minTS)
			} else if l.hasMin {
				out.hasMin = true
				out.minTS = l.minTS
			} else if r.hasMin {
				out.hasMin = true
				out.minTS = r.minTS
			}
			if l.hasMax && r.hasMax {
				out.hasMax = true
				out.maxTS = minInt64(l.maxTS, r.maxTS)
			} else if l.hasMax {
				out.hasMax = true
				out.maxTS = l.maxTS
			} else if r.hasMax {
				out.hasMax = true
				out.maxTS = r.maxTS
			}
			if out.hasMin && out.hasMax && out.maxTS < out.minTS {
				out.impossible = true
			}
			return out
		}
		// OR: only keep bounds if both branches bound the same side; take conservative union.
		if l.impossible && r.impossible {
			return timeRange{impossible: true}
		}
		if l.impossible {
			return r
		}
		if r.impossible {
			return l
		}
		var out timeRange
		if l.hasMin && r.hasMin {
			out.hasMin = true
			out.minTS = minInt64(l.minTS, r.minTS)
		}
		if l.hasMax && r.hasMax {
			out.hasMax = true
			out.maxTS = maxInt64(l.maxTS, r.maxTS)
		}
		return out

	case CompareExpr:
		if isTimestampField(e.Left) {
			if ts, ok := evalConstInt64(e.Right, nowNS); ok {
				return boundFromCmp(e.Op, ts)
			}
		}
		if isTimestampField(e.Right) {
			if ts, ok := evalConstInt64(e.Left, nowNS); ok {
				return boundFromCmp(flipCmpOp(e.Op), ts)
			}
		}
	}
	return timeRange{}
}

func isTimestampField(e Expr) bool {
	fe, ok := e.(FieldExpr)
	if !ok {
		return false
	}
	low := strings.ToLower(fe.Path)
	return low == "ts" || low == "timestamp"
}

func flipCmpOp(op string) string {
	switch op {
	case "<":
		return ">"
	case "<=":
		return ">="
	case ">":
		return "<"
	case ">=":
		return "<="
	default:
		return op
	}
}

func boundFromCmp(op string, ts int64) timeRange {
	switch op {
	case "==":
		return timeRange{hasMin: true, minTS: ts, hasMax: true, maxTS: ts}
	case ">=":
		return timeRange{hasMin: true, minTS: ts}
	case ">":
		if ts == math.MaxInt64 {
			return timeRange{impossible: true}
		}
		return timeRange{hasMin: true, minTS: ts + 1}
	case "<=":
		return timeRange{hasMax: true, maxTS: ts}
	case "<":
		if ts == math.MinInt64 {
			return timeRange{impossible: true}
		}
		return timeRange{hasMax: true, maxTS: ts - 1}
	default:
		return timeRange{}
	}
}

func evalConstInt64(expr Expr, nowNS int64) (int64, bool) {
	switch e := expr.(type) {
	case NowExpr:
		return nowNS, true
	case LiteralExpr:
		return toInt64(e.Value)
	case UnaryMinusExpr:
		v, ok := evalConstInt64(e.Expr, nowNS)
		if !ok {
			return 0, false
		}
		return -v, true
	case ArithExpr:
		l, lok := evalConstInt64(e.Left, nowNS)
		r, rok := evalConstInt64(e.Right, nowNS)
		if !lok || !rok {
			return 0, false
		}
		if e.Op == "+" {
			return l + r, true
		}
		return l - r, true
	default:
		return 0, false
	}
}

func extractBloomEquals(expr Expr, tainted map[string]bool) (map[string][]string, bool) {
	switch e := expr.(type) {
	case BinaryLogicExpr:
		if e.Op == "and" {
			lMap, lImp := extractBloomEquals(e.Left, tainted)
			rMap, rImp := extractBloomEquals(e.Right, tainted)
			if lImp || rImp {
				return nil, true
			}
			out := make(map[string][]string, len(lMap)+len(rMap))
			for k, v := range lMap {
				out[k] = v
			}
			for k, v := range rMap {
				if prev, ok := out[k]; ok {
					inter := intersectStrings(prev, v)
					if len(inter) == 0 {
						return nil, true
					}
					out[k] = inter
				} else {
					out[k] = v
				}
			}
			return out, false
		}
		// OR: if both sides constrain the exact same Bloom field, union their value sets.
		lMap, lImp := extractBloomEquals(e.Left, tainted)
		rMap, rImp := extractBloomEquals(e.Right, tainted)
		if lImp && rImp {
			return nil, true
		}
		if lImp {
			return rMap, false
		}
		if rImp {
			return lMap, false
		}
		out := make(map[string][]string)
		for k, lv := range lMap {
			if rv, ok := rMap[k]; ok {
				out[k] = unionStrings(lv, rv)
			}
		}
		return out, false

	case CompareExpr:
		if e.Op != "==" {
			return nil, false
		}
		if bf, ok := bloomFieldFromExpr(e.Left, tainted); ok {
			if lit, ok := e.Right.(LiteralExpr); ok {
				if s, ok := lit.Value.(string); ok && s != "" {
					return map[string][]string{bf: {s}}, false
				}
			}
		}
		if bf, ok := bloomFieldFromExpr(e.Right, tainted); ok {
			if lit, ok := e.Left.(LiteralExpr); ok {
				if s, ok := lit.Value.(string); ok && s != "" {
					return map[string][]string{bf: {s}}, false
				}
			}
		}

	case InExpr:
		if e.Negate {
			return nil, false
		}
		bf, ok := bloomFieldFromExpr(e.Left, tainted)
		if !ok {
			return nil, false
		}
		var vals []string
		for _, ve := range e.Values {
			lit, ok := ve.(LiteralExpr)
			if !ok {
				return nil, false
			}
			s, ok := lit.Value.(string)
			if !ok || s == "" {
				return nil, false
			}
			vals = append(vals, s)
		}
		if len(vals) > 0 {
			return map[string][]string{bf: dedupStrings(vals)}, false
		}
	}
	return nil, false
}

func bloomFieldFromExpr(expr Expr, tainted map[string]bool) (string, bool) {
	fe, ok := expr.(FieldExpr)
	if !ok {
		return "", false
	}
	low := strings.ToLower(strings.TrimSpace(fe.Path))
	if tainted[low] {
		return "", false
	}
	trimmed := strings.TrimPrefix(low, "attrs.")
	if tainted[trimmed] {
		return "", false
	}
	switch trimmed {
	case "trace_id", "traceid":
		return "trace_id", true
	case "span_id", "spanid":
		return "span_id", true
	case "service", "service.name":
		return "service", true
	case "host", "host.name":
		return "host", true
	case "user", "user.name", "suser", "duser", "username":
		return "user", true
	case "src_ip", "src", "source.ip", "client.address":
		return "src_ip", true
	default:
		return "", false
	}
}

func extractAndSearchTerms(expr SearchExpr) []string {
	switch e := expr.(type) {
	case SearchTermExpr:
		if strings.TrimSpace(e.Term) == "" {
			return nil
		}
		return []string{e.Term}
	case SearchLogicExpr:
		if e.Op == "and" {
			var out []string
			out = append(out, extractAndSearchTerms(e.Left)...)
			out = append(out, extractAndSearchTerms(e.Right)...)
			return out
		}
		return nil
	default:
		return nil
	}
}

func intersectStrings(a, b []string) []string {
	setB := make(map[string]struct{}, len(b))
	for _, v := range b {
		setB[v] = struct{}{}
	}
	var out []string
	seen := make(map[string]struct{})
	for _, v := range a {
		if _, ok := setB[v]; ok {
			if _, dup := seen[v]; !dup {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
	}
	return out
}

func unionStrings(a, b []string) []string {
	return dedupStrings(append(append([]string(nil), a...), b...))
}

func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
