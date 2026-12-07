package siql

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
)

// logSegmentAggregator is an optional interface implemented by storage engines that support
// vectorized dictionary-code log aggregation directly over Parquet row groups.
type logSegmentAggregator interface {
	TryAggregateLogSegment(
		ctx context.Context,
		seg model.SegmentMeta,
		opts storage.ScanOptions,
		extraFilters [][3]string,
		groupBy []string,
		binDurNS int64,
		aggs [][2]string,
		onGroup func(
			groupKeys []string,
			groupPresent []bool,
			binTS int64,
			count int64,
			fieldCounts []int64,
			sums []float64,
			mins []any,
			maxs []any,
			distincts [][]string,
		) error,
	) (scanned int64, pruned bool, handled bool, err error)
}

// Optional zero-copy HotRing visitor interfaces matching *hotring.Ring.Visit*.
type logRingVisitor interface {
	VisitLogs(tenantID string, minTS, maxTS int64, afterSeq uint64, fn func(*model.LogRecord) bool)
}

type spanRingVisitor interface {
	VisitSpans(tenantID string, minTS, maxTS int64, afterSeq uint64, fn func(*model.SpanRecord) bool)
}

type metricRingVisitor interface {
	VisitMetrics(tenantID string, minTS, maxTS int64, afterSeq uint64, fn func(*model.MetricPoint) bool)
}

var statsKeyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 128)
		return &b
	},
}

type vecAggPlan struct {
	extraFilters [][3]string
	groupBy      []string
	binDurNS     int64
	aggs         [][2]string
}

func buildVecAggPlan(streamStages []Stage, spec StatsStage, nowNS int64) (vecAggPlan, bool) {
	var vp vecAggPlan
	for _, st := range streamStages {
		ws, ok := st.(WhereStage)
		if !ok {
			return vecAggPlan{}, false
		}
		if !extractVecWhereFilters(ws.Expr, nowNS, &vp.extraFilters) {
			return vecAggPlan{}, false
		}
	}

	if len(spec.GroupBy) > 0 {
		vp.groupBy = make([]string, len(spec.GroupBy))
		for i, gb := range spec.GroupBy {
			if gb.IsBin {
				durNS := int64(gb.BinDur)
				if durNS <= 0 {
					return vecAggPlan{}, false
				}
				if vp.binDurNS != 0 && vp.binDurNS != durNS {
					return vecAggPlan{}, false
				}
				vp.binDurNS = durNS
				vp.groupBy[i] = "@bin"
				continue
			}
			low := strings.ToLower(gb.Field)
			switch low {
			case "timestamp", "ts", "ingest_ts", "seq", "severity_num", "attrs":
				return vecAggPlan{}, false
			}
			vp.groupBy[i] = gb.Field
		}
	}

	if len(spec.Aggs) > 0 {
		vp.aggs = make([][2]string, len(spec.Aggs))
		for i, agg := range spec.Aggs {
			switch agg.Func {
			case "count", "sum", "avg", "min", "max", "dc":
				vp.aggs[i] = [2]string{agg.Func, agg.Field}
			default:
				return vecAggPlan{}, false
			}
		}
	}

	return vp, true
}

func extractVecWhereFilters(expr Expr, nowNS int64, out *[][3]string) bool {
	switch e := expr.(type) {
	case BinaryLogicExpr:
		if e.Op != "and" {
			return false
		}
		return extractVecWhereFilters(e.Left, nowNS, out) && extractVecWhereFilters(e.Right, nowNS, out)
	case CompareExpr:
		if e.Op == "matches" {
			return false
		}
		// Timestamp bounds (==, >=, >, <=, <) against constant expressions are already enforced exactly by ScanOptions.MinTS/MaxTS.
		if isTimestampField(e.Left) && e.Op != "!=" {
			if _, ok := evalConstInt64(e.Right, nowNS); ok {
				return true
			}
		}
		if isTimestampField(e.Right) && e.Op != "!=" {
			if _, ok := evalConstInt64(e.Left, nowNS); ok {
				return true
			}
		}

		var field string
		var op string
		var litVal any
		if fe, ok := e.Left.(FieldExpr); ok {
			if lit, lok := e.Right.(LiteralExpr); lok {
				field = fe.Path
				op = e.Op
				litVal = lit.Value
			}
		} else if fe, ok := e.Right.(FieldExpr); ok {
			if lit, lok := e.Left.(LiteralExpr); lok {
				switch e.Op {
				case "==", "!=", "<", "<=", ">", ">=":
					field = fe.Path
					op = flipCmpOp(e.Op)
					litVal = lit.Value
				}
			}
		}
		if field == "" {
			return false
		}
		// Preserve exact numeric-vs-string coercion semantics by restricting pushed filters to string literals.
		s, ok := litVal.(string)
		if !ok {
			return false
		}
		switch op {
		case "==", "!=", "contains", "startswith", "endswith", "<", "<=", ">", ">=":
			*out = append(*out, [3]string{field, op, s})
			return true
		default:
			return false
		}
	default:
		return false
	}
}

func (sa *statsAggregator) mergeVectorizedGroup(
	groupKeys []string,
	groupPresent []bool,
	binTS int64,
	count int64,
	fieldCounts []int64,
	sums []float64,
	mins []any,
	maxs []any,
	distincts [][]string,
) error {
	if count <= 0 {
		return nil
	}

	var grp *aggGroup
	if len(sa.spec.GroupBy) == 0 {
		if sa.globalGroup == nil {
			sa.globalGroup = sa.newGroup(nil)
		}
		grp = sa.globalGroup
	} else {
		if len(groupKeys) != len(sa.spec.GroupBy) || len(groupPresent) != len(sa.spec.GroupBy) {
			return fmt.Errorf("siql: vectorized group key arity mismatch (%d != %d)", len(groupKeys), len(sa.spec.GroupBy))
		}
		sa.keyBuf = sa.keyBuf[:0]
		for i, gb := range sa.spec.GroupBy {
			if gb.IsBin {
				sa.keyBuf = appendGroupKeyInt64(sa.keyBuf, binTS)
			} else if groupPresent[i] {
				sa.keyBuf = appendGroupKeyString(sa.keyBuf, groupKeys[i])
			} else {
				sa.keyBuf = append(sa.keyBuf, 'N')
			}
		}

		var exists bool
		grp, exists = sa.groups[string(sa.keyBuf)]
		if !exists {
			if len(sa.groups) >= MaxGroups {
				return fmt.Errorf("siql: aggregation exceeded max groups (%d)", MaxGroups)
			}
			groupVals := make([]any, len(sa.spec.GroupBy))
			for i, gb := range sa.spec.GroupBy {
				if gb.IsBin {
					groupVals[i] = binTS
				} else if groupPresent[i] {
					groupVals[i] = groupKeys[i]
				}
			}
			key := string(sa.keyBuf)
			grp = sa.newGroup(groupVals)
			sa.groups[key] = grp
			sa.order = append(sa.order, key)
		}
	}

	grp.count += count
	for i, agg := range sa.spec.Aggs {
		switch agg.Func {
		case "count":
			if sa.needFieldCounts && agg.Field != "" && i < len(fieldCounts) {
				grp.fieldCounts[i] += fieldCounts[i]
			}
		case "sum", "avg":
			if sa.needSums && i < len(sums) {
				grp.sums[i] += sums[i]
			}
			if sa.needFieldCounts && i < len(fieldCounts) {
				grp.fieldCounts[i] += fieldCounts[i]
			}
		case "min":
			if i < len(mins) && mins[i] != nil {
				if grp.mins[i] == nil {
					grp.mins[i] = mins[i]
				} else if cmp, ok := compareScalars(mins[i], grp.mins[i]); ok && cmp < 0 {
					grp.mins[i] = mins[i]
				}
			}
		case "max":
			if i < len(maxs) && maxs[i] != nil {
				if grp.maxs[i] == nil {
					grp.maxs[i] = maxs[i]
				} else if cmp, ok := compareScalars(maxs[i], grp.maxs[i]); ok && cmp > 0 {
					grp.maxs[i] = maxs[i]
				}
			}
		case "dc":
			if i < len(distincts) {
				d := grp.distincts[i]
				for _, dv := range distincts[i] {
					if len(d) >= maxDistinctPerGroup {
						break
					}
					d[dv] = struct{}{}
				}
			}
		}
	}
	return nil
}

// containsCaseInsensitive checks if haystack contains needle case-insensitively without allocating
// for ASCII inputs, falling back to strings.ToLower only when non-ASCII bytes are present.
func containsCaseInsensitive(haystack, needle string) bool {
	n := len(needle)
	if n == 0 {
		return true
	}
	if len(haystack) < n {
		for i := 0; i < len(haystack); i++ {
			if haystack[i] >= 0x80 {
				return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
			}
		}
		return false
	}
	for i := 0; i < n; i++ {
		if needle[i] >= 0x80 {
			return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
		}
	}

	c0 := needle[0]
	if c0 >= 'A' && c0 <= 'Z' {
		c0 += 'a' - 'A'
	}
	limit := len(haystack) - n
	for i := 0; i <= limit; i++ {
		c := haystack[i]
		if c >= 0x80 {
			return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != c0 {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			ch := haystack[i+j]
			if ch >= 0x80 {
				return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
			}
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			cn := needle[j]
			if cn >= 'A' && cn <= 'Z' {
				cn += 'a' - 'A'
			}
			if ch != cn {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	for i := limit + 1; i < len(haystack); i++ {
		if haystack[i] >= 0x80 {
			return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
		}
	}
	return false
}

func isTimestampDescPrimary(keys []SortKey) bool {
	if len(keys) == 0 || !keys[0].Desc {
		return false
	}
	low := strings.ToLower(keys[0].Field)
	return low == "timestamp" || low == "ts"
}

func updateAtomicMaxInt64(target *atomic.Int64, val int64) {
	for {
		cur := target.Load()
		if val <= cur {
			return
		}
		if target.CompareAndSwap(cur, val) {
			return
		}
	}
}

func parseFloat64StrictNoSpecial(s string) (float64, bool) {
	fv, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
		return fv, true
	}
	return 0, false
}
