package siem

import (
	"container/list"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/phr3nzy/siembox/internal/model"
)

const (
	defaultMaxGroupKeys    = 50000
	maxThresholdSamplesKey = 512
	maxSeenValuesPerEntity = 256
)

type lruEntry[V any] struct {
	Key string `json:"k"`
	Val V      `json:"v"`
}

// boundedLRU enforces a strict O(1) upper bound on active correlation group keys per rule.
type boundedLRU[V any] struct {
	maxKeys int
	ll      *list.List
	items   map[string]*list.Element
}

func newBoundedLRU[V any](maxKeys int) *boundedLRU[V] {
	if maxKeys <= 0 {
		maxKeys = defaultMaxGroupKeys
	}
	return &boundedLRU[V]{
		maxKeys: maxKeys,
		ll:      list.New(),
		items:   make(map[string]*list.Element),
	}
}

func (c *boundedLRU[V]) Len() int {
	if c == nil || c.ll == nil {
		return 0
	}
	return c.ll.Len()
}

func (c *boundedLRU[V]) Get(key string) (V, bool) {
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*lruEntry[V]).Val, true
	}
	var zero V
	return zero, false
}

func (c *boundedLRU[V]) Put(key string, val V) {
	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		el.Value.(*lruEntry[V]).Val = val
		return
	}
	el := c.ll.PushFront(&lruEntry[V]{Key: key, Val: val})
	c.items[key] = el
	for c.ll.Len() > c.maxKeys {
		oldest := c.ll.Back()
		if oldest == nil {
			break
		}
		c.ll.Remove(oldest)
		delete(c.items, oldest.Value.(*lruEntry[V]).Key)
	}
}

func (c *boundedLRU[V]) Delete(key string) {
	if el, ok := c.items[key]; ok {
		c.ll.Remove(el)
		delete(c.items, key)
	}
}

func (c *boundedLRU[V]) snapshotEntries() []lruEntry[V] {
	out := make([]lruEntry[V], 0, c.ll.Len())
	// Oldest to newest so re-inserting via Put restores identical recency order.
	for el := c.ll.Back(); el != nil; el = el.Prev() {
		ent := el.Value.(*lruEntry[V])
		out = append(out, *ent)
	}
	return out
}

func (c *boundedLRU[V]) restoreEntries(entries []lruEntry[V]) {
	c.ll.Init()
	c.items = make(map[string]*list.Element, minInt(len(entries), c.maxKeys))
	for _, ent := range entries {
		c.Put(ent.Key, ent.Val)
	}
}

// --- Stateful Correlation Per-Key Models ---

type thresholdSample struct {
	TS          int64  `json:"ts"`
	Seq         uint64 `json:"seq,omitempty"`
	TraceID     string `json:"tr,omitempty"`
	DistinctVal string `json:"dv,omitempty"`
}

type thresholdBucket struct {
	MaxTS   int64             `json:"max_ts"`
	Samples []thresholdSample `json:"samples"`
}

type sequenceBucket struct {
	CurrentStep     int               `json:"step"`
	StartedAtTS     int64             `json:"start_ts"`
	LastStepTS      int64             `json:"last_ts"`
	MatchedLogSeqs  []uint64          `json:"seqs,omitempty"`
	MatchedTraceIDs []string          `json:"traces,omitempty"`
	CapturedAttrs   map[string]string `json:"attrs,omitempty"`
}

type firstSeenBucket struct {
	TotalEvents int      `json:"total"`
	SeenValues  []string `json:"seen"`
}

type anomalyBucket struct {
	Count int64   `json:"n"`
	Mean  float64 `json:"mean"`
	M2    float64 `json:"m2"`
}

type checkpointEnvelope struct {
	Type      CorrelationType              `json:"type"`
	Threshold []lruEntry[*thresholdBucket] `json:"threshold,omitempty"`
	Sequence  []lruEntry[*sequenceBucket]  `json:"sequence,omitempty"`
	FirstSeen []lruEntry[*firstSeenBucket] `json:"first_seen,omitempty"`
	Anomaly   []lruEntry[*anomalyBucket]   `json:"anomaly,omitempty"`
}

// ruleCorrelator holds bounded streaming correlation state for one (tenant, rule).
type ruleCorrelator struct {
	corrType  CorrelationType
	maxKeys   int
	threshold *boundedLRU[*thresholdBucket]
	sequence  *boundedLRU[*sequenceBucket]
	firstSeen *boundedLRU[*firstSeenBucket]
	anomaly   *boundedLRU[*anomalyBucket]

	// Diagnostic counters used by Replay Sandbox
	rawHits     int
	partialSeqs int
}

func newRuleCorrelator(corrType CorrelationType, maxKeys int) *ruleCorrelator {
	if maxKeys <= 0 {
		maxKeys = defaultMaxGroupKeys
	}
	rc := &ruleCorrelator{
		corrType: corrType,
		maxKeys:  maxKeys,
	}
	switch corrType {
	case CorrelationThreshold:
		rc.threshold = newBoundedLRU[*thresholdBucket](maxKeys)
	case CorrelationSequence:
		rc.sequence = newBoundedLRU[*sequenceBucket](maxKeys)
	case CorrelationFirstSeen:
		rc.firstSeen = newBoundedLRU[*firstSeenBucket](maxKeys)
	case CorrelationAnomaly:
		rc.anomaly = newBoundedLRU[*anomalyBucket](maxKeys)
	}
	return rc
}

func (rc *ruleCorrelator) activeKeyCount() int {
	if rc == nil {
		return 0
	}
	switch rc.corrType {
	case CorrelationThreshold:
		return rc.threshold.Len()
	case CorrelationSequence:
		return rc.sequence.Len()
	case CorrelationFirstSeen:
		return rc.firstSeen.Len()
	case CorrelationAnomaly:
		return rc.anomaly.Len()
	default:
		return 0
	}
}

func (rc *ruleCorrelator) marshalCheckpoint() ([]byte, error) {
	env := checkpointEnvelope{Type: rc.corrType}
	switch rc.corrType {
	case CorrelationThreshold:
		env.Threshold = rc.threshold.snapshotEntries()
	case CorrelationSequence:
		env.Sequence = rc.sequence.snapshotEntries()
	case CorrelationFirstSeen:
		env.FirstSeen = rc.firstSeen.snapshotEntries()
	case CorrelationAnomaly:
		env.Anomaly = rc.anomaly.snapshotEntries()
	default:
		return nil, nil
	}
	return json.Marshal(env)
}

func (rc *ruleCorrelator) restoreCheckpoint(raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	var env checkpointEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return err
	}
	if env.Type != rc.corrType {
		return nil
	}
	switch rc.corrType {
	case CorrelationThreshold:
		rc.threshold.restoreEntries(env.Threshold)
	case CorrelationSequence:
		rc.sequence.restoreEntries(env.Sequence)
	case CorrelationFirstSeen:
		rc.firstSeen.restoreEntries(env.FirstSeen)
	case CorrelationAnomaly:
		rc.anomaly.restoreEntries(env.Anomaly)
	}
	return nil
}

type rawSignalMatch struct {
	Timestamp       int64
	GroupKey        string
	Summary         string
	EntityType      string
	EntityID        string
	MatchedLogSeqs  []uint64
	MatchedTraceIDs []string
	Attrs           map[string]string
}

func evaluateRuleOnEvent(rule *CompiledRule, rc *ruleCorrelator, ev eventAccessor, nowNS int64) *rawSignalMatch {
	switch rule.Correlation.Type {
	case CorrelationStateless, "", CorrelationThreshold, CorrelationFirstSeen, CorrelationAnomaly:
		if !rule.matchesEvent(ev) {
			return nil
		}
		return evaluateMatchedStatefulRuleOnEvent(rule, rc, ev, nowNS)
	case CorrelationSequence:
		return evaluateMatchedStatefulRuleOnEvent(rule, rc, ev, nowNS)
	}
	return nil
}

func evaluateMatchedStatefulRuleOnEvent(rule *CompiledRule, rc *ruleCorrelator, ev eventAccessor, nowNS int64) *rawSignalMatch {
	evTS := ev.timestamp()
	if evTS <= 0 {
		evTS = nowNS
	}

	switch rule.Correlation.Type {
	case CorrelationStateless, "":
		if rc != nil {
			rc.rawHits++
		}
		attrs := ev.snapshotAttrs()
		entType, entID := inferSignalEntity(rule, ev, attrs)
		var seqs []uint64
		if ev.signalType() == model.SignalLogs && ev.seq() > 0 {
			seqs = []uint64{ev.seq()}
		}
		var traces []string
		if tr := ev.traceID(); tr != "" {
			traces = []string{tr}
		}
		gk := entID
		if gk == "" {
			gk = firstNonEmpty(ev.host(), ev.service(), "global")
		}
		return &rawSignalMatch{
			Timestamp:       evTS,
			GroupKey:        gk,
			Summary:         fmt.Sprintf("%s matched on %s", rule.Title, firstNonEmpty(entID, ev.service(), "telemetry")),
			EntityType:      entType,
			EntityID:        entID,
			MatchedLogSeqs:  seqs,
			MatchedTraceIDs: traces,
			Attrs:           attrs,
		}

	case CorrelationThreshold:
		rc.rawHits++
		keys := extractCandidateGroupKeys(rule.Correlation, ev)
		if len(keys) == 0 {
			return nil
		}
		windowNS := int64(rule.Correlation.Window)
		distField := rule.Correlation.DistinctField
		distVal := ""
		if distField != "" {
			distVal = ev.firstFieldValue(distField)
			if distVal == "" {
				return nil
			}
		}

		for _, gk := range keys {
			b, ok := rc.threshold.Get(gk)
			if !ok || b == nil {
				b = &thresholdBucket{}
			}
			if evTS > b.MaxTS {
				b.MaxTS = evTS
			}
			cutoff := b.MaxTS - windowNS
			// Reject events older than current window horizon
			if evTS < cutoff {
				rc.threshold.Put(gk, b)
				continue
			}

			sample := thresholdSample{
				TS:          evTS,
				DistinctVal: distVal,
				TraceID:     ev.traceID(),
			}
			if ev.signalType() == model.SignalLogs {
				sample.Seq = ev.seq()
			}
			b.Samples = append(b.Samples, sample)

			// Prune expired samples
			kept := b.Samples[:0]
			for _, s := range b.Samples {
				if s.TS >= cutoff {
					kept = append(kept, s)
				}
			}
			if len(kept) > maxThresholdSamplesKey {
				kept = kept[len(kept)-maxThresholdSamplesKey:]
			}
			b.Samples = kept

			fired := false
			if distField != "" {
				uniq := make(map[string]struct{}, len(b.Samples))
				for _, s := range b.Samples {
					if s.DistinctVal != "" {
						uniq[s.DistinctVal] = struct{}{}
					}
				}
				fired = len(uniq) >= rule.Correlation.Count
			} else {
				fired = len(b.Samples) >= rule.Correlation.Count
			}

			if fired {
				var seqs []uint64
				var traces []string
				for _, s := range b.Samples {
					if s.Seq > 0 {
						seqs = appendUniqueUint64(seqs, s.Seq)
					}
					if s.TraceID != "" {
						traces = appendUniqueStr(traces, s.TraceID)
					}
				}
				rc.threshold.Delete(gk)
				attrs := ev.snapshotAttrs()
				entType, entID := inferSignalEntity(rule, ev, attrs)
				return &rawSignalMatch{
					Timestamp:       evTS,
					GroupKey:        gk,
					Summary:         fmt.Sprintf("%s threshold (%d within %s) exceeded for %s", rule.Title, rule.Correlation.Count, rule.Correlation.Window, gk),
					EntityType:      entType,
					EntityID:        entID,
					MatchedLogSeqs:  seqs,
					MatchedTraceIDs: traces,
					Attrs:           attrs,
				}
			}
			rc.threshold.Put(gk, b)
		}
		return nil

	case CorrelationSequence:
		steps := rule.Correlation.Steps
		if rc.sequence.Len() == 0 && (len(steps) == 0 || !steps[0].Match(ev)) {
			return nil
		}
		keys := extractCandidateGroupKeys(rule.Correlation, ev)
		if len(keys) == 0 {
			return nil
		}
		windowNS := int64(rule.Correlation.Window)

		for _, gk := range keys {
			b, ok := rc.sequence.Get(gk)
			if ok && b != nil {
				// Expire stale sequence state if beyond window
				if evTS-b.StartedAtTS > windowNS {
					rc.sequence.Delete(gk)
					b = nil
				}
			}

			if b != nil && b.CurrentStep > 0 && b.CurrentStep < len(steps) {
				// Enforce monotonic timestamp order across sequence steps
				if evTS >= b.LastStepTS && steps[b.CurrentStep].Match(ev) {
					b.CurrentStep++
					b.LastStepTS = evTS
					recordSequenceEvidence(b, ev)
					if b.CurrentStep >= len(steps) {
						// Completed full multi-step sequence! Remove this key and clear sibling keys in group_by_any
						for _, sibling := range keys {
							rc.sequence.Delete(sibling)
						}
						entType, entID := inferSignalEntity(rule, ev, b.CapturedAttrs)
						return &rawSignalMatch{
							Timestamp:       evTS,
							GroupKey:        gk,
							Summary:         fmt.Sprintf("%s completed %d-step sequence on %s", rule.Title, len(steps), gk),
							EntityType:      entType,
							EntityID:        entID,
							MatchedLogSeqs:  b.MatchedLogSeqs,
							MatchedTraceIDs: b.MatchedTraceIDs,
							Attrs:           b.CapturedAttrs,
						}
					}
					rc.sequence.Put(gk, b)
					continue
				}

				// If still at step 1 and a fresher step-0 event arrives, slide step-0 start forward;
				// if already past step 1 (e.g. 3/4 failed SSH logins accumulated), preserve progress!
				if b.CurrentStep == 1 && evTS >= b.StartedAtTS && steps[0].Match(ev) {
					b.StartedAtTS = evTS
					b.LastStepTS = evTS
					recordSequenceEvidence(b, ev)
					rc.sequence.Put(gk, b)
				} else {
					rc.sequence.Put(gk, b)
				}
				continue
			}

			// No active sequence for this key: check step 0
			if steps[0].Match(ev) {
				rc.partialSeqs++
				nb := &sequenceBucket{
					CurrentStep:   1,
					StartedAtTS:   evTS,
					LastStepTS:    evTS,
					CapturedAttrs: make(map[string]string),
				}
				recordSequenceEvidence(nb, ev)
				rc.sequence.Put(gk, nb)
			}
		}
		return nil

	case CorrelationFirstSeen:
		rc.rawHits++
		entityVal := ev.firstFieldValue(rule.Correlation.EntityField)
		observedVal := ev.firstFieldValue(rule.Correlation.ValueField)
		if entityVal == "" || observedVal == "" {
			return nil
		}

		b, ok := rc.firstSeen.Get(entityVal)
		if !ok || b == nil {
			b = &firstSeenBucket{}
		}
		priorEvents := b.TotalEvents
		alreadySeen := containsStr(b.SeenValues, observedVal)
		if !alreadySeen {
			if len(b.SeenValues) >= maxSeenValuesPerEntity {
				b.SeenValues = append(b.SeenValues[1:], observedVal)
			} else {
				b.SeenValues = append(b.SeenValues, observedVal)
			}
		}
		b.TotalEvents++
		rc.firstSeen.Put(entityVal, b)

		if priorEvents >= rule.Correlation.WarmupEvents && !alreadySeen {
			attrs := ev.snapshotAttrs()
			attrs["first_seen_value"] = observedVal
			entType, entID := inferSignalEntity(rule, ev, attrs)
			var seqs []uint64
			if ev.signalType() == model.SignalLogs && ev.seq() > 0 {
				seqs = []uint64{ev.seq()}
			}
			var traces []string
			if tr := ev.traceID(); tr != "" {
				traces = []string{tr}
			}
			return &rawSignalMatch{
				Timestamp:       evTS,
				GroupKey:        entityVal + ":" + observedVal,
				Summary:         fmt.Sprintf("%s: novel %s=%q for %s=%q", rule.Title, rule.Correlation.ValueField, observedVal, rule.Correlation.EntityField, entityVal),
				EntityType:      entType,
				EntityID:        entID,
				MatchedLogSeqs:  seqs,
				MatchedTraceIDs: traces,
				Attrs:           attrs,
			}
		}
		return nil

	case CorrelationAnomaly:
		rc.rawHits++
		rawMetric := ev.firstFieldValue(rule.Correlation.MetricField)
		val, err := strconv.ParseFloat(strings.TrimSpace(rawMetric), 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
			return nil
		}
		keys := extractCandidateGroupKeys(rule.Correlation, ev)
		if len(keys) == 0 {
			return nil
		}
		gk := keys[0]

		b, ok := rc.anomaly.Get(gk)
		if !ok || b == nil {
			b = &anomalyBucket{}
		}

		if b.Count >= int64(rule.Correlation.MinSamples) {
			variance := 0.0
			if b.Count > 1 {
				variance = b.M2 / float64(b.Count-1)
			}
			stddev := math.Sqrt(math.Max(variance, 0))
			effStd := math.Max(stddev, math.Max(math.Abs(b.Mean)*0.01, 1.0))
			z := (val - b.Mean) / effStd
			if z >= rule.Correlation.ZScore {
				// Keep baseline unpolluted by extreme anomaly spike
				rc.anomaly.Put(gk, b)
				attrs := ev.snapshotAttrs()
				attrs["z_score"] = fmt.Sprintf("%.2f", z)
				attrs["baseline_mean"] = fmt.Sprintf("%.2f", b.Mean)
				entType, entID := inferSignalEntity(rule, ev, attrs)
				var seqs []uint64
				if ev.signalType() == model.SignalLogs && ev.seq() > 0 {
					seqs = []uint64{ev.seq()}
				}
				var traces []string
				if tr := ev.traceID(); tr != "" {
					traces = []string{tr}
				}
				return &rawSignalMatch{
					Timestamp:       evTS,
					GroupKey:        gk,
					Summary:         fmt.Sprintf("%s: %s=%.2f (z=%.2f vs mean=%.2f) on %s", rule.Title, rule.Correlation.MetricField, val, z, b.Mean, gk),
					EntityType:      entType,
					EntityID:        entID,
					MatchedLogSeqs:  seqs,
					MatchedTraceIDs: traces,
					Attrs:           attrs,
				}
			}
		}

		// Welford online mean/variance update
		b.Count++
		delta := val - b.Mean
		b.Mean += delta / float64(b.Count)
		delta2 := val - b.Mean
		b.M2 += delta * delta2
		rc.anomaly.Put(gk, b)
		return nil
	}

	return nil
}

func extractCandidateGroupKeys(corr CorrelationSpec, ev eventAccessor) []string {
	if len(corr.GroupByAny) > 0 {
		var keys []string
		for _, f := range corr.GroupByAny {
			if v := ev.firstFieldValue(f); v != "" {
				keys = append(keys, f+"="+v)
			}
		}
		return keys
	}
	if len(corr.GroupBy) == 0 {
		return []string{"__global__"}
	}
	if len(corr.GroupBy) == 1 {
		f := corr.GroupBy[0]
		v := ev.firstFieldValue(f)
		if v == "" {
			return nil
		}
		return []string{f + "=" + v}
	}
	parts := make([]string, 0, len(corr.GroupBy))
	for _, f := range corr.GroupBy {
		v := ev.firstFieldValue(f)
		if v == "" {
			return nil
		}
		parts = append(parts, f+"="+v)
	}
	return []string{strings.Join(parts, "|")}
}

func recordSequenceEvidence(b *sequenceBucket, ev eventAccessor) {
	if ev.signalType() == model.SignalLogs && ev.seq() > 0 {
		b.MatchedLogSeqs = appendUniqueUint64(b.MatchedLogSeqs, ev.seq())
	}
	if tr := ev.traceID(); tr != "" {
		b.MatchedTraceIDs = appendUniqueStr(b.MatchedTraceIDs, tr)
	}
	if b.CapturedAttrs == nil {
		b.CapturedAttrs = make(map[string]string)
	}
	for k, v := range ev.snapshotAttrs() {
		if v != "" {
			b.CapturedAttrs[k] = v
		}
	}
}

func appendUniqueUint64(dst []uint64, v uint64) []uint64 {
	for _, x := range dst {
		if x == v {
			return dst
		}
	}
	return append(dst, v)
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
