package siem

import (
	"math/bits"
	"regexp/syntax"
	"sort"
	"strings"

	"github.com/phr3nzy/siembox/internal/model"
)

// --- Regex Required-Literal Extractor (Sound Prefilter) ---

// extractRegexLiterals parses a Go RE2 regex AST and returns a sound set of lowercase ASCII
// literal substrings (at least one of which MUST appear case-insensitively in any matching input).
// Returns ok=false whenever no sound non-empty ASCII literal set can be guaranteed (zero false negatives).
func extractRegexLiterals(pattern string) ([]string, bool) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, false
	}
	re = re.Simplify()
	lits, ok := extractSyntaxLiterals(re, 0)
	if !ok || len(lits) == 0 || len(lits) > 24 {
		return nil, false
	}
	return dedupStrings(lits), true
}

func extractSyntaxLiterals(re *syntax.Regexp, depth int) ([]string, bool) {
	if re == nil || depth > 32 {
		return nil, false
	}
	switch re.Op {
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return nil, false
		}
		var sb strings.Builder
		sb.Grow(len(re.Rune))
		for _, r := range re.Rune {
			if r >= 0x80 {
				return nil, false
			}
			c := byte(r)
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			sb.WriteByte(c)
		}
		s := sb.String()
		if len(s) < 2 {
			// 1-byte literal is still sound for alternation/concat, allow >= 1 inside concat/alt
			if len(s) == 0 {
				return nil, false
			}
		}
		return []string{s}, true

	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 1 {
			return extractSyntaxLiterals(re.Sub[0], depth+1)
		}
		return nil, false

	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return extractSyntaxLiterals(re.Sub[0], depth+1)
		}
		return nil, false

	case syntax.OpConcat:
		// First coalesce adjacent OpLiteral runes into a single longer literal, AND pick the best child.
		var best []string
		bestScore := -1
		var litRun strings.Builder
		flushRun := func() {
			if litRun.Len() > 0 {
				s := litRun.String()
				score := len(s)*100 - 1
				if score > bestScore {
					bestScore = score
					best = []string{s}
				}
				litRun.Reset()
			}
		}
		for _, sub := range re.Sub {
			if sub.Op == syntax.OpLiteral && len(sub.Rune) > 0 {
				asciiOK := true
				for _, r := range sub.Rune {
					if r >= 0x80 {
						asciiOK = false
						break
					}
				}
				if asciiOK {
					for _, r := range sub.Rune {
						c := byte(r)
						if c >= 'A' && c <= 'Z' {
							c += 'a' - 'A'
						}
						litRun.WriteByte(c)
					}
					continue
				}
			}
			flushRun()
			subLits, ok := extractSyntaxLiterals(sub, depth+1)
			if !ok || len(subLits) == 0 {
				continue
			}
			minLen := len(subLits[0])
			for _, l := range subLits[1:] {
				if len(l) < minLen {
					minLen = len(l)
				}
			}
			score := minLen*100 - len(subLits)*4
			if score > bestScore {
				bestScore = score
				best = subLits
			}
		}
		flushRun()
		if len(best) == 0 {
			return nil, false
		}
		return best, true

	case syntax.OpAlternate:
		if len(re.Sub) == 0 || len(re.Sub) > 24 {
			return nil, false
		}
		var union []string
		for _, sub := range re.Sub {
			subLits, ok := extractSyntaxLiterals(sub, depth+1)
			if !ok || len(subLits) == 0 {
				return nil, false
			}
			union = append(union, subLits...)
			if len(union) > 24 {
				return nil, false
			}
		}
		return union, true

	default:
		return nil, false
	}
}

func dedupStrings(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func containsAnyFoldASCII(s string, lowerNeedles []string) bool {
	if !isASCII(s) {
		// Conservative: let the full regex run on non-ASCII inputs.
		return true
	}
	for _, needle := range lowerNeedles {
		if containsFold(s, needle, true) {
			return true
		}
	}
	return false
}

// --- Static Rule Gate Extraction ---

type clauseMeta struct {
	normField string
	mode      matchMode
	cost      int
	lits      []string // sound lowercase ASCII literals (at least one must match field value)
}

type selMeta struct {
	clauses    []clauseMeta // AND of clauses
	orMeta     []selMeta    // OR of sub-selections (for list of maps)
	isOr       bool
	unprunable bool
}

// ruleGate represents a sound necessary trigger condition for a rule on log events:
// if a log triggers NONE of bodyLits, targetLits, attrKeys, or exactServices, the rule CANNOT match.
type ruleGate struct {
	prunable   bool
	attrKeys   []string // presence of ANY of these keys in rec.Attrs triggers the rule
	bodyLits   []string // presence of ANY of these lowercase ASCII substrings in rec.Body triggers the rule
	targetLits []string // presence of ANY of these lowercase ASCII substrings in http.target triggers the rule
}

func mergeOrGates(gates []ruleGate) ruleGate {
	if len(gates) == 0 {
		return ruleGate{prunable: false}
	}
	var out ruleGate
	out.prunable = true
	for _, g := range gates {
		if !g.prunable {
			return ruleGate{prunable: false}
		}
		out.attrKeys = append(out.attrKeys, g.attrKeys...)
		out.bodyLits = append(out.bodyLits, g.bodyLits...)
		out.targetLits = append(out.targetLits, g.targetLits...)
	}
	out.attrKeys = dedupStrings(out.attrKeys)
	out.bodyLits = dedupStrings(out.bodyLits)
	out.targetLits = dedupStrings(out.targetLits)
	return out
}

func gateScore(g ruleGate) int {
	if !g.prunable {
		return -1
	}
	// Prefer rare attr keys (no common HTTP attrs like http.status_code/src_ip/user.name/http.method/http.target)
	commonHTTPAttrs := map[string]bool{
		"http.method": true, "http.target": true, "http.status_code": true,
		"src_ip": true, "user.name": true, "bytes_out": true, "direction": true,
		"url.path": true, "http.url": true, "url.full": true, "client.address": true,
		"source.ip": true, "user": true,
	}
	hasCommonAttr := false
	for _, k := range g.attrKeys {
		if commonHTTPAttrs[k] {
			hasCommonAttr = true
			break
		}
	}
	if len(g.bodyLits) == 0 && len(g.targetLits) == 0 && len(g.attrKeys) > 0 && !hasCommonAttr {
		return 1000 - len(g.attrKeys)*5
	}
	if len(g.targetLits) > 0 && !hasCommonAttr {
		return 900 - len(g.targetLits)*5
	}
	if len(g.bodyLits) > 0 {
		minLen := len(g.bodyLits[0])
		for _, l := range g.bodyLits[1:] {
			if len(l) < minLen {
				minLen = len(l)
			}
		}
		if minLen >= 2 {
			return 500 + minLen*20 - len(g.bodyLits)*4
		}
	}
	if len(g.targetLits) > 0 {
		minLen := len(g.targetLits[0])
		for _, l := range g.targetLits[1:] {
			if len(l) < minLen {
				minLen = len(l)
			}
		}
		if minLen >= 2 {
			return 450 + minLen*20 - len(g.targetLits)*4
		}
	}
	if len(g.attrKeys) > 0 {
		return 100 - len(g.attrKeys)*2
	}
	return -1
}

func attrKeysForLogField(normField string) ([]string, bool) {
	// Canonical LogRecord fields (not exclusively in Attrs): cannot gate on Attrs key presence alone.
	switch normField {
	case "tenant_id", "seq", "timestamp", "ts", "trace_id", "traceId",
		"span_id", "spanId", "severity", "level", "severity_num",
		"service", "service.name", "host", "host.name", "hostname",
		"body", "message", "msg":
		return nil, false
	}
	switch normField {
	case "src_ip":
		return []string{"src_ip", "client.address", "http.client_ip", "source.ip", "src", "ClientIP", "httpRequest.clientIp", "sourceIPAddress", "output_fields.ct.srcip"}, true
	case "dst_ip":
		return []string{"dst_ip", "destination.ip", "server.address", "dst"}, true
	case "user.name", "user":
		return []string{"user.name", "user", "suser", "duser", "username", "actor_id", "actorId", "userIdentity.userName", "output_fields.ct.user"}, true
	case "http.target", "url.path":
		return []string{"http.target", "url.path", "http.url", "url.full", "ClientRequestURI", "httpRequest.uri"}, true
	case "http.status_code":
		return []string{"http.status_code", "http.response.status_code", "EdgeResponseStatus"}, true
	case "db.statement":
		return []string{"db.statement", "db.query.text"}, true
	case "db.error":
		return []string{"db.error", "error.message", "exception.message"}, true
	case "process.command_line":
		return []string{"process.command_line", "cmdline", "command"}, true
	case "cf.waf_action":
		return []string{"cf.waf_action", "WAFAction"}, true
	case "aws.waf.action":
		return []string{"aws.waf.action", "action"}, true
	case "aws.waf.rule_id":
		return []string{"aws.waf.rule_id", "terminatingRuleId"}, true
	case "cloud.event_name":
		return []string{"cloud.event_name", "eventName", "output_fields.ct.name"}, true
	case "falco.rule":
		return []string{"falco.rule", "rule"}, true
	case "activity_name":
		return []string{"activity_name", "activityName"}, true
	default:
		return []string{normField}, true
	}
}

func clauseGateForLog(c clauseMeta) ruleGate {
	// Body/message field with extracted ASCII literals: sound gate = bodyAC(lits) OR attrKeys("body","message").
	if c.normField == "body" || c.normField == "message" || c.normField == "msg" {
		if len(c.lits) > 0 {
			minLen := len(c.lits[0])
			for _, l := range c.lits[1:] {
				if len(l) < minLen {
					minLen = len(l)
				}
			}
			if minLen >= 2 {
				return ruleGate{
					prunable: true,
					bodyLits: c.lits,
					attrKeys: []string{"body", "message"},
				}
			}
		}
		return ruleGate{prunable: false}
	}
	// http.target / url.path with extracted ASCII literals: sound gate = targetAC(lits).
	if c.normField == "http.target" || c.normField == "url.path" {
		if len(c.lits) > 0 {
			minLen := len(c.lits[0])
			for _, l := range c.lits[1:] {
				if len(l) < minLen {
					minLen = len(l)
				}
			}
			if minLen >= 2 {
				return ruleGate{
					prunable:   true,
					targetLits: c.lits,
				}
			}
		}
	}
	// Any non-canonical Attr field: presence of any alias key in rec.Attrs is strictly necessary!
	if keys, ok := attrKeysForLogField(c.normField); ok && len(keys) > 0 {
		return ruleGate{
			prunable: true,
			attrKeys: keys,
		}
	}
	return ruleGate{prunable: false}
}

func selectionGateForLog(sm selMeta) ruleGate {
	if sm.unprunable {
		return ruleGate{prunable: false}
	}
	if sm.isOr {
		gates := make([]ruleGate, 0, len(sm.orMeta))
		for _, sub := range sm.orMeta {
			gates = append(gates, selectionGateForLog(sub))
		}
		return mergeOrGates(gates)
	}
	// AND of clauses: pick the single most selective clause gate.
	best := ruleGate{prunable: false}
	bestScore := -1
	for _, c := range sm.clauses {
		g := clauseGateForLog(c)
		if sc := gateScore(g); sc > bestScore {
			bestScore = sc
			best = g
		}
	}
	return best
}

func condGateForLog(node condNode, metaMap map[string]selMeta) ruleGate {
	switch n := node.(type) {
	case selRefNode:
		if sm, ok := metaMap[n.name]; ok {
			return selectionGateForLog(sm)
		}
		return ruleGate{prunable: false}
	case andNode:
		lg := condGateForLog(n.left, metaMap)
		rg := condGateForLog(n.right, metaMap)
		if gateScore(lg) >= gateScore(rg) {
			return lg
		}
		return rg
	case orNode:
		return mergeOrGates([]ruleGate{
			condGateForLog(n.left, metaMap),
			condGateForLog(n.right, metaMap),
		})
	case quantifierNode:
		if n.minMatch <= 0 || len(n.names) == 0 {
			return ruleGate{prunable: false}
		}
		if n.minMatch == len(n.names) {
			// "all of ...": AND semantics -> pick best gate
			best := ruleGate{prunable: false}
			bestScore := -1
			for _, name := range n.names {
				if sm, ok := metaMap[name]; ok {
					g := selectionGateForLog(sm)
					if sc := gateScore(g); sc > bestScore {
						bestScore = sc
						best = g
					}
				}
			}
			return best
		}
		// "1 of ...": OR semantics -> merge all branch gates
		gates := make([]ruleGate, 0, len(n.names))
		for _, name := range n.names {
			sm, ok := metaMap[name]
			if !ok {
				return ruleGate{prunable: false}
			}
			gates = append(gates, selectionGateForLog(sm))
		}
		return mergeOrGates(gates)
	default:
		// notNode, boolConstNode, unknown -> conservative fallback
		return ruleGate{prunable: false}
	}
}

// --- Flat ASCII-Folded Aho-Corasick DFA Automaton ---

type acPattern struct {
	lit     string
	ruleIdx int
}

type acAutomaton struct {
	charClass   [128]uint8
	strideLog2  uint8
	next16      []uint16
	next        [][128]int32
	outLo       []uint64
	outExtra    [][]int
	hasExtra    bool
	allRulesLo  uint64
	allRulesExt []int
}

func buildACAutomaton(patterns []acPattern) *acAutomaton {
	if len(patterns) == 0 {
		return nil
	}
	nextTbl := make([][128]int32, 1, 64)
	outLo := make([]uint64, 1, 64)
	var outExtra [][]int
	hasExtra := false
	var allLo uint64
	var allExt []int
	seenAllExt := make(map[int]bool)

	for _, p := range patterns {
		if len(p.lit) == 0 {
			continue
		}
		if p.ruleIdx < 64 {
			allLo |= uint64(1) << uint(p.ruleIdx)
		} else if !seenAllExt[p.ruleIdx] {
			seenAllExt[p.ruleIdx] = true
			allExt = append(allExt, p.ruleIdx)
		}
		cur := int32(0)
		for i := 0; i < len(p.lit); i++ {
			c := p.lit[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c >= 128 {
				cur = -1
				break
			}
			nxt := nextTbl[cur][c]
			if nxt == 0 {
				nxt = int32(len(nextTbl))
				nextTbl = append(nextTbl, [128]int32{})
				outLo = append(outLo, 0)
				nextTbl[cur][c] = nxt
			}
			cur = nxt
		}
		if cur > 0 {
			if p.ruleIdx < 64 {
				outLo[cur] |= uint64(1) << uint(p.ruleIdx)
			} else {
				hasExtra = true
				for len(outExtra) <= int(cur) {
					outExtra = append(outExtra, nil)
				}
				outExtra[cur] = append(outExtra[cur], p.ruleIdx)
			}
		}
	}
	if len(nextTbl) <= 1 {
		return nil
	}

	// BFS to build failure links and fold transitions into a complete 128-byte DFA.
	fail := make([]int32, len(nextTbl))
	queue := make([]int32, 0, len(nextTbl))
	for c := 0; c < 128; c++ {
		if nxt := nextTbl[0][c]; nxt != 0 {
			queue = append(queue, nxt)
		}
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		f := fail[u]
		// Merge outputs along failure chain.
		outLo[u] |= outLo[f]
		if hasExtra && int(f) < len(outExtra) && len(outExtra[f]) > 0 {
			for len(outExtra) <= int(u) {
				outExtra = append(outExtra, nil)
			}
			outExtra[u] = append(outExtra[u], outExtra[f]...)
		}
		for c := 0; c < 128; c++ {
			v := nextTbl[u][c]
			if v != 0 {
				fail[v] = nextTbl[f][c]
				queue = append(queue, v)
			} else {
				nextTbl[u][c] = nextTbl[f][c]
			}
		}
	}

	// Copy lowercase a-z transitions onto uppercase A-Z slots so scanning needs ZERO case-conversion!
	for i := range nextTbl {
		for c := 'A'; c <= 'Z'; c++ {
			nextTbl[i][c] = nextTbl[i][c+('a'-'A')]
		}
	}
	if hasExtra {
		for len(outExtra) < len(nextTbl) {
			outExtra = append(outExtra, nil)
		}
		for i := range outExtra {
			if len(outExtra[i]) > 1 {
				sort.Ints(outExtra[i])
				dedup := outExtra[i][:0]
				for _, v := range outExtra[i] {
					if len(dedup) == 0 || dedup[len(dedup)-1] != v {
						dedup = append(dedup, v)
					}
				}
				outExtra[i] = dedup
			}
		}
	}

	// Compress alphabet into equivalence classes so the flat uint16 transition table fits in L1 cache.
	var charClass [128]uint8
	var repChar [128]byte
	numClasses := uint8(1) // class 0 = all characters absent from patterns (all transition identically to state 0)
	var seenRep0 bool
	for c := 0; c < 128; c++ {
		if c >= 'A' && c <= 'Z' {
			continue
		}
		used := false
		for i := range nextTbl {
			if nextTbl[i][c] != 0 {
				used = true
				break
			}
		}
		if !used {
			if !seenRep0 {
				repChar[0] = byte(c)
				seenRep0 = true
			}
			continue
		}
		cls := numClasses
		numClasses++
		charClass[c] = cls
		repChar[cls] = byte(c)
		if c >= 'a' && c <= 'z' {
			charClass[c-('a'-'A')] = cls
		}
	}

	var strideLog2 uint8
	for (1 << strideLog2) < int(numClasses) {
		strideLog2++
	}
	if strideLog2 > 7 {
		strideLog2 = 7
	}

	var next16 []uint16
	var fallbackNext [][128]int32
	if len(nextTbl) <= 65535 {
		stride := 1 << strideLog2
		next16 = make([]uint16, len(nextTbl)*stride)
		for i := range nextTbl {
			base := i << strideLog2
			for cls := uint8(0); cls < numClasses; cls++ {
				next16[base+int(cls)] = uint16(nextTbl[i][repChar[cls]])
			}
		}
	} else {
		fallbackNext = nextTbl
	}

	return &acAutomaton{
		charClass:   charClass,
		strideLog2:  strideLog2,
		next16:      next16,
		next:        fallbackNext,
		outLo:       outLo,
		outExtra:    outExtra,
		hasExtra:    hasExtra,
		allRulesLo:  allLo,
		allRulesExt: allExt,
	}
}

// scanInto scans text in a single pass, ORing matching rule indices into outLo (and outExt if >= 64).
// If text contains any non-ASCII byte, conservatively marks all AC-indexed rules so Unicode matching stays 100% exact.
func (ac *acAutomaton) scanInto(text string, outLo *uint64, outExt *[]int) {
	if ac == nil || len(text) == 0 {
		return
	}
	outLoTbl := ac.outLo
	var hitsLo uint64
	if ac.next16 != nil {
		next16 := ac.next16
		charClass := &ac.charClass
		shift := ac.strideLog2 & 7
		cur := uint32(0)
		if !ac.hasExtra {
			for i := 0; i < len(text); i++ {
				c := text[i]
				if c >= 0x80 {
					*outLo |= ac.allRulesLo
					if len(ac.allRulesExt) > 0 {
						*outExt = append(*outExt, ac.allRulesExt...)
					}
					return
				}
				cur = uint32(next16[(cur<<shift)|uint32(charClass[c])])
				hitsLo |= outLoTbl[cur]
			}
			*outLo |= hitsLo
			return
		}
		outExtra := ac.outExtra
		for i := 0; i < len(text); i++ {
			c := text[i]
			if c >= 0x80 {
				*outLo |= ac.allRulesLo
				if len(ac.allRulesExt) > 0 {
					*outExt = append(*outExt, ac.allRulesExt...)
				}
				return
			}
			cur = uint32(next16[(cur<<shift)|uint32(charClass[c])])
			hitsLo |= outLoTbl[cur]
			if len(outExtra[cur]) > 0 {
				*outExt = append(*outExt, outExtra[cur]...)
			}
		}
		*outLo |= hitsLo
		return
	}

	next := ac.next
	cur := int32(0)
	outExtra := ac.outExtra
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 0x80 {
			*outLo |= ac.allRulesLo
			if len(ac.allRulesExt) > 0 {
				*outExt = append(*outExt, ac.allRulesExt...)
			}
			return
		}
		cur = next[cur][c]
		hitsLo |= outLoTbl[cur]
		if ac.hasExtra && len(outExtra[cur]) > 0 {
			*outExt = append(*outExt, outExtra[cur]...)
		}
	}
	*outLo |= hitsLo
}

// scanAnyASCII returns (true, true) if any pattern matches in pure ASCII text,
// (false, true) if no pattern matches in pure ASCII text, or (_, false) if non-ASCII bytes appear.
func (ac *acAutomaton) scanAnyASCII(text string) (matched bool, asciiOnly bool) {
	if ac == nil || len(text) == 0 {
		return false, true
	}
	outLoTbl := ac.outLo
	if ac.next16 != nil {
		next16 := ac.next16
		charClass := &ac.charClass
		shift := ac.strideLog2 & 7
		cur := uint32(0)
		for i := 0; i < len(text); i++ {
			c := text[i]
			if c >= 0x80 {
				return false, false
			}
			cur = uint32(next16[(cur<<shift)|uint32(charClass[c])])
			if outLoTbl[cur] != 0 {
				return true, true
			}
		}
		return false, true
	}
	next := ac.next
	cur := int32(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 0x80 {
			return false, false
		}
		cur = next[cur][c]
		if outLoTbl[cur] != 0 {
			return true, true
		}
	}
	return false, true
}

// --- Compiled Per-Tenant Rule Index ---

type ruleBitMask struct {
	lo  uint64
	ext []int
}

func (m *ruleBitMask) set(idx int) {
	if idx < 64 {
		m.lo |= uint64(1) << uint(idx)
		return
	}
	for _, existing := range m.ext {
		if existing == idx {
			return
		}
	}
	m.ext = append(m.ext, idx)
}

type logRuleIndex struct {
	rules       []*CompiledRule
	bodyAC      *acAutomaton
	targetAC    *acAutomaton
	byAttrKey   map[string]ruleBitMask
	alwaysMask  ruleBitMask
	seqMask     ruleBitMask
	hasTargetAC bool
}

type spanRuleIndex struct {
	rules []*CompiledRule
}

type tenantRuleBundle struct {
	allRules []*CompiledRule
	logIdx   *logRuleIndex
	spanIdx  *spanRuleIndex
}

func buildTenantRuleBundle(rules []*CompiledRule) *tenantRuleBundle {
	var logRules []*CompiledRule
	var spanRules []*CompiledRule
	for _, r := range rules {
		if r.targetSignal != "spans" {
			logRules = append(logRules, r)
		}
		if r.targetSignal != "logs" {
			spanRules = append(spanRules, r)
		}
	}

	li := &logRuleIndex{
		rules:     logRules,
		byAttrKey: make(map[string]ruleBitMask, 32),
	}
	var bodyPats []acPattern
	var targetPats []acPattern

	for i, r := range logRules {
		if r.Correlation.Type == CorrelationSequence {
			li.seqMask.set(i)
			// If step 0 only matches spans, this log cannot start step 0 (only matters when hasActiveSeq=true!).
			if len(r.Correlation.Steps) > 0 && r.Correlation.Steps[0].Signal == "spans" {
				continue
			}
			// Use step 0 gate if available; otherwise always check when !hasActiveSeq.
			if r.step0LogGate.prunable {
				addGateToLogIndex(li, i, r.step0LogGate, &bodyPats, &targetPats)
			} else {
				li.alwaysMask.set(i)
			}
			continue
		}
		if r.logGate.prunable {
			addGateToLogIndex(li, i, r.logGate, &bodyPats, &targetPats)
		} else {
			li.alwaysMask.set(i)
		}
	}

	li.bodyAC = buildACAutomaton(bodyPats)
	li.targetAC = buildACAutomaton(targetPats)
	li.hasTargetAC = li.targetAC != nil

	return &tenantRuleBundle{
		allRules: rules,
		logIdx:   li,
		spanIdx:  &spanRuleIndex{rules: spanRules},
	}
}

func addGateToLogIndex(li *logRuleIndex, ruleIdx int, g ruleGate, bodyPats, targetPats *[]acPattern) {
	for _, k := range g.attrKeys {
		m := li.byAttrKey[k]
		m.set(ruleIdx)
		li.byAttrKey[k] = m
	}
	for _, lit := range g.bodyLits {
		*bodyPats = append(*bodyPats, acPattern{lit: lit, ruleIdx: ruleIdx})
	}
	for _, lit := range g.targetLits {
		*targetPats = append(*targetPats, acPattern{lit: lit, ruleIdx: ruleIdx})
	}
}

func isHTTPTargetAttrKey(k string) bool {
	switch k {
	case "http.target", "url.path", "http.url", "url.full", "ClientRequestURI", "httpRequest.uri":
		return true
	}
	return false
}

// evalLog computes the sound candidate rule bitmask for a single LogRecord
// in a single pass over rec.Body + rec.Attrs keys with zero heap allocations.
func (li *logRuleIndex) evalLog(
	rec *model.LogRecord,
	view *logEventView,
	tenantID string,
	hasActiveSeq bool,
	nowNS int64,
	onStateless func(rule *CompiledRule, sig model.SecuritySignal),
	onStateful func(rule *CompiledRule),
) {
	candLo := li.alwaysMask.lo
	var candExt []int
	if len(li.alwaysMask.ext) > 0 {
		candExt = append(candExt, li.alwaysMask.ext...)
	}
	if hasActiveSeq {
		candLo |= li.seqMask.lo
		if len(li.seqMask.ext) > 0 {
			candExt = append(candExt, li.seqMask.ext...)
		}
	}

	if li.bodyAC != nil && rec.Body != "" {
		li.bodyAC.scanInto(rec.Body, &candLo, &candExt)
	}
	if len(rec.Attrs) > 0 {
		for k, v := range rec.Attrs {
			if v == "" {
				continue
			}
			if m, ok := li.byAttrKey[k]; ok {
				candLo |= m.lo
				if len(m.ext) > 0 {
					candExt = append(candExt, m.ext...)
				}
			}
			if li.hasTargetAC && isHTTPTargetAttrKey(k) {
				li.targetAC.scanInto(v, &candLo, &candExt)
			}
		}
	}

	if candLo == 0 && len(candExt) == 0 {
		return
	}

	view.rec = rec
	view.tenantID = tenantID

	for mask := candLo; mask != 0; {
		idx := bits.TrailingZeros64(mask)
		mask &= mask - 1
		rule := li.rules[idx]
		evalCandidateLogRule(rule, view, tenantID, hasActiveSeq, nowNS, onStateless, onStateful)
	}
	if len(candExt) > 0 {
		sort.Ints(candExt)
		prev := -1
		for _, idx := range candExt {
			if idx == prev || idx < 64 || idx >= len(li.rules) {
				continue
			}
			prev = idx
			rule := li.rules[idx]
			evalCandidateLogRule(rule, view, tenantID, hasActiveSeq, nowNS, onStateless, onStateful)
		}
	}
}

func evalCandidateLogRule(
	rule *CompiledRule,
	view *logEventView,
	tenantID string,
	hasActiveSeq bool,
	nowNS int64,
	onStateless func(rule *CompiledRule, sig model.SecuritySignal),
	onStateful func(rule *CompiledRule),
) {
	switch rule.Correlation.Type {
	case CorrelationStateless, "":
		if hit := evaluateRuleOnEvent(rule, nil, view, nowNS); hit != nil {
			onStateless(rule, buildSecuritySignal(tenantID, rule, hit))
		}
	case CorrelationSequence:
		if hasActiveSeq || (len(rule.Correlation.Steps) > 0 && rule.Correlation.Steps[0].Match(view)) {
			onStateful(rule)
		}
	default:
		if rule.matchesEvent(view) {
			onStateful(rule)
		}
	}
}
