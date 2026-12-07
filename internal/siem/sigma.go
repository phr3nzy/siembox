package siem

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"gopkg.in/yaml.v3"
)

// CorrelationType identifies the evaluation paradigm of a SIEM rule.
type CorrelationType string

const (
	CorrelationStateless CorrelationType = "stateless"
	CorrelationThreshold CorrelationType = "threshold"
	CorrelationSequence  CorrelationType = "sequence"
	CorrelationFirstSeen CorrelationType = "first_seen"
	CorrelationAnomaly   CorrelationType = "anomaly"
)

const (
	maxRegexPatternLen = 4096
	maxSigmaRegexDepth = 16
	maxSigmaRegexOps   = 256
)

// LogSourceSpec describes the Sigma logsource routing metadata.
type LogSourceSpec struct {
	Category string `yaml:"category" json:"category,omitempty"`
	Product  string `yaml:"product" json:"product,omitempty"`
	Service  string `yaml:"service" json:"service,omitempty"`
	Signal   string `yaml:"signal" json:"signal,omitempty"` // "logs", "spans", or "any"
}

// CompiledStep represents one ordered stage in a cross-signal sequence rule.
type CompiledStep struct {
	Name   string
	Signal string // "logs", "spans", or "any"
	Match  func(ev eventAccessor) bool
}

// CorrelationSpec holds validated parameters for stateful correlation rules.
type CorrelationSpec struct {
	Type          CorrelationType `json:"type"`
	GroupBy       []string        `json:"group_by,omitempty"`
	GroupByAny    []string        `json:"group_by_any,omitempty"`
	Window        time.Duration   `json:"window,omitempty"`
	Count         int             `json:"count,omitempty"`
	DistinctField string          `json:"distinct_field,omitempty"`
	Steps         []CompiledStep  `json:"-"`
	EntityField   string          `json:"entity_field,omitempty"`
	ValueField    string          `json:"value_field,omitempty"`
	WarmupEvents  int             `json:"warmup_events,omitempty"`
	MetricField   string          `json:"metric_field,omitempty"`
	ZScore        float64         `json:"z_score,omitempty"`
	MinSamples    int             `json:"min_samples,omitempty"`
}

// CompiledRule is an immutable, pre-compiled Sigma + correlation rule evaluator.
type CompiledRule struct {
	ID              string          `json:"id"`
	Title           string          `json:"title"`
	Description     string          `json:"description,omitempty"`
	Status          string          `json:"status"`
	Level           string          `json:"level"`
	Author          string          `json:"author,omitempty"`
	Tags            []string        `json:"tags,omitempty"`
	MITRETactics    []string        `json:"mitre_tactics,omitempty"`
	MITRETechniques []string        `json:"mitre_techniques,omitempty"`
	LogSource       LogSourceSpec   `json:"logsource"`
	Suppression     time.Duration   `json:"suppression"`
	Correlation     CorrelationSpec `json:"correlation"`
	RawYAML         string          `json:"yaml_body"`

	targetSignal string // "logs", "spans", or "any"
	selections   map[string]selectionMatcher
	condAST      condNode
	logGate      ruleGate
	step0LogGate ruleGate
}

// MatchLog evaluates the base Sigma detection AST against a single LogRecord.
func (r *CompiledRule) MatchLog(rec model.LogRecord) bool {
	if r == nil || r.condAST == nil {
		return false
	}
	if r.targetSignal == "spans" {
		return false
	}
	return r.condAST.eval(logEventView{rec: &rec, tenantID: rec.TenantID}, r.selections)
}

// MatchSpan evaluates the base Sigma detection AST against a single SpanRecord.
func (r *CompiledRule) MatchSpan(rec model.SpanRecord) bool {
	if r == nil || r.condAST == nil {
		return false
	}
	if r.targetSignal == "logs" {
		return false
	}
	return r.condAST.eval(spanEventView{rec: &rec, tenantID: rec.TenantID}, r.selections)
}

func (r *CompiledRule) matchesEvent(ev eventAccessor) bool {
	if r == nil || r.condAST == nil {
		return false
	}
	if r.targetSignal == "logs" && ev.signalType() != model.SignalLogs {
		return false
	}
	if r.targetSignal == "spans" && ev.signalType() != model.SignalSpans {
		return false
	}
	return r.condAST.eval(ev, r.selections)
}

// rawRuleYAML captures the top-level YAML structure of a Sigma + Siembox correlation rule.
type rawRuleYAML struct {
	Title       string         `yaml:"title"`
	ID          string         `yaml:"id"`
	Status      string         `yaml:"status"`
	Description string         `yaml:"description"`
	Author      string         `yaml:"author"`
	Level       string         `yaml:"level"`
	Tags        []string       `yaml:"tags"`
	LogSource   LogSourceSpec  `yaml:"logsource"`
	Suppression string         `yaml:"suppression"`
	Detection   map[string]any `yaml:"detection"`
	Correlation rawCorrelation `yaml:"correlation"`
}

type rawCorrelation struct {
	Type          string        `yaml:"type"`
	GroupBy       []string      `yaml:"group_by"`
	GroupByAny    []string      `yaml:"group_by_any"`
	Window        string        `yaml:"window"`
	Suppression   string        `yaml:"suppression"`
	Count         int           `yaml:"count"`
	DistinctField string        `yaml:"distinct_field"`
	Steps         []rawStepYAML `yaml:"steps"`
	EntityField   string        `yaml:"entity_field"`
	ValueField    string        `yaml:"value_field"`
	WarmupEvents  int           `yaml:"warmup_events"`
	MetricField   string        `yaml:"metric_field"`
	ZScore        float64       `yaml:"z_score"`
	MinSamples    int           `yaml:"min_samples"`
}

type rawStepYAML struct {
	Name      string         `yaml:"name"`
	Signal    string         `yaml:"signal"`
	Selection string         `yaml:"selection"`
	Condition string         `yaml:"condition"`
	Detection map[string]any `yaml:"detection"`
}

// CompileRule parses and compiles a Sigma + Siembox correlation YAML document into a thread-safe evaluator.
func CompileRule(yamlBytes []byte) (*CompiledRule, error) {
	if len(strings.TrimSpace(string(yamlBytes))) == 0 {
		return nil, errors.New("siem: empty rule yaml")
	}

	var root yaml.Node
	if err := yaml.Unmarshal(yamlBytes, &root); err != nil {
		return nil, fmt.Errorf("siem: parse yaml: %w", err)
	}
	if err := checkDuplicateYAMLKeys(&root); err != nil {
		return nil, err
	}

	var raw rawRuleYAML
	if err := root.Decode(&raw); err != nil {
		return nil, fmt.Errorf("siem: decode rule yaml: %w", err)
	}

	raw.ID = strings.TrimSpace(raw.ID)
	raw.Title = strings.TrimSpace(raw.Title)
	if raw.ID == "" {
		return nil, errors.New("siem: rule id is required")
	}
	if raw.Title == "" {
		return nil, fmt.Errorf("siem: rule %q title is required", raw.ID)
	}

	level, err := normalizeSeverity(raw.Level)
	if err != nil {
		return nil, fmt.Errorf("siem: rule %q: %w", raw.ID, err)
	}
	status := strings.ToLower(strings.TrimSpace(raw.Status))
	if status == "" {
		status = "stable"
	}

	targetSig, err := resolveTargetSignal(raw.LogSource, raw.Correlation.Type)
	if err != nil {
		return nil, fmt.Errorf("siem: rule %q: %w", raw.ID, err)
	}

	selections := make(map[string]selectionMatcher)
	selMetas := make(map[string]selMeta)
	var conditionRaw string
	for k, v := range raw.Detection {
		if k == "condition" {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("siem: rule %q detection.condition must be a string", raw.ID)
			}
			conditionRaw = strings.TrimSpace(s)
			continue
		}
		if k == "timeframe" {
			continue
		}
		m, sm, err := compileSelectionWithMeta(k, v)
		if err != nil {
			return nil, fmt.Errorf("siem: rule %q selection %q: %w", raw.ID, k, err)
		}
		selections[k] = m
		selMetas[k] = sm
	}

	corr, step0LogGate, err := compileCorrelation(raw.ID, raw.Correlation, selections, selMetas)
	if err != nil {
		return nil, err
	}
	if corr.Type == CorrelationSequence {
		targetSig = "any"
	}

	var condAST condNode
	if conditionRaw == "" {
		if corr.Type == CorrelationSequence && len(corr.Steps) >= 2 {
			// Sequence rules may rely exclusively on per-step predicates.
			condAST = boolConstNode{val: true}
		} else {
			return nil, fmt.Errorf("siem: rule %q missing detection.condition", raw.ID)
		}
	} else if corr.Type == CorrelationSequence && strings.EqualFold(conditionRaw, "sequence") {
		condAST = boolConstNode{val: true}
	} else {
		if len(selections) == 0 {
			return nil, fmt.Errorf("siem: rule %q defines no detection selections", raw.ID)
		}
		condAST, err = parseConditionAST(conditionRaw, selections)
		if err != nil {
			return nil, fmt.Errorf("siem: rule %q invalid condition %q: %w", raw.ID, conditionRaw, err)
		}
	}

	suppression := 5 * time.Minute
	supRaw := strings.TrimSpace(raw.Suppression)
	if supRaw == "" {
		supRaw = strings.TrimSpace(raw.Correlation.Suppression)
	}
	if supRaw != "" {
		d, err := time.ParseDuration(supRaw)
		if err != nil || d < 0 {
			return nil, fmt.Errorf("siem: rule %q invalid suppression duration %q", raw.ID, supRaw)
		}
		suppression = d
	} else if corr.Window > 0 && corr.Window < suppression {
		suppression = corr.Window
	}

	tactics, techniques := parseMITRETags(raw.Tags)
	var logGate ruleGate
	if targetSig != "spans" && corr.Type != CorrelationSequence {
		logGate = condGateForLog(condAST, selMetas)
	}

	return &CompiledRule{
		ID:              raw.ID,
		Title:           raw.Title,
		Description:     strings.TrimSpace(raw.Description),
		Status:          status,
		Level:           level,
		Author:          strings.TrimSpace(raw.Author),
		Tags:            raw.Tags,
		MITRETactics:    tactics,
		MITRETechniques: techniques,
		LogSource:       raw.LogSource,
		Suppression:     suppression,
		Correlation:     corr,
		RawYAML:         string(yamlBytes),
		targetSignal:    targetSig,
		selections:      selections,
		condAST:         condAST,
		logGate:         logGate,
		step0LogGate:    step0LogGate,
	}, nil
}

func checkDuplicateYAMLKeys(n *yaml.Node) error {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.MappingNode {
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			if seen[k] {
				return fmt.Errorf("siem: duplicate yaml mapping key %q at line %d", k, n.Content[i].Line)
			}
			seen[k] = true
			if err := checkDuplicateYAMLKeys(n.Content[i+1]); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range n.Content {
		if err := checkDuplicateYAMLKeys(child); err != nil {
			return err
		}
	}
	return nil
}

func normalizeSeverity(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "medium":
		return "medium", nil
	case "informational", "info", "low":
		return "low", nil
	case "high":
		return "high", nil
	case "critical", "crit":
		return "critical", nil
	default:
		return "", fmt.Errorf("unsupported severity level %q", raw)
	}
}

func resolveTargetSignal(ls LogSourceSpec, corrType string) (string, error) {
	if strings.EqualFold(strings.TrimSpace(corrType), string(CorrelationSequence)) {
		return "any", nil
	}
	sig := strings.ToLower(strings.TrimSpace(ls.Signal))
	switch sig {
	case "":
		cat := strings.ToLower(strings.TrimSpace(ls.Category))
		if cat == "spans" || cat == "span" || cat == "traces" || cat == "trace" {
			return "spans", nil
		}
		if cat == "cross_signal" || cat == "any" {
			return "any", nil
		}
		return "logs", nil
	case "logs", "log":
		return "logs", nil
	case "spans", "span", "traces", "trace":
		return "spans", nil
	case "any", "both", "all":
		return "any", nil
	default:
		return "", fmt.Errorf("unknown logsource.signal %q", ls.Signal)
	}
}

func compileCorrelation(ruleID string, raw rawCorrelation, topSelections map[string]selectionMatcher, topSelMetas map[string]selMeta) (CorrelationSpec, ruleGate, error) {
	typStr := strings.ToLower(strings.TrimSpace(raw.Type))
	if typStr == "" || typStr == string(CorrelationStateless) {
		return CorrelationSpec{Type: CorrelationStateless}, ruleGate{}, nil
	}

	cleanList := func(in []string) []string {
		var out []string
		for _, item := range in {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	}

	switch CorrelationType(typStr) {
	case CorrelationThreshold:
		win, err := time.ParseDuration(strings.TrimSpace(raw.Window))
		if err != nil || win <= 0 {
			return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q threshold requires positive window", ruleID)
		}
		if raw.Count < 1 {
			return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q threshold requires count >= 1", ruleID)
		}
		return CorrelationSpec{
			Type:          CorrelationThreshold,
			GroupBy:       cleanList(raw.GroupBy),
			GroupByAny:    cleanList(raw.GroupByAny),
			Window:        win,
			Count:         raw.Count,
			DistinctField: strings.TrimSpace(raw.DistinctField),
		}, ruleGate{}, nil

	case CorrelationSequence:
		win, err := time.ParseDuration(strings.TrimSpace(raw.Window))
		if err != nil || win <= 0 {
			return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q sequence requires positive window", ruleID)
		}
		gb := cleanList(raw.GroupBy)
		gbAny := cleanList(raw.GroupByAny)
		if len(gb) == 0 && len(gbAny) == 0 {
			return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q sequence requires group_by or group_by_any", ruleID)
		}
		if len(raw.Steps) < 2 {
			return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q sequence requires at least 2 steps", ruleID)
		}
		var step0Gate ruleGate
		steps := make([]CompiledStep, 0, len(raw.Steps))
		for idx, st := range raw.Steps {
			stepSig := strings.ToLower(strings.TrimSpace(st.Signal))
			switch stepSig {
			case "", "any":
				stepSig = "any"
			case "logs", "log":
				stepSig = "logs"
			case "spans", "span", "traces", "trace":
				stepSig = "spans"
			default:
				return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q step %d invalid signal %q", ruleID, idx, st.Signal)
			}

			var stepFn func(ev eventAccessor) bool
			var g ruleGate
			switch {
			case strings.TrimSpace(st.Selection) != "":
				selName := strings.TrimSpace(st.Selection)
				sel, ok := topSelections[selName]
				if !ok {
					return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q step %d references unknown selection %q", ruleID, idx, selName)
				}
				stepFn = sel
				if sm, ok := topSelMetas[selName]; ok {
					g = selectionGateForLog(sm)
				}
			case strings.TrimSpace(st.Condition) != "":
				ast, err := parseConditionAST(strings.TrimSpace(st.Condition), topSelections)
				if err != nil {
					return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q step %d invalid condition: %w", ruleID, idx, err)
				}
				stepFn = func(ev eventAccessor) bool {
					return ast.eval(ev, topSelections)
				}
				g = condGateForLog(ast, topSelMetas)
			case len(st.Detection) > 0:
				sel, sm, err := compileSelectionWithMeta(fmt.Sprintf("step_%d", idx), st.Detection)
				if err != nil {
					return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q step %d inline detection: %w", ruleID, idx, err)
				}
				stepFn = sel
				g = selectionGateForLog(sm)
			default:
				return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q step %d must specify selection, condition, or detection", ruleID, idx)
			}
			if idx == 0 && stepSig != "spans" {
				step0Gate = g
			}

			capturedSig := stepSig
			capturedMatch := stepFn
			name := strings.TrimSpace(st.Name)
			if name == "" {
				name = fmt.Sprintf("step_%d", idx+1)
			}
			steps = append(steps, CompiledStep{
				Name:   name,
				Signal: capturedSig,
				Match: func(ev eventAccessor) bool {
					if capturedSig == "logs" && ev.signalType() != model.SignalLogs {
						return false
					}
					if capturedSig == "spans" && ev.signalType() != model.SignalSpans {
						return false
					}
					return capturedMatch(ev)
				},
			})
		}
		return CorrelationSpec{
			Type:       CorrelationSequence,
			GroupBy:    gb,
			GroupByAny: gbAny,
			Window:     win,
			Steps:      steps,
		}, step0Gate, nil

	case CorrelationFirstSeen:
		ef := strings.TrimSpace(raw.EntityField)
		vf := strings.TrimSpace(raw.ValueField)
		if ef == "" || vf == "" {
			return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q first_seen requires entity_field and value_field", ruleID)
		}
		warmup := raw.WarmupEvents
		if warmup <= 0 {
			warmup = 5
		}
		return CorrelationSpec{
			Type:         CorrelationFirstSeen,
			EntityField:  ef,
			ValueField:   vf,
			WarmupEvents: warmup,
		}, ruleGate{}, nil

	case CorrelationAnomaly:
		mf := strings.TrimSpace(raw.MetricField)
		if mf == "" {
			return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q anomaly requires metric_field", ruleID)
		}
		if raw.ZScore <= 0 {
			return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q anomaly requires z_score > 0", ruleID)
		}
		minSamples := raw.MinSamples
		if minSamples < 2 {
			minSamples = 20
		}
		return CorrelationSpec{
			Type:        CorrelationAnomaly,
			GroupBy:     cleanList(raw.GroupBy),
			GroupByAny:  cleanList(raw.GroupByAny),
			MetricField: mf,
			ZScore:      raw.ZScore,
			MinSamples:  minSamples,
		}, ruleGate{}, nil

	default:
		return CorrelationSpec{}, ruleGate{}, fmt.Errorf("siem: rule %q unsupported correlation type %q", ruleID, raw.Type)
	}
}

// --- Selection & Modifier Compiler ---

type selectionMatcher func(ev eventAccessor) bool

func compileSelectionWithMeta(name string, raw any) (selectionMatcher, selMeta, error) {
	switch v := raw.(type) {
	case map[string]any:
		if len(v) == 0 {
			return nil, selMeta{}, fmt.Errorf("empty selection %q", name)
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		type compiledClause struct {
			fn   selectionMatcher
			meta clauseMeta
		}
		clauses := make([]compiledClause, 0, len(keys))
		for _, spec := range keys {
			fm, cm, err := compileFieldClauseWithMeta(spec, v[spec])
			if err != nil {
				return nil, selMeta{}, err
			}
			clauses = append(clauses, compiledClause{fn: fm, meta: cm})
		}
		// Evaluate cheapest clauses first (missing attr lookups & exact matches before contains/regex).
		sort.SliceStable(clauses, func(i, j int) bool {
			return clauses[i].meta.cost < clauses[j].meta.cost
		})
		fieldMatchers := make([]selectionMatcher, len(clauses))
		metas := make([]clauseMeta, len(clauses))
		for i, c := range clauses {
			fieldMatchers[i] = c.fn
			metas[i] = c.meta
		}
		return func(ev eventAccessor) bool {
			for _, fm := range fieldMatchers {
				if !fm(ev) {
					return false
				}
			}
			return true
		}, selMeta{clauses: metas}, nil

	case []any:
		if len(v) == 0 {
			return nil, selMeta{}, fmt.Errorf("empty list selection %q", name)
		}
		// Sigma list of maps (OR of maps) or keyword list of strings (OR of case-insensitive contains over all strings)
		if _, isMap := v[0].(map[string]any); isMap {
			var sub []selectionMatcher
			subMetas := make([]selMeta, 0, len(v))
			for i, item := range v {
				mp, ok := item.(map[string]any)
				if !ok {
					return nil, selMeta{}, fmt.Errorf("mixed types in list selection %q at index %d", name, i)
				}
				m, sm, err := compileSelectionWithMeta(fmt.Sprintf("%s[%d]", name, i), mp)
				if err != nil {
					return nil, selMeta{}, err
				}
				sub = append(sub, m)
				subMetas = append(subMetas, sm)
			}
			return func(ev eventAccessor) bool {
				for _, m := range sub {
					if m(ev) {
						return true
					}
				}
				return false
			}, selMeta{isOr: true, orMeta: subMetas}, nil
		}
		keywords := make([]string, 0, len(v))
		keywordsASCII := make([]bool, 0, len(v))
		for _, item := range v {
			kw := strings.ToLower(scalarToString(item))
			keywords = append(keywords, kw)
			keywordsASCII = append(keywordsASCII, isASCII(kw))
		}
		return func(ev eventAccessor) bool {
			haystack := ev.allStrings()
			for idx, kw := range keywords {
				kwASCII := keywordsASCII[idx]
				for _, h := range haystack {
					if containsFold(h, kw, kwASCII) {
						return true
					}
				}
			}
			return false
		}, selMeta{unprunable: true}, nil

	default:
		return nil, selMeta{}, fmt.Errorf("unsupported selection %q type %T", name, raw)
	}
}

type matchMode int

const (
	modeExact matchMode = iota
	modeContains
	modeStartsWith
	modeEndsWith
	modeRegex
	modeCIDR
	modeGT
	modeGTE
	modeLT
	modeLTE
)

func compileFieldClauseWithMeta(spec string, rawVal any) (selectionMatcher, clauseMeta, error) {
	parts := strings.Split(spec, "|")
	field := strings.TrimSpace(parts[0])
	if field == "" {
		return nil, clauseMeta{}, fmt.Errorf("missing field name in %q", spec)
	}

	mode := modeExact
	modeSet := false
	requireAll := false
	caseSensitive := false

	for _, modRaw := range parts[1:] {
		mod := strings.ToLower(strings.TrimSpace(modRaw))
		switch mod {
		case "all":
			requireAll = true
		case "cased":
			caseSensitive = true
		case "contains":
			if modeSet {
				return nil, clauseMeta{}, fmt.Errorf("conflicting modifiers in %q", spec)
			}
			mode, modeSet = modeContains, true
		case "startswith":
			if modeSet {
				return nil, clauseMeta{}, fmt.Errorf("conflicting modifiers in %q", spec)
			}
			mode, modeSet = modeStartsWith, true
		case "endswith":
			if modeSet {
				return nil, clauseMeta{}, fmt.Errorf("conflicting modifiers in %q", spec)
			}
			mode, modeSet = modeEndsWith, true
		case "re", "regex":
			if modeSet {
				return nil, clauseMeta{}, fmt.Errorf("conflicting modifiers in %q", spec)
			}
			mode, modeSet = modeRegex, true
		case "cidr":
			if modeSet {
				return nil, clauseMeta{}, fmt.Errorf("conflicting modifiers in %q", spec)
			}
			mode, modeSet = modeCIDR, true
		case "gt":
			if modeSet {
				return nil, clauseMeta{}, fmt.Errorf("conflicting modifiers in %q", spec)
			}
			mode, modeSet = modeGT, true
		case "gte":
			if modeSet {
				return nil, clauseMeta{}, fmt.Errorf("conflicting modifiers in %q", spec)
			}
			mode, modeSet = modeGTE, true
		case "lt":
			if modeSet {
				return nil, clauseMeta{}, fmt.Errorf("conflicting modifiers in %q", spec)
			}
			mode, modeSet = modeLT, true
		case "lte":
			if modeSet {
				return nil, clauseMeta{}, fmt.Errorf("conflicting modifiers in %q", spec)
			}
			mode, modeSet = modeLTE, true
		default:
			return nil, clauseMeta{}, fmt.Errorf("unknown field modifier %q in %q", mod, spec)
		}
	}

	rawItems := expandValueList(rawVal)
	if len(rawItems) == 0 {
		return nil, clauseMeta{}, fmt.Errorf("empty value list for %q", spec)
	}

	preds := make([]func(string) bool, 0, len(rawItems))
	var extractedLits []string
	allItemsHaveLits := true
	bestAllLit := ""
	for _, item := range rawItems {
		p, itemLits, err := compileSingleValuePredicateWithLits(mode, caseSensitive, item)
		if err != nil {
			return nil, clauseMeta{}, fmt.Errorf("field %q: %w", spec, err)
		}
		preds = append(preds, p)
		if requireAll {
			// For |all, EVERY item must match, so pick the single longest literal from any item with 1 literal.
			if len(itemLits) == 1 && len(itemLits[0]) > len(bestAllLit) {
				bestAllLit = itemLits[0]
			} else if len(itemLits) > 0 && len(extractedLits) == 0 {
				extractedLits = itemLits
			}
		} else {
			if len(itemLits) == 0 {
				allItemsHaveLits = false
			} else if allItemsHaveLits {
				extractedLits = append(extractedLits, itemLits...)
			}
		}
	}
	var clauseLits []string
	if requireAll {
		if bestAllLit != "" {
			clauseLits = []string{bestAllLit}
		} else if len(extractedLits) > 0 && len(extractedLits) <= 24 {
			clauseLits = dedupStrings(extractedLits)
		}
	} else if allItemsHaveLits && len(extractedLits) > 0 && len(extractedLits) <= 32 {
		clauseLits = dedupStrings(extractedLits)
	}

	normField := normalizeFieldKey(field)
	cost := 2
	switch mode {
	case modeExact, modeCIDR, modeGT, modeGTE, modeLT, modeLTE:
		if normField == "body" || normField == "message" || normField == "msg" {
			cost = 2
		} else {
			cost = 0
		}
	case modeStartsWith, modeEndsWith:
		if normField == "body" || normField == "message" || normField == "msg" {
			cost = 3
		} else {
			cost = 1
		}
	case modeContains:
		if normField == "body" || normField == "message" || normField == "msg" {
			cost = 4
		} else {
			cost = 2
		}
	case modeRegex:
		cost = 6
	}
	cm := clauseMeta{
		normField: normField,
		mode:      mode,
		cost:      cost,
		lits:      clauseLits,
	}

	if !requireAll {
		if mode == modeContains && !caseSensitive && len(rawItems) >= 2 && len(clauseLits) == len(rawItems) {
			pats := make([]acPattern, 0, len(clauseLits))
			for _, lit := range clauseLits {
				if lit != "" {
					pats = append(pats, acPattern{lit: lit, ruleIdx: 0})
				}
			}
			if len(pats) == len(clauseLits) {
				if ac := buildACAutomaton(pats); ac != nil {
					singlePreds := preds
					preds = []func(string) bool{func(actual string) bool {
						matched, asciiOnly := ac.scanAnyASCII(actual)
						if asciiOnly {
							return matched
						}
						for _, p := range singlePreds {
							if p(actual) {
								return true
							}
						}
						return false
					}}
				}
			}
		}
		return func(ev eventAccessor) bool {
			return ev.matchAnyFieldValue(normField, preds)
		}, cm, nil
	}

	return func(ev eventAccessor) bool {
		if single, hasValue, isSingle := ev.singleFieldValue(normField); isSingle {
			if !hasValue {
				return false
			}
			for _, p := range preds {
				if !p(single) {
					return false
				}
			}
			return true
		}
		candidates := ev.fieldValues(normField)
		if len(candidates) == 0 {
			return false
		}
		for _, p := range preds {
			matched := false
			for _, c := range candidates {
				if p(c) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
		return true
	}, cm, nil
}

func compileSingleValuePredicateWithLits(mode matchMode, caseSensitive bool, raw any) (func(string) bool, []string, error) {
	strVal := scalarToString(raw)

	switch mode {
	case modeExact:
		if numTarget, isNum := scalarToFloat(raw); isNum {
			cmpStr := strVal
			return func(actual string) bool {
				if actual == cmpStr {
					return true
				}
				if f, err := strconv.ParseFloat(strings.TrimSpace(actual), 64); err == nil {
					return f == numTarget
				}
				return false
			}, nil, nil
		}
		var lits []string
		if strVal != "" && isASCII(strVal) {
			lits = []string{strings.ToLower(strVal)}
		}
		if caseSensitive {
			target := strVal
			return func(actual string) bool { return actual == target }, lits, nil
		}
		targetFold := strVal
		return func(actual string) bool { return strings.EqualFold(actual, targetFold) }, lits, nil

	case modeContains:
		var lits []string
		if strVal != "" && isASCII(strVal) {
			lits = []string{strings.ToLower(strVal)}
		}
		if caseSensitive {
			needle := strVal
			return func(actual string) bool { return strings.Contains(actual, needle) }, lits, nil
		}
		needle := strings.ToLower(strVal)
		needleASCII := isASCII(needle)
		return func(actual string) bool { return containsFold(actual, needle, needleASCII) }, lits, nil

	case modeStartsWith:
		var lits []string
		if strVal != "" && isASCII(strVal) {
			lits = []string{strings.ToLower(strVal)}
		}
		if caseSensitive {
			prefix := strVal
			return func(actual string) bool { return strings.HasPrefix(actual, prefix) }, lits, nil
		}
		prefix := strings.ToLower(strVal)
		prefixASCII := isASCII(prefix)
		return func(actual string) bool { return hasPrefixFold(actual, prefix, prefixASCII) }, lits, nil

	case modeEndsWith:
		var lits []string
		if strVal != "" && isASCII(strVal) {
			lits = []string{strings.ToLower(strVal)}
		}
		if caseSensitive {
			suffix := strVal
			return func(actual string) bool { return strings.HasSuffix(actual, suffix) }, lits, nil
		}
		suffix := strings.ToLower(strVal)
		suffixASCII := isASCII(suffix)
		return func(actual string) bool { return hasSuffixFold(actual, suffix, suffixASCII) }, lits, nil

	case modeRegex:
		re, err := validateAndCompileSigmaRegex(strVal)
		if err != nil {
			return nil, nil, err
		}
		lits, ok := extractRegexLiterals(strVal)
		if ok && len(lits) > 0 && len(lits) <= 12 {
			return func(actual string) bool {
				if !containsAnyFoldASCII(actual, lits) {
					return false
				}
				return re.MatchString(actual)
			}, lits, nil
		}
		return func(actual string) bool { return re.MatchString(actual) }, lits, nil

	case modeCIDR:
		pfx, err := netip.ParsePrefix(strings.TrimSpace(strVal))
		if err != nil {
			return nil, nil, fmt.Errorf("invalid CIDR %q: %w", strVal, err)
		}
		pfx = pfx.Masked()
		return func(actual string) bool {
			ip, err := netip.ParseAddr(strings.TrimSpace(actual))
			if err != nil {
				return false
			}
			return pfx.Contains(ip.Unmap())
		}, nil, nil

	case modeGT, modeGTE, modeLT, modeLTE:
		thresh, ok := scalarToFloat(raw)
		if !ok {
			f, err := strconv.ParseFloat(strings.TrimSpace(strVal), 64)
			if err != nil {
				return nil, nil, fmt.Errorf("numeric modifier requires number, got %q", strVal)
			}
			thresh = f
		}
		return func(actual string) bool {
			v, err := strconv.ParseFloat(strings.TrimSpace(actual), 64)
			if err != nil {
				return false
			}
			switch mode {
			case modeGT:
				return v > thresh
			case modeGTE:
				return v >= thresh
			case modeLT:
				return v < thresh
			case modeLTE:
				return v <= thresh
			default:
				return false
			}
		}, nil, nil

	default:
		return nil, nil, errors.New("unsupported match mode")
	}
}

func expandValueList(raw any) []any {
	if s, ok := raw.([]any); ok {
		return s
	}
	return []any{raw}
}

func scalarToString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(x)
	}
}

func scalarToFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint64:
		return float64(x), true
	case float64:
		return x, true
	default:
		return 0, false
	}
}

// --- Boolean Condition Lexer & Recursive-Descent AST ---

type condNode interface {
	eval(ev eventAccessor, sels map[string]selectionMatcher) bool
}

type boolConstNode struct{ val bool }

func (n boolConstNode) eval(eventAccessor, map[string]selectionMatcher) bool { return n.val }

type selRefNode struct{ name string }

func (n selRefNode) eval(ev eventAccessor, sels map[string]selectionMatcher) bool {
	fn, ok := sels[n.name]
	if !ok {
		return false
	}
	return fn(ev)
}

type notNode struct{ child condNode }

func (n notNode) eval(ev eventAccessor, sels map[string]selectionMatcher) bool {
	return !n.child.eval(ev, sels)
}

type andNode struct{ left, right condNode }

func (n andNode) eval(ev eventAccessor, sels map[string]selectionMatcher) bool {
	return n.left.eval(ev, sels) && n.right.eval(ev, sels)
}

type orNode struct{ left, right condNode }

func (n orNode) eval(ev eventAccessor, sels map[string]selectionMatcher) bool {
	return n.left.eval(ev, sels) || n.right.eval(ev, sels)
}

type quantifierNode struct {
	names    []string
	minMatch int
}

func (n quantifierNode) eval(ev eventAccessor, sels map[string]selectionMatcher) bool {
	hits := 0
	for _, name := range n.names {
		if fn, ok := sels[name]; ok && fn(ev) {
			hits++
			if hits >= n.minMatch {
				return true
			}
		}
	}
	return false
}

type condTokKind int

const (
	tokEOF condTokKind = iota
	tokLParen
	tokRParen
	tokWord
)

type condToken struct {
	kind condTokKind
	val  string
}

func tokenizeCondition(src string) ([]condToken, error) {
	var toks []condToken
	i := 0
	for i < len(src) {
		ch := src[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			i++
			continue
		}
		if ch == '(' {
			toks = append(toks, condToken{kind: tokLParen, val: "("})
			i++
			continue
		}
		if ch == ')' {
			toks = append(toks, condToken{kind: tokRParen, val: ")"})
			i++
			continue
		}
		start := i
		for i < len(src) {
			c := src[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '(' || c == ')' {
				break
			}
			i++
		}
		toks = append(toks, condToken{kind: tokWord, val: src[start:i]})
	}
	toks = append(toks, condToken{kind: tokEOF})
	return toks, nil
}

type condParser struct {
	toks []condToken
	pos  int
	sels map[string]selectionMatcher
}

func parseConditionAST(src string, sels map[string]selectionMatcher) (condNode, error) {
	toks, err := tokenizeCondition(src)
	if err != nil {
		return nil, err
	}
	p := &condParser{toks: toks, pos: 0, sels: sels}
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokEOF {
		return nil, fmt.Errorf("unexpected trailing token %q", p.peek().val)
	}
	return node, nil
}

func (p *condParser) peek() condToken {
	if p.pos >= len(p.toks) {
		return condToken{kind: tokEOF}
	}
	return p.toks[p.pos]
}

func (p *condParser) next() condToken {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *condParser) parseOr() (condNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokWord && strings.EqualFold(p.peek().val, "or") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = orNode{left: left, right: right}
	}
	return left, nil
}

func (p *condParser) parseAnd() (condNode, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokWord && strings.EqualFold(p.peek().val, "and") {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = andNode{left: left, right: right}
	}
	return left, nil
}

func (p *condParser) parseNot() (condNode, error) {
	if p.peek().kind == tokWord && strings.EqualFold(p.peek().val, "not") {
		p.next()
		child, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return notNode{child: child}, nil
	}
	return p.parsePrimary()
}

func (p *condParser) parsePrimary() (condNode, error) {
	tok := p.peek()
	switch tok.kind {
	case tokLParen:
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, errors.New("expected closing ')'")
		}
		p.next()
		return inner, nil

	case tokWord:
		// Check for quantifier: `<N|all> of <them|pattern>`
		if p.pos+1 < len(p.toks) && p.toks[p.pos+1].kind == tokWord && strings.EqualFold(p.toks[p.pos+1].val, "of") {
			quantTok := p.next().val
			p.next() // consume "of"
			targetTok := p.next()
			if targetTok.kind != tokWord {
				return nil, fmt.Errorf("expected selection pattern after '%s of'", quantTok)
			}
			matchedNames, err := resolveSelectionPattern(targetTok.val, p.sels)
			if err != nil {
				return nil, err
			}
			if strings.EqualFold(quantTok, "all") {
				return quantifierNode{names: matchedNames, minMatch: len(matchedNames)}, nil
			}
			n, err := strconv.Atoi(quantTok)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("invalid quantifier count %q", quantTok)
			}
			if n > len(matchedNames) {
				return nil, fmt.Errorf("quantifier '%d of %s' exceeds %d matched selections", n, targetTok.val, len(matchedNames))
			}
			return quantifierNode{names: matchedNames, minMatch: n}, nil
		}

		p.next()
		if _, ok := p.sels[tok.val]; !ok {
			return nil, fmt.Errorf("unknown selection %q", tok.val)
		}
		return selRefNode{name: tok.val}, nil

	default:
		return nil, fmt.Errorf("unexpected token %q", tok.val)
	}
}

func resolveSelectionPattern(pattern string, sels map[string]selectionMatcher) ([]string, error) {
	var names []string
	if strings.EqualFold(pattern, "them") {
		for name := range sels {
			names = append(names, name)
		}
	} else {
		for name := range sels {
			ok, err := path.Match(pattern, name)
			if err != nil {
				return nil, fmt.Errorf("invalid pattern %q: %w", pattern, err)
			}
			if ok {
				names = append(names, name)
			}
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("pattern %q matched zero selections", pattern)
	}
	return names, nil
}

// --- Unified Telemetry Event Accessors ---

type eventAccessor interface {
	signalType() model.SignalType
	timestamp() int64
	seq() uint64
	traceID() string
	service() string
	host() string
	summaryText() string
	fieldValues(field string) []string
	firstFieldValue(field string) string
	singleFieldValue(field string) (val string, hasVal bool, isSingle bool)
	matchAnyFieldValue(field string, preds []func(string) bool) bool
	allStrings() []string
	snapshotAttrs() map[string]string
}

type logEventView struct {
	rec      *model.LogRecord
	tenantID string
}

func (v logEventView) signalType() model.SignalType { return model.SignalLogs }
func (v logEventView) timestamp() int64             { return v.rec.Timestamp }
func (v logEventView) seq() uint64                  { return v.rec.Seq }

func (v logEventView) service() string {
	if v.rec.Service != "" {
		return v.rec.Service
	}
	if s := v.rec.Attrs["service.name"]; s != "" {
		return s
	}
	return v.rec.Attrs["service"]
}

func (v logEventView) host() string {
	if v.rec.Host != "" {
		return v.rec.Host
	}
	if h := v.rec.Attrs["host.name"]; h != "" {
		return h
	}
	return v.rec.Attrs["host"]
}

func (v logEventView) summaryText() string { return v.rec.Body }

func (v logEventView) traceID() string {
	if v.rec.TraceID != "" {
		return v.rec.TraceID
	}
	if t := v.rec.Attrs["trace_id"]; t != "" {
		return t
	}
	return v.rec.Attrs["traceId"]
}

func (v logEventView) resolveSingle(key string) (string, bool) {
	switch key {
	case "tenant_id":
		tid := v.tenantID
		if tid == "" {
			tid = v.rec.TenantID
		}
		return tid, tid != ""
	case "seq":
		return strconv.FormatUint(v.rec.Seq, 10), true
	case "timestamp", "ts":
		return strconv.FormatInt(v.rec.Timestamp, 10), true
	case "trace_id", "traceId":
		s := v.traceID()
		return s, s != ""
	case "span_id", "spanId":
		if v.rec.SpanID != "" {
			return v.rec.SpanID, true
		}
		s := v.rec.Attrs["span_id"]
		return s, s != ""
	case "severity", "level":
		if v.rec.Severity != "" {
			return v.rec.Severity, true
		}
		s := v.rec.Attrs["severity"]
		return s, s != ""
	case "severity_num":
		return strconv.FormatInt(int64(v.rec.SeverityNum), 10), true
	case "service", "service.name":
		s := v.service()
		return s, s != ""
	case "host", "host.name", "hostname":
		s := v.host()
		return s, s != ""
	case "body", "message", "msg":
		if v.rec.Body != "" {
			return v.rec.Body, true
		}
		if s := v.rec.Attrs["body"]; s != "" {
			return s, true
		}
		s := v.rec.Attrs["message"]
		return s, s != ""
	}
	return lookupAttrWithAliasesSingle(v.rec.Attrs, key)
}

func (v logEventView) firstFieldValue(field string) string {
	val, ok := v.resolveSingle(normalizeFieldKey(field))
	if !ok {
		return ""
	}
	return val
}

func (v logEventView) singleFieldValue(field string) (string, bool, bool) {
	val, ok := v.resolveSingle(normalizeFieldKey(field))
	return val, ok, true
}

func (v logEventView) matchAnyFieldValue(field string, preds []func(string) bool) bool {
	val, ok := v.resolveSingle(normalizeFieldKey(field))
	if !ok {
		return false
	}
	for _, p := range preds {
		if p(val) {
			return true
		}
	}
	return false
}

func (v logEventView) fieldValues(field string) []string {
	val, ok := v.resolveSingle(normalizeFieldKey(field))
	if !ok {
		return nil
	}
	return []string{val}
}

func (v logEventView) allStrings() []string {
	out := make([]string, 0, 4+len(v.rec.Attrs))
	if v.rec.Body != "" {
		out = append(out, v.rec.Body)
	}
	if v.rec.Service != "" {
		out = append(out, v.rec.Service)
	}
	if v.rec.Host != "" {
		out = append(out, v.rec.Host)
	}
	for _, val := range v.rec.Attrs {
		if val != "" {
			out = append(out, val)
		}
	}
	return out
}

func (v logEventView) snapshotAttrs() map[string]string {
	out := make(map[string]string, len(v.rec.Attrs)+4)
	for k, val := range v.rec.Attrs {
		out[k] = val
	}
	if v.rec.Service != "" {
		out["service"] = v.rec.Service
	}
	if v.rec.Host != "" {
		out["host"] = v.rec.Host
	}
	if v.rec.Severity != "" {
		out["severity"] = v.rec.Severity
	}
	if v.rec.TraceID != "" {
		out["trace_id"] = v.rec.TraceID
	}
	return out
}

type spanEventView struct {
	rec      *model.SpanRecord
	tenantID string
}

func (v spanEventView) signalType() model.SignalType { return model.SignalSpans }
func (v spanEventView) timestamp() int64             { return v.rec.Timestamp }
func (v spanEventView) seq() uint64                  { return v.rec.Seq }

func (v spanEventView) traceID() string {
	if v.rec.TraceID != "" {
		return v.rec.TraceID
	}
	return v.rec.Attrs["trace_id"]
}

func (v spanEventView) service() string {
	if v.rec.Service != "" {
		return v.rec.Service
	}
	if s := v.rec.Attrs["service.name"]; s != "" {
		return s
	}
	return v.rec.Attrs["service"]
}

func (v spanEventView) host() string {
	if v.rec.Host != "" {
		return v.rec.Host
	}
	if h := v.rec.Attrs["host.name"]; h != "" {
		return h
	}
	return v.rec.Attrs["host"]
}

func (v spanEventView) summaryText() string {
	if v.rec.StatusMsg != "" {
		return v.rec.Operation + " (" + v.rec.StatusMsg + ")"
	}
	return v.rec.Operation
}

func (v spanEventView) resolveBuiltIn(key string) (val string, hasVal bool, handled bool) {
	switch key {
	case "tenant_id":
		tid := v.tenantID
		if tid == "" {
			tid = v.rec.TenantID
		}
		return tid, tid != "", true
	case "seq":
		return strconv.FormatUint(v.rec.Seq, 10), true, true
	case "timestamp", "ts":
		return strconv.FormatInt(v.rec.Timestamp, 10), true, true
	case "end_timestamp":
		return strconv.FormatInt(v.rec.EndTimestamp, 10), true, true
	case "duration_ns":
		return strconv.FormatInt(v.rec.DurationNS, 10), true, true
	case "duration_ms":
		ms := float64(v.rec.DurationNS) / 1e6
		return strconv.FormatFloat(ms, 'f', -1, 64), true, true
	case "trace_id", "traceId":
		s := v.traceID()
		return s, s != "", true
	case "span_id", "spanId":
		return v.rec.SpanID, v.rec.SpanID != "", true
	case "parent_span_id":
		return v.rec.ParentSpanID, v.rec.ParentSpanID != "", true
	case "service", "service.name":
		s := v.service()
		return s, s != "", true
	case "operation", "name", "span.name":
		return v.rec.Operation, v.rec.Operation != "", true
	case "kind", "span.kind":
		return v.rec.Kind, v.rec.Kind != "", true
	case "status_code", "status":
		if v.rec.StatusCode != "" {
			return v.rec.StatusCode, true, true
		}
		s := v.rec.Attrs["status_code"]
		return s, s != "", true
	case "status_msg", "status.message":
		if v.rec.StatusMsg != "" {
			return v.rec.StatusMsg, true, true
		}
		s := v.rec.Attrs["status_msg"]
		return s, s != "", true
	case "host", "host.name", "hostname":
		s := v.host()
		return s, s != "", true
	}
	return "", false, false
}

func (v spanEventView) firstFieldValue(field string) string {
	key := normalizeFieldKey(field)
	if val, ok, handled := v.resolveBuiltIn(key); handled {
		if ok {
			return val
		}
		return ""
	}
	if key == "events.name" || key == "event.name" {
		for _, ev := range v.rec.Events {
			if ev.Name != "" {
				return ev.Name
			}
		}
		return ""
	}
	if val, ok := lookupAttrWithAliasesSingle(v.rec.Attrs, key); ok {
		return val
	}
	if key == "db.error" && v.rec.StatusMsg != "" {
		return v.rec.StatusMsg
	}
	for _, ev := range v.rec.Events {
		if evVal, ok := ev.Attrs[key]; ok && evVal != "" {
			return evVal
		}
	}
	return ""
}

func (v spanEventView) singleFieldValue(field string) (string, bool, bool) {
	key := normalizeFieldKey(field)
	if val, ok, handled := v.resolveBuiltIn(key); handled {
		return val, ok, true
	}
	if len(v.rec.Events) == 0 {
		if key == "events.name" || key == "event.name" {
			return "", false, true
		}
		if val, ok := lookupAttrWithAliasesSingle(v.rec.Attrs, key); ok {
			return val, true, true
		}
		if key == "db.error" && v.rec.StatusMsg != "" {
			return v.rec.StatusMsg, true, true
		}
		return "", false, true
	}
	return "", false, false
}

func (v spanEventView) matchAnyFieldValue(field string, preds []func(string) bool) bool {
	key := normalizeFieldKey(field)
	if val, ok, handled := v.resolveBuiltIn(key); handled {
		if !ok {
			return false
		}
		for _, p := range preds {
			if p(val) {
				return true
			}
		}
		return false
	}
	if key == "events.name" || key == "event.name" {
		for _, ev := range v.rec.Events {
			if ev.Name != "" {
				for _, p := range preds {
					if p(ev.Name) {
						return true
					}
				}
			}
		}
		return false
	}
	hasAttr := false
	if val, ok := lookupAttrWithAliasesSingle(v.rec.Attrs, key); ok {
		hasAttr = true
		for _, p := range preds {
			if p(val) {
				return true
			}
		}
	}
	if !hasAttr && key == "db.error" && v.rec.StatusMsg != "" {
		for _, p := range preds {
			if p(v.rec.StatusMsg) {
				return true
			}
		}
	}
	for _, ev := range v.rec.Events {
		if evVal, ok := ev.Attrs[key]; ok && evVal != "" {
			for _, p := range preds {
				if p(evVal) {
					return true
				}
			}
		}
	}
	return false
}

func (v spanEventView) fieldValues(field string) []string {
	key := normalizeFieldKey(field)
	if val, ok, handled := v.resolveBuiltIn(key); handled {
		if !ok {
			return nil
		}
		return []string{val}
	}
	if key == "events.name" || key == "event.name" {
		var out []string
		for _, ev := range v.rec.Events {
			if ev.Name != "" {
				out = append(out, ev.Name)
			}
		}
		return out
	}

	var vals []string
	if val, ok := lookupAttrWithAliasesSingle(v.rec.Attrs, key); ok {
		vals = []string{val}
	}
	if len(vals) == 0 && key == "db.error" && v.rec.StatusMsg != "" {
		return []string{v.rec.StatusMsg}
	}
	for _, ev := range v.rec.Events {
		if evVal, ok := ev.Attrs[key]; ok && evVal != "" {
			vals = append(vals, evVal)
		}
	}
	return vals
}

func (v spanEventView) allStrings() []string {
	out := make([]string, 0, 5+len(v.rec.Attrs))
	if v.rec.Operation != "" {
		out = append(out, v.rec.Operation)
	}
	if v.rec.StatusMsg != "" {
		out = append(out, v.rec.StatusMsg)
	}
	if v.rec.Service != "" {
		out = append(out, v.rec.Service)
	}
	for _, val := range v.rec.Attrs {
		if val != "" {
			out = append(out, val)
		}
	}
	for _, ev := range v.rec.Events {
		if ev.Name != "" {
			out = append(out, ev.Name)
		}
		for _, val := range ev.Attrs {
			if val != "" {
				out = append(out, val)
			}
		}
	}
	return out
}

func (v spanEventView) snapshotAttrs() map[string]string {
	out := make(map[string]string, len(v.rec.Attrs)+5)
	for k, val := range v.rec.Attrs {
		out[k] = val
	}
	if v.rec.Service != "" {
		out["service"] = v.rec.Service
	}
	if v.rec.Host != "" {
		out["host"] = v.rec.Host
	}
	if v.rec.Operation != "" {
		out["operation"] = v.rec.Operation
	}
	if v.rec.StatusCode != "" {
		out["status_code"] = v.rec.StatusCode
	}
	if v.rec.TraceID != "" {
		out["trace_id"] = v.rec.TraceID
	}
	return out
}

func normalizeFieldKey(field string) string {
	field = strings.TrimSpace(field)
	return strings.TrimPrefix(field, "attrs.")
}

func lookupAttrWithAliasesSingle(attrs map[string]string, key string) (string, bool) {
	if len(attrs) == 0 {
		return "", false
	}
	if v, ok := attrs[key]; ok && v != "" {
		return v, true
	}
	switch key {
	case "src_ip":
		for _, k := range [8]string{"client.address", "http.client_ip", "source.ip", "src", "ClientIP", "httpRequest.clientIp", "sourceIPAddress", "output_fields.ct.srcip"} {
			if v := attrs[k]; v != "" {
				return v, true
			}
		}
	case "dst_ip":
		if v := attrs["destination.ip"]; v != "" {
			return v, true
		}
		if v := attrs["server.address"]; v != "" {
			return v, true
		}
		if v := attrs["dst"]; v != "" {
			return v, true
		}
	case "user.name", "user":
		for _, k := range [9]string{"user.name", "user", "suser", "duser", "username", "actor_id", "actorId", "userIdentity.userName", "output_fields.ct.user"} {
			if v := attrs[k]; v != "" {
				return v, true
			}
		}
	case "http.target", "url.path":
		for _, k := range [6]string{"http.target", "url.path", "http.url", "url.full", "ClientRequestURI", "httpRequest.uri"} {
			if v := attrs[k]; v != "" {
				return v, true
			}
		}
	case "http.status_code":
		if v := attrs["http.response.status_code"]; v != "" {
			return v, true
		}
		if v := attrs["EdgeResponseStatus"]; v != "" {
			return v, true
		}
	case "db.statement":
		if v := attrs["db.query.text"]; v != "" {
			return v, true
		}
	case "db.error":
		if v := attrs["error.message"]; v != "" {
			return v, true
		}
		if v := attrs["exception.message"]; v != "" {
			return v, true
		}
	case "process.command_line":
		if v := attrs["cmdline"]; v != "" {
			return v, true
		}
		if v := attrs["command"]; v != "" {
			return v, true
		}
	case "cf.waf_action":
		if v := attrs["WAFAction"]; v != "" {
			return v, true
		}
	case "aws.waf.action":
		if v := attrs["action"]; v != "" {
			return v, true
		}
	case "aws.waf.rule_id":
		if v := attrs["terminatingRuleId"]; v != "" {
			return v, true
		}
	case "cloud.event_name":
		if v := attrs["eventName"]; v != "" {
			return v, true
		}
		if v := attrs["output_fields.ct.name"]; v != "" {
			return v, true
		}
	case "falco.rule":
		if v := attrs["rule"]; v != "" {
			return v, true
		}
	case "activity_name":
		if v := attrs["activityName"]; v != "" {
			return v, true
		}
	}
	return "", false
}

func firstNonEmpty2(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func firstNonEmpty3(a, b, c string) string {
	if a != "" {
		return a
	}
	if b != "" {
		return b
	}
	return c
}

func firstNonEmpty5(a, b, c, d, e string) string {
	if a != "" {
		return a
	}
	if b != "" {
		return b
	}
	if c != "" {
		return c
	}
	if d != "" {
		return d
	}
	return e
}

func firstNonEmpty(vals ...string) string {
	for _, s := range vals {
		if s != "" {
			return s
		}
	}
	return ""
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func containsFold(s, lowerNeedle string, needleASCII bool) bool {
	if lowerNeedle == "" {
		return true
	}
	n := len(lowerNeedle)
	if !needleASCII {
		return strings.Contains(strings.ToLower(s), lowerNeedle)
	}
	if len(s) < n {
		return false
	}
	c0 := lowerNeedle[0]
	limit := len(s) - n
	if c0 < 'a' || c0 > 'z' {
		off := 0
		for off <= limit {
			idx := strings.IndexByte(s[off:limit+1], c0)
			if idx < 0 {
				break
			}
			i := off + idx
			matched := true
			for j := 1; j < n; j++ {
				cj := s[i+j]
				if cj >= 0x80 {
					return strings.Contains(strings.ToLower(s), lowerNeedle)
				}
				if cj >= 'A' && cj <= 'Z' {
					cj += 'a' - 'A'
				}
				if cj != lowerNeedle[j] {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
			off = i + 1
		}
		// Check if tail or skipped prefix had non-ASCII bytes that could lower to ASCII.
		for i := 0; i < len(s); i++ {
			if s[i] >= 0x80 {
				return strings.Contains(strings.ToLower(s), lowerNeedle)
			}
		}
		return false
	}

	for i := 0; i <= limit; i++ {
		c := s[i]
		if c >= 0x80 {
			return strings.Contains(strings.ToLower(s), lowerNeedle)
		}
		if (c | 0x20) != c0 {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			cj := s[i+j]
			if cj >= 0x80 {
				return strings.Contains(strings.ToLower(s), lowerNeedle)
			}
			if cj >= 'A' && cj <= 'Z' {
				cj += 'a' - 'A'
			}
			if cj != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	for i := limit + 1; i < len(s); i++ {
		if s[i] >= 0x80 {
			return strings.Contains(strings.ToLower(s), lowerNeedle)
		}
	}
	return false
}

func hasPrefixFold(s, lowerPrefix string, prefixASCII bool) bool {
	if !prefixASCII {
		return strings.HasPrefix(strings.ToLower(s), lowerPrefix)
	}
	n := len(lowerPrefix)
	if len(s) < n {
		return false
	}
	for i := 0; i < n; i++ {
		c := s[i]
		if c >= 0x80 {
			return strings.HasPrefix(strings.ToLower(s), lowerPrefix)
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func hasSuffixFold(s, lowerSuffix string, suffixASCII bool) bool {
	if !suffixASCII {
		return strings.HasSuffix(strings.ToLower(s), lowerSuffix)
	}
	n := len(lowerSuffix)
	if len(s) < n {
		return false
	}
	off := len(s) - n
	for i := 0; i < n; i++ {
		c := s[off+i]
		if c >= 0x80 {
			return strings.HasSuffix(strings.ToLower(s), lowerSuffix)
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerSuffix[i] {
			return false
		}
	}
	return true
}

func validateAndCompileSigmaRegex(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > maxRegexPatternLen {
		return nil, fmt.Errorf("regex pattern length %d exceeds limit %d", len(pattern), maxRegexPatternLen)
	}
	ast, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, fmt.Errorf("invalid regex %q: %w", pattern, err)
	}
	ops, depth := inspectSigmaRegexAST(ast, 1)
	if depth > maxSigmaRegexDepth {
		return nil, fmt.Errorf("regex nesting depth %d exceeds limit (%d)", depth, maxSigmaRegexDepth)
	}
	if ops > maxSigmaRegexOps {
		return nil, fmt.Errorf("regex complexity %d ops exceeds limit (%d)", ops, maxSigmaRegexOps)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid regex %q: %w", pattern, err)
	}
	return re, nil
}

func inspectSigmaRegexAST(re *syntax.Regexp, depth int) (ops int, maxDepth int) {
	if re == nil {
		return 0, depth
	}
	ops = 1
	maxDepth = depth
	for _, sub := range re.Sub {
		subOps, subDepth := inspectSigmaRegexAST(sub, depth+1)
		ops += subOps
		if subDepth > maxDepth {
			maxDepth = subDepth
		}
	}
	return ops, maxDepth
}
