package siql

import (
	"fmt"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

const (
	maxQueryBytes = 16 << 10 // 16 KiB
	maxExprDepth  = 64
)

type parser struct {
	tokens []token
	pos    int
	depth  int
}

func (p *parser) enterExpr(tok token) error {
	p.depth++
	if p.depth > maxExprDepth {
		p.depth--
		return p.syntaxErr(tok, "expression nesting depth exceeds limit (%d)", maxExprDepth)
	}
	return nil
}

func (p *parser) leaveExpr() {
	p.depth--
}

func newParser(tokens []token) *parser {
	return &parser{tokens: tokens}
}

func (p *parser) peek() token {
	if p.pos >= len(p.tokens) {
		return token{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *parser) peekN(offset int) token {
	idx := p.pos + offset
	if idx < 0 || idx >= len(p.tokens) {
		return token{kind: tokEOF}
	}
	return p.tokens[idx]
}

func (p *parser) next() token {
	t := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return t
}

func (p *parser) syntaxErr(tok token, format string, args ...any) error {
	if tok.line <= 0 {
		tok.line = 1
	}
	if tok.col <= 0 {
		tok.col = 1
	}
	return fmt.Errorf("siql: %d:%d: %s", tok.line, tok.col, fmt.Sprintf(format, args...))
}

func (p *parser) matchIdentFold(kw string) bool {
	t := p.peek()
	return t.kind == tokIdent && strings.EqualFold(t.val, kw)
}

func (p *parser) consumeIdentFold(kw string) bool {
	if p.matchIdentFold(kw) {
		p.next()
		return true
	}
	return false
}

// Parse lexes and parses a SiQL query into a validated QueryAST.
func Parse(query string) (*QueryAST, error) {
	if len(query) > maxQueryBytes {
		return nil, fmt.Errorf("siql: 1:1: query exceeds max length (%d > %d bytes)", len(query), maxQueryBytes)
	}
	if strings.TrimSpace(query) == "" {
		return nil, fmt.Errorf("siql: 1:1: query must not be empty")
	}
	tokens, err := lex(query)
	if err != nil {
		return nil, err
	}
	p := newParser(tokens)
	return p.parseQuery()
}

// CompileFilter compiles a standalone SiQL `where` expression (or empty string to match all)
// into a predicate matching model.LogRecord, model.SpanRecord, model.MetricPoint, or model.SecuritySignal.
func CompileFilter(signal model.SignalType, expr string) (func(any) bool, error) {
	if !signal.Valid() {
		return nil, fmt.Errorf("siql: invalid signal type %q", signal)
	}
	if len(expr) > maxQueryBytes {
		return nil, fmt.Errorf("siql: 1:1: filter exceeds max length (%d > %d bytes)", len(expr), maxQueryBytes)
	}
	if strings.TrimSpace(expr) == "" {
		return func(any) bool { return true }, nil
	}
	tokens, err := lex(expr)
	if err != nil {
		return nil, err
	}
	p := newParser(tokens)
	astExpr, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if tok := p.peek(); tok.kind != tokEOF {
		return nil, p.syntaxErr(tok, "unexpected token %q", tok.val)
	}

	return func(rec any) bool {
		row, ok := recordToEvalMap(signal, rec)
		if !ok {
			return false
		}
		return evalBoolExpr(astExpr, row, time.Now().UnixNano())
	}, nil
}

func (p *parser) parseQuery() (*QueryAST, error) {
	srcTok := p.peek()
	if srcTok.kind != tokIdent {
		return nil, p.syntaxErr(srcTok, "expected source (logs, spans, traces, metrics, signals, findings, stories, or audit), got %q", srcTok.val)
	}
	p.next()

	sig, err := parseSourceType(srcTok.val)
	if err != nil {
		return nil, p.syntaxErr(srcTok, "%v", err)
	}

	ast := &QueryAST{Source: sig}
	for p.peek().kind == tokPipe {
		p.next()
		stTok := p.peek()
		if stTok.kind == tokEOF {
			return nil, p.syntaxErr(stTok, "unexpected end of query after '|'")
		}
		if stTok.kind != tokIdent {
			return nil, p.syntaxErr(stTok, "expected stage name after '|', got %q", stTok.val)
		}
		p.next()

		var stage Stage
		switch strings.ToLower(stTok.val) {
		case "where":
			stage, err = p.parseWhereStage()
		case "search":
			stage, err = p.parseSearchStage()
		case "parse":
			stage, err = p.parseParseStage()
		case "json":
			stage, err = p.parseJSONStage()
		case "stats":
			stage, err = p.parseStatsStage()
		case "sort":
			stage, err = p.parseSortStage()
		case "limit":
			stage, err = p.parseLimitStage()
		case "fields":
			stage, err = p.parseFieldsStage()
		default:
			return nil, p.syntaxErr(stTok, "unknown stage %q", stTok.val)
		}
		if err != nil {
			return nil, err
		}
		ast.Stages = append(ast.Stages, stage)
	}

	if tok := p.peek(); tok.kind != tokEOF {
		return nil, p.syntaxErr(tok, "unexpected token %q (expected '|')", tok.val)
	}
	return ast, nil
}

func parseSourceType(raw string) (model.SignalType, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "logs", "log":
		return model.SignalLogs, nil
	case "spans", "span", "traces", "trace":
		return model.SignalSpans, nil
	case "metrics", "metric":
		return model.SignalMetrics, nil
	case "signals", "signal":
		return model.SignalSecurity, nil
	case "findings", "finding", "scans", "scan":
		return model.SignalFindings, nil
	case "stories", "story":
		return model.SignalStories, nil
	case "audit", "audit_log", "audit_logs":
		return model.SignalAudit, nil
	default:
		return "", fmt.Errorf("unknown source %q (expected logs, spans, traces, metrics, signals, findings, stories, or audit)", raw)
	}
}

func (p *parser) parseWhereStage() (Stage, error) {
	expr, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	return WhereStage{Expr: expr}, nil
}

func (p *parser) parseSearchStage() (Stage, error) {
	expr, err := p.parseSearchOr()
	if err != nil {
		return nil, err
	}
	return SearchStage{Expr: expr}, nil
}

func (p *parser) parseSearchOr() (SearchExpr, error) {
	left, err := p.parseSearchAnd()
	if err != nil {
		return nil, err
	}
	for p.consumeIdentFold("or") {
		right, err := p.parseSearchAnd()
		if err != nil {
			return nil, err
		}
		left = SearchLogicExpr{Op: "or", Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseSearchAnd() (SearchExpr, error) {
	left, err := p.parseSearchNot()
	if err != nil {
		return nil, err
	}
	for p.consumeIdentFold("and") {
		right, err := p.parseSearchNot()
		if err != nil {
			return nil, err
		}
		left = SearchLogicExpr{Op: "and", Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseSearchNot() (SearchExpr, error) {
	if p.matchIdentFold("not") {
		tok := p.next()
		if err := p.enterExpr(tok); err != nil {
			return nil, err
		}
		defer p.leaveExpr()
		inner, err := p.parseSearchNot()
		if err != nil {
			return nil, err
		}
		return SearchNotExpr{Expr: inner}, nil
	}
	return p.parseSearchPrimary()
}

func (p *parser) parseSearchPrimary() (SearchExpr, error) {
	tok := p.peek()
	switch tok.kind {
	case tokLParen:
		p.next()
		if err := p.enterExpr(tok); err != nil {
			return nil, err
		}
		defer p.leaveExpr()
		inner, err := p.parseSearchOr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, p.syntaxErr(p.peek(), "expected ')' in search expression")
		}
		p.next()
		return inner, nil
	case tokString:
		p.next()
		return SearchTermExpr{Term: tok.val}, nil
	case tokIdent:
		if strings.EqualFold(tok.val, "and") || strings.EqualFold(tok.val, "or") || strings.EqualFold(tok.val, "not") {
			return nil, p.syntaxErr(tok, "unexpected keyword %q in search expression", tok.val)
		}
		p.next()
		return SearchTermExpr{Term: tok.val}, nil
	default:
		return nil, p.syntaxErr(tok, "expected search term or phrase, got %q", tok.val)
	}
}

func (p *parser) parseParseStage() (Stage, error) {
	field, err := p.parseFieldPath()
	if err != nil {
		return nil, err
	}
	patTok := p.peek()
	if patTok.kind != tokString {
		return nil, p.syntaxErr(patTok, "expected parse pattern string, got %q", patTok.val)
	}
	p.next()

	var aliases []string
	if p.consumeIdentFold("as") {
		for {
			al, err := p.parseFieldPath()
			if err != nil {
				return nil, err
			}
			aliases = append(aliases, al)
			if p.peek().kind == tokComma {
				p.next()
				continue
			}
			break
		}
	}

	re, fields, err := compileParsePattern(patTok.val, aliases)
	if err != nil {
		return nil, p.syntaxErr(patTok, "%v", err)
	}
	return ParseStage{
		Field:   field,
		Pattern: patTok.val,
		Regex:   re,
		Fields:  fields,
	}, nil
}

func compileParsePattern(pattern string, aliases []string) (*regexp.Regexp, []string, error) {
	if len(pattern) > MaxRegexLen {
		return nil, nil, fmt.Errorf("parse pattern exceeds max length (%d)", MaxRegexLen)
	}

	type seg struct {
		isCapture bool
		isWild    bool
		fieldName string
		literal   string
	}

	var segs []seg
	var lit strings.Builder
	i := 0
	n := len(pattern)
	namedCount := 0
	wildCount := 0

	flushLit := func() {
		if lit.Len() > 0 {
			segs = append(segs, seg{literal: lit.String()})
			lit.Reset()
		}
	}

	for i < n {
		switch pattern[i] {
		case '<':
			closeIdx := strings.IndexByte(pattern[i+1:], '>')
			if closeIdx < 0 {
				return nil, nil, fmt.Errorf("unclosed '<' placeholder in parse pattern")
			}
			name := pattern[i+1 : i+1+closeIdx]
			if !isValidFieldPath(name) {
				return nil, nil, fmt.Errorf("invalid placeholder name %q in parse pattern", name)
			}
			flushLit()
			segs = append(segs, seg{isCapture: true, fieldName: name})
			namedCount++
			i = i + 1 + closeIdx + 1
		case '*':
			// Check whether the literal immediately before '*' ends with "<key>=".
			litStr := lit.String()
			if key, ok := trailingKVKey(litStr); ok {
				flushLit()
				segs = append(segs, seg{isCapture: true, fieldName: key})
				namedCount++
			} else {
				flushLit()
				segs = append(segs, seg{isWild: true})
				wildCount++
			}
			i++
		default:
			lit.WriteByte(pattern[i])
			i++
		}
	}
	flushLit()

	captureBareWildcards := false
	if len(aliases) > 0 {
		switch len(aliases) {
		case namedCount + wildCount:
			captureBareWildcards = true
		case namedCount:
			captureBareWildcards = false
		default:
			return nil, nil, fmt.Errorf("parse pattern has %d capture(s) but 'as' specifies %d field(s)", namedCount+wildCount, len(aliases))
		}
	}

	var reBuf strings.Builder
	reBuf.WriteString("(?s)")
	var fields []string
	aliasIdx := 0
	for idx, s := range segs {
		isLast := idx == len(segs)-1
		switch {
		case s.isCapture:
			name := s.fieldName
			if len(aliases) > 0 {
				name = aliases[aliasIdx]
				aliasIdx++
			}
			fields = append(fields, name)
			if isLast {
				reBuf.WriteString("(.*)")
			} else {
				reBuf.WriteString("(.*?)")
			}
		case s.isWild:
			if captureBareWildcards {
				fields = append(fields, aliases[aliasIdx])
				aliasIdx++
				if isLast {
					reBuf.WriteString("(.*)")
				} else {
					reBuf.WriteString("(.*?)")
				}
			} else {
				if isLast {
					reBuf.WriteString("(?:.*)")
				} else {
					reBuf.WriteString("(?:.*?)")
				}
			}
		default:
			reBuf.WriteString(regexp.QuoteMeta(s.literal))
		}
	}

	if len(fields) == 0 {
		return nil, nil, fmt.Errorf("parse pattern must define at least one named field (<name> or key=*)")
	}
	re, err := validateAndCompileRegex(reBuf.String())
	if err != nil {
		return nil, nil, err
	}
	return re, fields, nil
}

func trailingKVKey(s string) (string, bool) {
	if !strings.HasSuffix(s, "=") {
		return "", false
	}
	body := s[:len(s)-1]
	j := len(body)
	for j > 0 {
		ch := body[j-1]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' {
			j--
		} else {
			break
		}
	}
	cand := body[j:]
	if !isValidFieldPath(cand) {
		return "", false
	}
	return cand, true
}

func isValidFieldPath(s string) bool {
	if s == "" {
		return false
	}
	parts := strings.Split(s, ".")
	for _, part := range parts {
		if part == "" {
			return false
		}
		for i, r := range part {
			if i == 0 && !isIdentStart(r) {
				return false
			}
			if i > 0 && !isIdentPart(r) {
				return false
			}
		}
	}
	return true
}

func (p *parser) parseJSONStage() (Stage, error) {
	if p.peek().kind == tokPipe || p.peek().kind == tokEOF {
		return JSONStage{Field: "body"}, nil
	}
	field, err := p.parseFieldPath()
	if err != nil {
		return nil, err
	}
	return JSONStage{Field: field}, nil
}

func (p *parser) parseStatsStage() (Stage, error) {
	var aggs []AggSpec
	for {
		fnTok := p.peek()
		if fnTok.kind != tokIdent {
			return nil, p.syntaxErr(fnTok, "expected aggregation function, got %q", fnTok.val)
		}
		p.next()
		fn := strings.ToLower(fnTok.val)

		if p.peek().kind != tokLParen {
			return nil, p.syntaxErr(p.peek(), "expected '(' after aggregation %q", fnTok.val)
		}
		p.next()

		var field string
		if p.peek().kind != tokRParen {
			var err error
			field, err = p.parseFieldPath()
			if err != nil {
				return nil, err
			}
		}
		if p.peek().kind != tokRParen {
			return nil, p.syntaxErr(p.peek(), "expected ')' after aggregation argument")
		}
		p.next()

		switch fn {
		case "count", "rate":
			// field is optional for count() and rate()
		case "sum", "avg", "min", "max", "dc", "p50", "p95", "p99":
			if field == "" {
				return nil, p.syntaxErr(fnTok, "aggregation %s() requires a field argument", fn)
			}
		default:
			return nil, p.syntaxErr(fnTok, "unknown aggregation function %q", fnTok.val)
		}

		var alias string
		if p.consumeIdentFold("as") {
			alTok := p.peek()
			if alTok.kind != tokIdent {
				return nil, p.syntaxErr(alTok, "expected alias identifier after 'as', got %q", alTok.val)
			}
			p.next()
			alias = alTok.val
		}

		colName := alias
		if colName == "" {
			if fn == "count" && field == "" {
				colName = "count"
			} else if field == "" {
				colName = fn
			} else {
				colName = fn + "(" + field + ")"
			}
		}

		aggs = append(aggs, AggSpec{
			Func:    fn,
			Field:   field,
			Alias:   alias,
			ColName: colName,
		})

		if p.peek().kind == tokComma {
			p.next()
			continue
		}
		break
	}

	var groupBy []GroupBySpec
	if p.consumeIdentFold("by") {
		for {
			if p.matchIdentFold("bin") && p.peekN(1).kind == tokLParen {
				binTok := p.next()
				p.next() // '('
				tsField, err := p.parseFieldPath()
				if err != nil {
					return nil, err
				}
				if norm := strings.ToLower(tsField); norm != "ts" && norm != "timestamp" {
					return nil, p.syntaxErr(binTok, "bin() first argument must be ts or timestamp, got %q", tsField)
				}
				if p.peek().kind != tokComma {
					return nil, p.syntaxErr(p.peek(), "expected ',' inside bin(ts, <duration>)")
				}
				p.next()
				durTok := p.peek()
				if durTok.kind != tokDuration || durTok.durVal <= 0 {
					return nil, p.syntaxErr(durTok, "expected positive duration in bin(ts, <duration>), got %q", durTok.val)
				}
				p.next()
				if p.peek().kind != tokRParen {
					return nil, p.syntaxErr(p.peek(), "expected ')' after bin duration")
				}
				p.next()

				alias := ""
				if p.consumeIdentFold("as") {
					alTok := p.peek()
					if alTok.kind != tokIdent {
						return nil, p.syntaxErr(alTok, "expected alias after 'as', got %q", alTok.val)
					}
					p.next()
					alias = alTok.val
				}
				colName := alias
				if colName == "" {
					colName = tsField
				}
				groupBy = append(groupBy, GroupBySpec{
					Field:   tsField,
					IsBin:   true,
					BinDur:  durTok.durVal,
					Alias:   alias,
					ColName: colName,
				})
			} else {
				f, err := p.parseFieldPath()
				if err != nil {
					return nil, err
				}
				alias := ""
				if p.consumeIdentFold("as") {
					alTok := p.peek()
					if alTok.kind != tokIdent {
						return nil, p.syntaxErr(alTok, "expected alias after 'as', got %q", alTok.val)
					}
					p.next()
					alias = alTok.val
				}
				colName := alias
				if colName == "" {
					colName = f
				}
				groupBy = append(groupBy, GroupBySpec{
					Field:   f,
					Alias:   alias,
					ColName: colName,
				})
			}

			if p.peek().kind == tokComma {
				p.next()
				continue
			}
			break
		}
	}

	return StatsStage{Aggs: aggs, GroupBy: groupBy}, nil
}

func (p *parser) parseSortStage() (Stage, error) {
	// Accept `sort by <field> [asc|desc], ...` (and allow optional `by`).
	p.consumeIdentFold("by")

	var keys []SortKey
	for {
		f, err := p.parseFieldPath()
		if err != nil {
			return nil, err
		}
		desc := false
		if p.consumeIdentFold("desc") {
			desc = true
		} else {
			p.consumeIdentFold("asc")
		}
		keys = append(keys, SortKey{Field: f, Desc: desc})
		if p.peek().kind == tokComma {
			p.next()
			continue
		}
		break
	}
	return SortStage{Keys: keys}, nil
}

func (p *parser) parseLimitStage() (Stage, error) {
	tok := p.peek()
	if tok.kind == tokMinus {
		return nil, p.syntaxErr(tok, "limit must be a positive integer")
	}
	if tok.kind != tokInt {
		return nil, p.syntaxErr(tok, "expected positive integer after limit, got %q", tok.val)
	}
	p.next()
	if tok.intVal <= 0 {
		return nil, p.syntaxErr(tok, "limit must be > 0, got %d", tok.intVal)
	}
	const maxSiqlLimit = 1_000_000
	if tok.intVal > maxSiqlLimit {
		return nil, p.syntaxErr(tok, "limit must be <= %d, got %d", maxSiqlLimit, tok.intVal)
	}
	return LimitStage{Limit: int(tok.intVal)}, nil
}

func (p *parser) parseFieldsStage() (Stage, error) {
	var fields []string
	for {
		f, err := p.parseFieldPath()
		if err != nil {
			return nil, err
		}
		fields = append(fields, f)
		if p.peek().kind == tokComma {
			p.next()
			continue
		}
		break
	}
	return FieldsStage{Fields: fields}, nil
}

func (p *parser) parseFieldPath() (string, error) {
	tok := p.peek()
	if tok.kind != tokIdent {
		return "", p.syntaxErr(tok, "expected field identifier, got %q", tok.val)
	}
	p.next()
	var sb strings.Builder
	sb.WriteString(tok.val)
	for p.peek().kind == tokDot {
		p.next()
		part := p.peek()
		if part.kind != tokIdent {
			return "", p.syntaxErr(part, "expected identifier after '.', got %q", part.val)
		}
		p.next()
		sb.WriteByte('.')
		sb.WriteString(part.val)
	}
	return sb.String(), nil
}

// --- Expression Parser (for where & CompileFilter) ---

func (p *parser) parseExpr() (Expr, error) {
	return p.parseOr()
}

func (p *parser) parseOr() (Expr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.consumeIdentFold("or") {
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = BinaryLogicExpr{Op: "or", Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (Expr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.consumeIdentFold("and") {
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = BinaryLogicExpr{Op: "and", Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseNot() (Expr, error) {
	if p.matchIdentFold("not") {
		tok := p.next()
		if err := p.enterExpr(tok); err != nil {
			return nil, err
		}
		defer p.leaveExpr()
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return NotExpr{Expr: inner}, nil
	}
	return p.parseComparison()
}

func (p *parser) parseComparison() (Expr, error) {
	left, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}

	tok := p.peek()
	switch tok.kind {
	case tokAssign:
		return nil, p.syntaxErr(tok, "unexpected '=' (did you mean '=='?)")
	case tokEq, tokNeq, tokLt, tokLte, tokGt, tokGte:
		p.next()
		right, err := p.parseAdditive()
		if err != nil {
			return nil, err
		}
		return CompareExpr{Op: tok.val, Left: left, Right: right}, nil
	case tokIdent:
		lower := strings.ToLower(tok.val)
		if lower == "not" && p.peekN(1).kind == tokIdent && strings.EqualFold(p.peekN(1).val, "in") {
			p.next()
			p.next()
			vals, err := p.parseInList()
			if err != nil {
				return nil, err
			}
			return InExpr{Negate: true, Left: left, Values: vals}, nil
		}
		switch lower {
		case "in":
			p.next()
			vals, err := p.parseInList()
			if err != nil {
				return nil, err
			}
			return InExpr{Left: left, Values: vals}, nil
		case "contains", "startswith", "endswith":
			p.next()
			right, err := p.parseAdditive()
			if err != nil {
				return nil, err
			}
			return CompareExpr{Op: lower, Left: left, Right: right}, nil
		case "matches":
			p.next()
			patTok := p.peek()
			if patTok.kind != tokString {
				return nil, p.syntaxErr(patTok, "expected regex string literal after 'matches', got %q", patTok.val)
			}
			p.next()
			re, err := validateAndCompileRegex(patTok.val)
			if err != nil {
				return nil, p.syntaxErr(patTok, "%v", err)
			}
			return CompareExpr{
				Op:    "matches",
				Left:  left,
				Right: LiteralExpr{Value: patTok.val},
				Regex: re,
			}, nil
		}
	}
	return left, nil
}

func (p *parser) parseInList() ([]Expr, error) {
	if p.peek().kind != tokLParen {
		return nil, p.syntaxErr(p.peek(), "expected '(' after 'in'")
	}
	p.next()
	if p.peek().kind == tokRParen {
		return nil, p.syntaxErr(p.peek(), "empty 'in ()' list is not allowed")
	}
	var vals []Expr
	for {
		v, err := p.parseAdditive()
		if err != nil {
			return nil, err
		}
		vals = append(vals, v)
		if p.peek().kind == tokComma {
			p.next()
			continue
		}
		break
	}
	if p.peek().kind != tokRParen {
		return nil, p.syntaxErr(p.peek(), "expected ')' closing 'in' list")
	}
	p.next()
	return vals, nil
}

func (p *parser) parseAdditive() (Expr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokPlus || p.peek().kind == tokMinus {
		op := p.next().val
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = ArithExpr{Op: op, Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseUnary() (Expr, error) {
	if p.peek().kind == tokMinus {
		tok := p.next()
		if err := p.enterExpr(tok); err != nil {
			return nil, err
		}
		defer p.leaveExpr()
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return UnaryMinusExpr{Expr: inner}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (Expr, error) {
	tok := p.peek()
	switch tok.kind {
	case tokLParen:
		p.next()
		if err := p.enterExpr(tok); err != nil {
			return nil, err
		}
		defer p.leaveExpr()
		expr, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, p.syntaxErr(p.peek(), "expected ')'")
		}
		p.next()
		return expr, nil
	case tokString:
		p.next()
		return LiteralExpr{Value: tok.val}, nil
	case tokInt:
		p.next()
		return LiteralExpr{Value: tok.intVal}, nil
	case tokFloat:
		p.next()
		return LiteralExpr{Value: tok.floatVal}, nil
	case tokDuration:
		p.next()
		return LiteralExpr{Value: int64(tok.durVal), IsDuration: true}, nil
	case tokIdent:
		lower := strings.ToLower(tok.val)
		if lower == "true" {
			p.next()
			return LiteralExpr{Value: true}, nil
		}
		if lower == "false" {
			p.next()
			return LiteralExpr{Value: false}, nil
		}
		if lower == "null" || lower == "nil" {
			p.next()
			return LiteralExpr{Value: nil}, nil
		}
		if lower == "now" && p.peekN(1).kind == tokLParen {
			p.next()
			p.next()
			if p.peek().kind != tokRParen {
				return nil, p.syntaxErr(p.peek(), "now() takes no arguments")
			}
			p.next()
			return NowExpr{}, nil
		}
		if lower == "cidr" && p.peekN(1).kind == tokLParen {
			p.next()
			p.next()
			if err := p.enterExpr(tok); err != nil {
				return nil, err
			}
			defer p.leaveExpr()
			fieldExpr, err := p.parseAdditive()
			if err != nil {
				return nil, err
			}
			if p.peek().kind != tokComma {
				return nil, p.syntaxErr(p.peek(), "expected ',' in cidr(field, \"prefix\")")
			}
			p.next()
			cidrTok := p.peek()
			if cidrTok.kind != tokString {
				return nil, p.syntaxErr(cidrTok, "expected CIDR string literal in cidr(), got %q", cidrTok.val)
			}
			p.next()
			prefix, err := netip.ParsePrefix(strings.TrimSpace(cidrTok.val))
			if err != nil {
				return nil, p.syntaxErr(cidrTok, "invalid CIDR %q: %v", cidrTok.val, err)
			}
			if p.peek().kind != tokRParen {
				return nil, p.syntaxErr(p.peek(), "expected ')' after cidr arguments")
			}
			p.next()
			return CIDRExpr{Field: fieldExpr, Prefix: prefix, RawCIDR: cidrTok.val}, nil
		}
		if lower == "and" || lower == "or" || lower == "not" {
			return nil, p.syntaxErr(tok, "unexpected keyword %q in expression", tok.val)
		}
		path, err := p.parseFieldPath()
		if err != nil {
			return nil, err
		}
		return FieldExpr{Path: path}, nil
	default:
		return nil, p.syntaxErr(tok, "unexpected token %q in expression", tok.val)
	}
}

func validateAndCompileRegex(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > MaxRegexLen {
		return nil, fmt.Errorf("regex pattern exceeds max length (%d > %d)", len(pattern), MaxRegexLen)
	}
	ast, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, fmt.Errorf("invalid RE2 regex: %w", err)
	}
	ops, depth := inspectRegexAST(ast, 1)
	if depth > maxRegexDepth {
		return nil, fmt.Errorf("regex nesting depth %d exceeds limit (%d)", depth, maxRegexDepth)
	}
	if ops > maxRegexOps {
		return nil, fmt.Errorf("regex complexity %d ops exceeds limit (%d)", ops, maxRegexOps)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("compile RE2 regex: %w", err)
	}
	return re, nil
}

func inspectRegexAST(re *syntax.Regexp, depth int) (ops int, maxDepth int) {
	if re == nil {
		return 0, depth
	}
	ops = 1
	maxDepth = depth
	for _, sub := range re.Sub {
		subOps, subDepth := inspectRegexAST(sub, depth+1)
		ops += subOps
		if subDepth > maxDepth {
			maxDepth = subDepth
		}
	}
	return ops, maxDepth
}
