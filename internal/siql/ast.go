package siql

import (
	"net/netip"
	"regexp"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

const (
	// DefaultLimit is applied when neither the query nor QueryRequest specifies a limit.
	DefaultLimit = 500
	// MaxLimit caps the maximum number of output rows a single query may return.
	MaxLimit = 10000
	// MaxGroups caps distinct aggregation buckets in stats to bound memory usage.
	MaxGroups = 20000
	// MaxRegexLen bounds RE2 regex pattern length to prevent pathological compilation.
	MaxRegexLen = 512

	maxRegexDepth = 16
	maxRegexOps   = 256
)

// QueryAST is the parsed representation of a piped SiQL query.
type QueryAST struct {
	Source model.SignalType
	Stages []Stage
}

// Stage represents a single piped SiQL operation.
type Stage interface {
	isStage()
}

// WhereStage filters rows matching a boolean expression.
type WhereStage struct {
	Expr Expr
}

func (WhereStage) isStage() {}

// SearchStage performs case-insensitive term/phrase search on primary text + Attrs.
type SearchStage struct {
	Expr SearchExpr
}

func (SearchStage) isStage() {}

// ParseStage extracts named fields from a target string field using a pattern.
type ParseStage struct {
	Field   string
	Pattern string
	Regex   *regexp.Regexp
	Fields  []string // ordered by submatch index (1-based => index i-1); "" for unnamed '*'
}

func (ParseStage) isStage() {}

// JSONStage parses a JSON object from a target field into row fields.
type JSONStage struct {
	Field string
}

func (JSONStage) isStage() {}

// AggSpec describes one aggregation inside a stats stage.
type AggSpec struct {
	Func    string // count, sum, avg, min, max, dc, p50, p95, p99, rate
	Field   string
	Alias   string
	ColName string
}

// GroupBySpec describes a grouping key or time bin inside a stats stage.
type GroupBySpec struct {
	Field   string
	IsBin   bool
	BinDur  time.Duration
	Alias   string
	ColName string
}

// StatsStage aggregates rows into groups and computes summary metrics.
type StatsStage struct {
	Aggs    []AggSpec
	GroupBy []GroupBySpec
}

func (StatsStage) isStage() {}

// SortKey defines one ordering term in a sort stage.
type SortKey struct {
	Field string
	Desc  bool
}

// SortStage orders rows by one or more keys.
type SortStage struct {
	Keys []SortKey
}

func (SortStage) isStage() {}

// LimitStage caps the number of returned rows.
type LimitStage struct {
	Limit int
}

func (LimitStage) isStage() {}

// FieldsStage projects output rows to the specified column list.
type FieldsStage struct {
	Fields []string
}

func (FieldsStage) isStage() {}

// Expr represents a filter/scalar expression inside where.
type Expr interface {
	isExpr()
}

// BinaryLogicExpr represents `Left and Right` or `Left or Right`.
type BinaryLogicExpr struct {
	Op    string // "and" or "or"
	Left  Expr
	Right Expr
}

func (BinaryLogicExpr) isExpr() {}

// NotExpr represents `not Expr`.
type NotExpr struct {
	Expr Expr
}

func (NotExpr) isExpr() {}

// CompareExpr represents binary comparisons and string/regex predicates.
type CompareExpr struct {
	Op    string // ==, !=, <, <=, >, >=, contains, startswith, endswith, matches
	Left  Expr
	Right Expr
	Regex *regexp.Regexp
}

func (CompareExpr) isExpr() {}

// InExpr represents `Left [not] in (Values...)`.
type InExpr struct {
	Negate bool
	Left   Expr
	Values []Expr
}

func (InExpr) isExpr() {}

// CIDRExpr represents `cidr(Field, "prefix")`.
type CIDRExpr struct {
	Field   Expr
	Prefix  netip.Prefix
	RawCIDR string
}

func (CIDRExpr) isExpr() {}

// ArithExpr represents `Left + Right` or `Left - Right`.
type ArithExpr struct {
	Op    string // "+" or "-"
	Left  Expr
	Right Expr
}

func (ArithExpr) isExpr() {}

// UnaryMinusExpr represents `-Expr`.
type UnaryMinusExpr struct {
	Expr Expr
}

func (UnaryMinusExpr) isExpr() {}

// NowExpr represents `now()`.
type NowExpr struct{}

func (NowExpr) isExpr() {}

// FieldExpr represents a field or attribute path lookup.
type FieldExpr struct {
	Path string
}

func (FieldExpr) isExpr() {}

// LiteralExpr holds a constant string, int64, float64, bool, duration, or nil.
type LiteralExpr struct {
	Value      any
	IsDuration bool
}

func (LiteralExpr) isExpr() {}

// SearchExpr represents a boolean tree inside a search stage.
type SearchExpr interface {
	isSearchExpr()
}

// SearchLogicExpr combines search terms with `and` or `or`.
type SearchLogicExpr struct {
	Op    string // "and" or "or"
	Left  SearchExpr
	Right SearchExpr
}

func (SearchLogicExpr) isSearchExpr() {}

// SearchNotExpr negates a search subexpression.
type SearchNotExpr struct {
	Expr SearchExpr
}

func (SearchNotExpr) isSearchExpr() {}

// SearchTermExpr matches a case-insensitive term or phrase.
type SearchTermExpr struct {
	Term string
}

func (SearchTermExpr) isSearchExpr() {}
