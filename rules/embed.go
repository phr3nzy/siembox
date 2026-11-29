package rules

import "embed"

// BuiltinFS embeds the 20 curated Siembox Sigma and cross-signal correlation rules.
//
//go:embed builtin/*.yml
var BuiltinFS embed.FS
