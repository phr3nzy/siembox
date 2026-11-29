package siql

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokIdent
	tokString
	tokInt
	tokFloat
	tokDuration
	tokPipe
	tokLParen
	tokRParen
	tokComma
	tokDot
	tokEq
	tokNeq
	tokLt
	tokLte
	tokGt
	tokGte
	tokAssign
	tokPlus
	tokMinus
)

type token struct {
	kind     tokenKind
	val      string
	intVal   int64
	floatVal float64
	durVal   time.Duration
	line     int
	col      int
}

func lex(input string) ([]token, error) {
	var tokens []token
	line := 1
	col := 1
	i := 0
	n := len(input)

	advance := func(size int) {
		for k := 0; k < size; k++ {
			if input[i+k] == '\n' {
				line++
				col = 1
			} else {
				col++
			}
		}
		i += size
	}

	for i < n {
		r, w := utf8.DecodeRuneInString(input[i:])
		if unicode.IsSpace(r) {
			advance(w)
			continue
		}

		// Line comment starting with '#'
		if r == '#' {
			for i < n && input[i] != '\n' {
				advance(1)
			}
			continue
		}

		tokLine, tokCol := line, col

		switch r {
		case '|':
			tokens = append(tokens, token{kind: tokPipe, val: "|", line: tokLine, col: tokCol})
			advance(1)
		case '(':
			tokens = append(tokens, token{kind: tokLParen, val: "(", line: tokLine, col: tokCol})
			advance(1)
		case ')':
			tokens = append(tokens, token{kind: tokRParen, val: ")", line: tokLine, col: tokCol})
			advance(1)
		case ',':
			tokens = append(tokens, token{kind: tokComma, val: ",", line: tokLine, col: tokCol})
			advance(1)
		case '.':
			tokens = append(tokens, token{kind: tokDot, val: ".", line: tokLine, col: tokCol})
			advance(1)
		case '+':
			tokens = append(tokens, token{kind: tokPlus, val: "+", line: tokLine, col: tokCol})
			advance(1)
		case '-':
			tokens = append(tokens, token{kind: tokMinus, val: "-", line: tokLine, col: tokCol})
			advance(1)
		case '=':
			if i+1 < n && input[i+1] == '=' {
				tokens = append(tokens, token{kind: tokEq, val: "==", line: tokLine, col: tokCol})
				advance(2)
			} else {
				tokens = append(tokens, token{kind: tokAssign, val: "=", line: tokLine, col: tokCol})
				advance(1)
			}
		case '!':
			if i+1 < n && input[i+1] == '=' {
				tokens = append(tokens, token{kind: tokNeq, val: "!=", line: tokLine, col: tokCol})
				advance(2)
			} else {
				return nil, fmt.Errorf("siql: %d:%d: unexpected '!' (did you mean '!=' or 'not'?)", tokLine, tokCol)
			}
		case '<':
			if i+1 < n && input[i+1] == '=' {
				tokens = append(tokens, token{kind: tokLte, val: "<=", line: tokLine, col: tokCol})
				advance(2)
			} else {
				tokens = append(tokens, token{kind: tokLt, val: "<", line: tokLine, col: tokCol})
				advance(1)
			}
		case '>':
			if i+1 < n && input[i+1] == '=' {
				tokens = append(tokens, token{kind: tokGte, val: ">=", line: tokLine, col: tokCol})
				advance(2)
			} else {
				tokens = append(tokens, token{kind: tokGt, val: ">", line: tokLine, col: tokCol})
				advance(1)
			}
		case '"', '\'':
			quote := byte(r)
			advance(1)
			var sb strings.Builder
			closed := false
			for i < n {
				ch := input[i]
				if ch == quote {
					advance(1)
					closed = true
					break
				}
				if ch == '\\' {
					advance(1)
					if i >= n {
						return nil, fmt.Errorf("siql: %d:%d: unterminated escape sequence in string literal", tokLine, tokCol)
					}
					esc := input[i]
					switch esc {
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					case 'r':
						sb.WriteByte('\r')
					case '\\', '"', '\'':
						sb.WriteByte(esc)
					default:
						// Preserve backslash for regex escapes like \d, \s, \w.
						sb.WriteByte('\\')
						sb.WriteByte(esc)
					}
					advance(1)
					continue
				}
				_, rw := utf8.DecodeRuneInString(input[i:])
				sb.WriteString(input[i : i+rw])
				advance(rw)
			}
			if !closed {
				return nil, fmt.Errorf("siql: %d:%d: unterminated string literal", tokLine, tokCol)
			}
			tokens = append(tokens, token{kind: tokString, val: sb.String(), line: tokLine, col: tokCol})
		default:
			if isDigit(r) {
				tok, err := lexNumberOrDuration(input, &i, &line, &col, tokLine, tokCol)
				if err != nil {
					return nil, err
				}
				tokens = append(tokens, tok)
			} else if isIdentStart(r) {
				start := i
				for i < n {
					ir, iw := utf8.DecodeRuneInString(input[i:])
					if !isIdentPart(ir) {
						break
					}
					advance(iw)
				}
				tokens = append(tokens, token{kind: tokIdent, val: input[start:i], line: tokLine, col: tokCol})
			} else {
				return nil, fmt.Errorf("siql: %d:%d: unexpected character %q", tokLine, tokCol, r)
			}
		}
	}

	tokens = append(tokens, token{kind: tokEOF, line: line, col: col})
	return tokens, nil
}

func lexNumberOrDuration(input string, idx, line, col *int, tokLine, tokCol int) (token, error) {
	n := len(input)
	start := *idx
	isFloat := false

	adv := func(sz int) {
		for k := 0; k < sz; k++ {
			if input[*idx+k] == '\n' {
				*line++
				*col = 1
			} else {
				*col++
			}
		}
		*idx += sz
	}

	for *idx < n && input[*idx] >= '0' && input[*idx] <= '9' {
		adv(1)
	}
	if *idx+1 < n && input[*idx] == '.' && input[*idx+1] >= '0' && input[*idx+1] <= '9' {
		isFloat = true
		adv(1)
		for *idx < n && input[*idx] >= '0' && input[*idx] <= '9' {
			adv(1)
		}
	}

	// Check for scientific notation only if not a duration unit like '15m' or '1e5'.
	if *idx < n && (input[*idx] == 'e' || input[*idx] == 'E') {
		next := *idx + 1
		if next < n && (input[next] == '+' || input[next] == '-' || (input[next] >= '0' && input[next] <= '9')) {
			isFloat = true
			adv(1)
			if *idx < n && (input[*idx] == '+' || input[*idx] == '-') {
				adv(1)
			}
			if *idx >= n || input[*idx] < '0' || input[*idx] > '9' {
				return token{}, fmt.Errorf("siql: %d:%d: invalid numeric exponent", tokLine, tokCol)
			}
			for *idx < n && input[*idx] >= '0' && input[*idx] <= '9' {
				adv(1)
			}
		}
	}

	numEnd := *idx
	numStr := input[start:numEnd]

	// Check for attached duration unit (e.g., 15m, 1h, 7d, 500ms).
	if *idx < n {
		r, _ := utf8.DecodeRuneInString(input[*idx:])
		if unicode.IsLetter(r) || r == '_' {
			unitStart := *idx
			for *idx < n {
				ur, uw := utf8.DecodeRuneInString(input[*idx:])
				if !unicode.IsLetter(ur) && !unicode.IsDigit(ur) && ur != '_' {
					break
				}
				adv(uw)
			}
			unit := input[unitStart:*idx]
			dur, err := parseDurationWithSuffix(numStr, unit)
			if err != nil {
				return token{}, fmt.Errorf("siql: %d:%d: %v", tokLine, tokCol, err)
			}
			return token{
				kind:   tokDuration,
				val:    input[start:*idx],
				durVal: dur,
				line:   tokLine,
				col:    tokCol,
			}, nil
		}
	}

	if isFloat {
		fv, err := strconv.ParseFloat(numStr, 64)
		if err != nil {
			return token{}, fmt.Errorf("siql: %d:%d: invalid float %q", tokLine, tokCol, numStr)
		}
		return token{kind: tokFloat, val: numStr, floatVal: fv, line: tokLine, col: tokCol}, nil
	}

	iv, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil {
		// Fall back to float64 if integer overflows int64.
		fv, ferr := strconv.ParseFloat(numStr, 64)
		if ferr != nil {
			return token{}, fmt.Errorf("siql: %d:%d: invalid integer %q", tokLine, tokCol, numStr)
		}
		return token{kind: tokFloat, val: numStr, floatVal: fv, line: tokLine, col: tokCol}, nil
	}
	return token{kind: tokInt, val: numStr, intVal: iv, line: tokLine, col: tokCol}, nil
}

func parseDurationWithSuffix(numStr, unit string) (time.Duration, error) {
	switch unit {
	case "ns", "us", "µs", "μs", "ms", "s", "m", "h":
		d, err := time.ParseDuration(numStr + unit)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", numStr+unit)
		}
		return d, nil
	case "d":
		v, err := strconv.ParseFloat(numStr, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", numStr+unit)
		}
		return time.Duration(v * float64(24*time.Hour)), nil
	case "w":
		v, err := strconv.ParseFloat(numStr, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", numStr+unit)
		}
		return time.Duration(v * float64(7*24*time.Hour)), nil
	default:
		return 0, fmt.Errorf("invalid duration unit %q in %q", unit, numStr+unit)
	}
}

func isDigit(r rune) bool {
	return r >= '0' && r <= '9'
}

func isIdentStart(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_'
}

func isIdentPart(r rune) bool {
	return isIdentStart(r) || (r >= '0' && r <= '9')
}
