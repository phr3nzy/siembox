package storage

import (
	"errors"
	"net/netip"
	"strconv"
	"unsafe"
)

const (
	clpEscByte  = byte(0x10)
	clpIntByte  = byte(0x11)
	clpStrByte  = byte(0x12)
	clpIPv4Byte = byte(0x13)
)

var (
	errCLPCorruptTemplate = errors.New("storage: corrupt CLP template")
	errCLPVarUnderflow    = errors.New("storage: CLP variable count mismatch")
)

// CLPRecord holds the shredded representation of a log body:
// a template containing placeholder bytes (0x11=int64, 0x12=string, 0x13=ipv4, 0x10=escape)
// plus typed variable slices in encounter order.
type CLPRecord struct {
	Template string
	SVars    []string
	IVars    []int64
	IPVars   []uint32
}

// clpScratch provides reusable buffers to encode CLP records with minimal allocations.
type clpScratch struct {
	tmpl       []byte
	sVars      []string
	iVars      []int64
	ipVars     []uint32
	tmplIntern map[string]string
}

// clpArenaRow holds indices into a flat clpArena so encoding N rows does 0 per-row slice allocations.
type clpArenaRow struct {
	Template string
	SOff     uint32
	SLen     uint16
	IOff     uint32
	ILen     uint16
	IPOff    uint32
	IPLen    uint16
}

type clpArena struct {
	rows   []clpArenaRow
	sVars  []string
	iVars  []int64
	ipVars []uint32
}

func (a *clpArena) reset(n int) {
	a.rows = a.rows[:0]
	if cap(a.rows) < n {
		a.rows = make([]clpArenaRow, 0, n)
	}
	a.sVars = a.sVars[:0]
	a.iVars = a.iVars[:0]
	a.ipVars = a.ipVars[:0]
}

func (a *clpArena) encodeRow(body string, staticHeaderNames bool, sc *clpScratch) clpArenaRow {
	sc.tmpl = sc.tmpl[:0]
	sc.sVars = sc.sVars[:0]
	sc.iVars = sc.iVars[:0]
	sc.ipVars = sc.ipVars[:0]

	if len(body) > 0 && body[0] == '{' {
		encodeCLPJSON(body, staticHeaderNames, sc)
	} else {
		encodeCLPText(body, sc)
	}

	var tmpl string
	if sc.tmplIntern != nil {
		var ok bool
		tmpl, ok = sc.tmplIntern[string(sc.tmpl)]
		if !ok {
			tmpl = string(sc.tmpl)
			if len(sc.tmplIntern) < 4096 {
				sc.tmplIntern[tmpl] = tmpl
			}
		}
	} else {
		tmpl = string(sc.tmpl)
	}

	sOff := uint32(len(a.sVars))
	a.sVars = append(a.sVars, sc.sVars...)
	iOff := uint32(len(a.iVars))
	a.iVars = append(a.iVars, sc.iVars...)
	ipOff := uint32(len(a.ipVars))
	a.ipVars = append(a.ipVars, sc.ipVars...)

	row := clpArenaRow{
		Template: tmpl,
		SOff:     sOff,
		SLen:     uint16(len(sc.sVars)),
		IOff:     iOff,
		ILen:     uint16(len(sc.iVars)),
		IPOff:    ipOff,
		IPLen:    uint16(len(sc.ipVars)),
	}
	a.rows = append(a.rows, row)
	return row
}

func appendCLPLiteralByte(dst []byte, b byte) []byte {
	if b >= clpEscByte && b <= clpIPv4Byte {
		return append(dst, clpEscByte, b)
	}
	return append(dst, b)
}

func appendCLPLiteralBytes(dst []byte, s string) []byte {
	// Fast scan for 0x10..0x13; most strings have none.
	for i := 0; i < len(s); i++ {
		if s[i] >= clpEscByte && s[i] <= clpIPv4Byte {
			start := 0
			for j := 0; j < len(s); j++ {
				b := s[j]
				if b >= clpEscByte && b <= clpIPv4Byte {
					if j > start {
						dst = append(dst, s[start:j]...)
					}
					dst = append(dst, clpEscByte, b)
					start = j + 1
				}
			}
			if start < len(s) {
				dst = append(dst, s[start:]...)
			}
			return dst
		}
	}
	return append(dst, s...)
}

// parseCanonicalInt64 returns (v, true) iff s is a canonical base-10 int64
// matching strconv.FormatInt(v, 10) byte-for-byte (no leading zeros, no -0, no +).
func parseCanonicalInt64(s string) (int64, bool) {
	n := len(s)
	if n == 0 || n > 20 {
		return 0, false
	}
	start := 0
	if s[0] == '-' {
		if n < 2 || s[1] < '1' || s[1] > '9' {
			return 0, false
		}
		start = 2
	} else {
		if s[0] == '0' {
			if n == 1 {
				return 0, true
			}
			return 0, false
		}
		if s[0] < '1' || s[0] > '9' {
			return 0, false
		}
		start = 1
	}
	for i := start; i < n; i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// parseCanonicalIPv4 returns (beUint32, true) iff s is a canonical dotted-quad IPv4
// address with no leading zeros, matching netip.AddrFrom4(...).String() byte-for-byte.
func parseCanonicalIPv4(s string) (uint32, bool) {
	n := len(s)
	if n < 7 || n > 15 {
		return 0, false
	}
	var octets [4]byte
	pos := 0
	for oct := 0; oct < 4; oct++ {
		if pos >= n {
			return 0, false
		}
		c0 := s[pos]
		if c0 < '0' || c0 > '9' {
			return 0, false
		}
		var val int
		if c0 == '0' {
			pos++
			val = 0
		} else {
			val = int(c0 - '0')
			pos++
			for digits := 1; digits < 3 && pos < n; digits++ {
				c := s[pos]
				if c < '0' || c > '9' {
					break
				}
				val = val*10 + int(c-'0')
				pos++
			}
			if val > 255 {
				return 0, false
			}
		}
		octets[oct] = byte(val)
		if oct < 3 {
			if pos >= n || s[pos] != '.' {
				return 0, false
			}
			pos++
		}
	}
	if pos != n {
		return 0, false
	}
	v := uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3])
	return v, true
}

func appendIPv4(dst []byte, v uint32) []byte {
	dst = strconv.AppendUint(dst, uint64(byte(v>>24)), 10)
	dst = append(dst, '.')
	dst = strconv.AppendUint(dst, uint64(byte(v>>16)), 10)
	dst = append(dst, '.')
	dst = strconv.AppendUint(dst, uint64(byte(v>>8)), 10)
	dst = append(dst, '.')
	dst = strconv.AppendUint(dst, uint64(byte(v)), 10)
	return dst
}

// formatIPv4 converts a big-endian uint32 IPv4 to canonical dotted-quad string via netip.AddrFrom4.
func formatIPv4(v uint32) string {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String()
}

// EncodeCLP shreds body into a lossless CLP template and typed variable slices.
func EncodeCLP(body string) CLPRecord {
	var sc clpScratch
	return encodeCLPOpts(body, true, &sc)
}

func encodeCLPOpts(body string, staticHeaderNames bool, sc *clpScratch) CLPRecord {
	sc.tmpl = sc.tmpl[:0]
	sc.sVars = sc.sVars[:0]
	sc.iVars = sc.iVars[:0]
	sc.ipVars = sc.ipVars[:0]

	if len(body) > 0 && body[0] == '{' {
		encodeCLPJSON(body, staticHeaderNames, sc)
	} else {
		encodeCLPText(body, sc)
	}

	var sOut []string
	if len(sc.sVars) > 0 {
		sOut = make([]string, len(sc.sVars))
		copy(sOut, sc.sVars)
	}
	var iOut []int64
	if len(sc.iVars) > 0 {
		iOut = make([]int64, len(sc.iVars))
		copy(iOut, sc.iVars)
	}
	var ipOut []uint32
	if len(sc.ipVars) > 0 {
		ipOut = make([]uint32, len(sc.ipVars))
		copy(ipOut, sc.ipVars)
	}
	return CLPRecord{
		Template: string(sc.tmpl),
		SVars:    sOut,
		IVars:    iOut,
		IPVars:   ipOut,
	}
}

func isASCIIPrintableNoQuoteEscape(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '\\' || c == '"' {
			return false
		}
	}
	return true
}

func isJSONWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func isJSONNumberByte(b byte) bool {
	return (b >= '0' && b <= '9') || b == '-' || b == '+' || b == '.' || b == 'e' || b == 'E'
}

func encodeCLPJSON(s string, staticHeaderNames bool, sc *clpScratch) {
	n := len(s)
	pos := 0
	lastKey := ""

	for pos < n {
		b := s[pos]
		if b == '"' {
			// Scan until unescaped closing quote.
			start := pos + 1
			j := start
			for j < n {
				c := s[j]
				if c == '\\' {
					j += 2
					continue
				}
				if c == '"' {
					break
				}
				j++
			}
			if j >= n {
				// Unterminated quote: emit rest verbatim (escaped) so malformed JSON stays 100% lossless.
				sc.tmpl = appendCLPLiteralBytes(sc.tmpl, s[pos:])
				return
			}
			inner := s[start:j]
			// Look ahead past whitespace for ':' to distinguish object key from value.
			k := j + 1
			for k < n && isJSONWhitespace(s[k]) {
				k++
			}
			if k < n && s[k] == ':' {
				// Object key: keep key in template.
				sc.tmpl = append(sc.tmpl, '"')
				sc.tmpl = appendCLPLiteralBytes(sc.tmpl, inner)
				sc.tmpl = append(sc.tmpl, '"')
				lastKey = inner
				pos = j + 1
				continue
			}

			// String value.
			if staticHeaderNames && lastKey == "name" && len(inner) > 0 && len(inner) <= 48 && !tokenHasDigit(inner) && isASCIIPrintableNoQuoteEscape(inner) {
				sc.tmpl = append(sc.tmpl, '"')
				sc.tmpl = append(sc.tmpl, inner...)
				sc.tmpl = append(sc.tmpl, '"')
				lastKey = ""
				pos = j + 1
				continue
			}
			lastKey = ""
			sc.tmpl = append(sc.tmpl, '"')
			if ip, ok := parseCanonicalIPv4(inner); ok {
				sc.tmpl = append(sc.tmpl, clpIPv4Byte)
				sc.ipVars = append(sc.ipVars, ip)
			} else {
				sc.tmpl = append(sc.tmpl, clpStrByte)
				sc.sVars = append(sc.sVars, inner)
			}
			sc.tmpl = append(sc.tmpl, '"')
			pos = j + 1
			continue
		}

		// JSON number token outside strings: starts with '-' or '0'..'9'.
		if b == '-' || (b >= '0' && b <= '9') {
			// Ensure preceded by JSON delimiter or start (avoid corrupting weird malformed tokens).
			prevOK := pos == 0
			if !prevOK {
				pb := s[pos-1]
				prevOK = isJSONWhitespace(pb) || pb == ':' || pb == ',' || pb == '['
			}
			if prevOK {
				j := pos + 1
				for j < n && isJSONNumberByte(s[j]) {
					j++
				}
				if j < n && (isASCIIAlnum(s[j]) || s[j] == '_') {
					// Malformed token like 123xyz: advance past alphanumeric run and emit verbatim.
					for j < n && (isASCIIAlnum(s[j]) || s[j] == '_') {
						j++
					}
					sc.tmpl = appendCLPLiteralBytes(sc.tmpl, s[pos:j])
					lastKey = ""
					pos = j
					continue
				}
				tok := s[pos:j]
				if iv, ok := parseCanonicalInt64(tok); ok {
					sc.tmpl = append(sc.tmpl, clpIntByte)
					sc.iVars = append(sc.iVars, iv)
				} else {
					sc.tmpl = append(sc.tmpl, clpStrByte)
					sc.sVars = append(sc.sVars, tok)
				}
				lastKey = ""
				pos = j
				continue
			}
		}

		if b != ':' && !isJSONWhitespace(b) {
			lastKey = ""
		}
		sc.tmpl = appendCLPLiteralByte(sc.tmpl, b)
		pos++
	}
}

func isPlainTextDelim(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '=', ',', ';', '(', ')', '[', ']', '{', '}', '"', '\'', '/':
		return true
	default:
		return false
	}
}

func tokenHasDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

func encodeCLPText(s string, sc *clpScratch) {
	n := len(s)
	pos := 0
	for pos < n {
		if isPlainTextDelim(s[pos]) {
			sc.tmpl = appendCLPLiteralByte(sc.tmpl, s[pos])
			pos++
			continue
		}
		afterEq := pos > 0 && s[pos-1] == '='
		start := pos
		for pos < n && !isPlainTextDelim(s[pos]) {
			pos++
		}
		tok := s[start:pos]
		if ip, ok := parseCanonicalIPv4(tok); ok {
			sc.tmpl = append(sc.tmpl, clpIPv4Byte)
			sc.ipVars = append(sc.ipVars, ip)
		} else if iv, ok := parseCanonicalInt64(tok); ok {
			sc.tmpl = append(sc.tmpl, clpIntByte)
			sc.iVars = append(sc.iVars, iv)
		} else if afterEq || tokenHasDigit(tok) {
			sc.tmpl = append(sc.tmpl, clpStrByte)
			sc.sVars = append(sc.sVars, tok)
		} else {
			sc.tmpl = appendCLPLiteralBytes(sc.tmpl, tok)
		}
	}
}

// DecodeCLP reconstructs the exact original log body from tmpl and variable slices.
func DecodeCLP(tmpl string, sVars []string, iVars []int64, ipVars []uint32) (string, error) {
	var buf []byte
	out, err := appendDecodedCLP(buf, tmpl, sVars, iVars, ipVars)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func appendDecodedCLP(dst []byte, tmpl string, sVars []string, iVars []int64, ipVars []uint32) ([]byte, error) {
	est := len(tmpl) + len(sVars)*12 + len(iVars)*8 + len(ipVars)*15
	if cap(dst)-len(dst) < est {
		grown := make([]byte, len(dst), len(dst)+est)
		copy(grown, dst)
		dst = grown
	}

	var si, ii, ipi int
	n := len(tmpl)
	litStart := 0
	for i := 0; i < n; i++ {
		b := tmpl[i]
		if b < clpEscByte || b > clpIPv4Byte {
			continue
		}
		if i > litStart {
			dst = append(dst, tmpl[litStart:i]...)
		}
		switch b {
		case clpEscByte:
			i++
			if i >= n {
				return nil, errCLPCorruptTemplate
			}
			dst = append(dst, tmpl[i])
		case clpIntByte:
			if ii >= len(iVars) {
				return nil, errCLPVarUnderflow
			}
			dst = strconv.AppendInt(dst, iVars[ii], 10)
			ii++
		case clpStrByte:
			if si >= len(sVars) {
				return nil, errCLPVarUnderflow
			}
			dst = append(dst, sVars[si]...)
			si++
		case clpIPv4Byte:
			if ipi >= len(ipVars) {
				return nil, errCLPVarUnderflow
			}
			dst = appendIPv4(dst, ipVars[ipi])
			ipi++
		}
		litStart = i + 1
	}
	if litStart < n {
		dst = append(dst, tmpl[litStart:]...)
	}
	if si != len(sVars) || ii != len(iVars) || ipi != len(ipVars) {
		return nil, errCLPVarUnderflow
	}
	return dst, nil
}

type clpTmplOp struct {
	lit string
	op  byte // 0 = literal string, clpIntByte, clpStrByte, clpIPv4Byte
}

type compiledCLPTmpl struct {
	ops    []clpTmplOp
	minCap int
}

func compileCLPTemplate(tmpl string) *compiledCLPTmpl {
	var ops []clpTmplOp
	var litBuf []byte
	n := len(tmpl)
	litStart := 0
	flushLit := func(end int) {
		if end > litStart {
			if len(litBuf) > 0 {
				litBuf = append(litBuf, tmpl[litStart:end]...)
				ops = append(ops, clpTmplOp{lit: string(litBuf)})
				litBuf = litBuf[:0]
			} else {
				ops = append(ops, clpTmplOp{lit: tmpl[litStart:end]})
			}
		} else if len(litBuf) > 0 {
			ops = append(ops, clpTmplOp{lit: string(litBuf)})
			litBuf = litBuf[:0]
		}
	}

	minCap := 0
	for i := 0; i < n; i++ {
		b := tmpl[i]
		if b < clpEscByte || b > clpIPv4Byte {
			continue
		}
		if b == clpEscByte {
			if i > litStart {
				litBuf = append(litBuf, tmpl[litStart:i]...)
			}
			i++
			if i >= n {
				// Invalid trailing escape; handled at decode time as error.
				return nil
			}
			litBuf = append(litBuf, tmpl[i])
			litStart = i + 1
			minCap++
			continue
		}
		if i > litStart {
			minCap += i - litStart
		}
		flushLit(i)
		ops = append(ops, clpTmplOp{op: b})
		litStart = i + 1
	}
	if litStart < n {
		minCap += n - litStart
	}
	flushLit(n)
	return &compiledCLPTmpl{ops: ops, minCap: minCap}
}

func appendDecodedCompiledCLP(dst []byte, ct *compiledCLPTmpl, sVars []string, iVars []int64, ipVars []uint32) ([]byte, error) {
	var si, ii, ipi int
	for _, op := range ct.ops {
		switch op.op {
		case 0:
			dst = append(dst, op.lit...)
		case clpIntByte:
			if ii >= len(iVars) {
				return nil, errCLPVarUnderflow
			}
			dst = strconv.AppendInt(dst, iVars[ii], 10)
			ii++
		case clpStrByte:
			if si >= len(sVars) {
				return nil, errCLPVarUnderflow
			}
			dst = append(dst, sVars[si]...)
			si++
		case clpIPv4Byte:
			if ipi >= len(ipVars) {
				return nil, errCLPVarUnderflow
			}
			dst = appendIPv4(dst, ipVars[ipi])
			ipi++
		}
	}
	if si != len(sVars) || ii != len(iVars) || ipi != len(ipVars) {
		return nil, errCLPVarUnderflow
	}
	return dst, nil
}

// clpBodySlab allocates immutable 256 KiB byte chunks so thousands of decoded Body strings
// share a handful of GC-tracked slabs without per-row string heap allocations.
type clpBodySlab struct {
	buf []byte
}

func (s *clpBodySlab) allocString(ct *compiledCLPTmpl, tmpl string, sVars []string, iVars []int64, ipVars []uint32) (string, error) {
	est := len(tmpl) + len(sVars)*16 + len(iVars)*12 + len(ipVars)*15 + 32
	if ct != nil {
		est = ct.minCap + len(sVars)*16 + len(iVars)*12 + len(ipVars)*15 + 32
	}
	const defaultSlabCap = 256 << 10
	if cap(s.buf)-len(s.buf) < est {
		slabCap := defaultSlabCap
		if est > slabCap {
			slabCap = est
		}
		s.buf = make([]byte, 0, slabCap)
	}
	start := len(s.buf)
	var err error
	if ct != nil {
		s.buf, err = appendDecodedCompiledCLP(s.buf, ct, sVars, iVars, ipVars)
	} else {
		s.buf, err = appendDecodedCLP(s.buf, tmpl, sVars, iVars, ipVars)
	}
	if err != nil {
		return "", err
	}
	end := len(s.buf)
	if end == start {
		return "", nil
	}
	// If append reallocated s.buf (e.g. a huge variable > est), start is still valid in the new s.buf!
	// And s.buf is only ever appended to up to cap, then replaced with a brand new backing array.
	return unsafe.String(&s.buf[start], end-start), nil
}
