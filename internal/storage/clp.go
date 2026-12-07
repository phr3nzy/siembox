package storage

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"
	"unsafe"
)

const (
	clpEscByte     = byte(0x10)
	clpIntByte     = byte(0x11)
	clpStrByte     = byte(0x12)
	clpIPv4Byte    = byte(0x13)
	clpStrRefByte  = byte(0x14)
	clpIntRefByte  = byte(0x15)
	clpIPv4RefByte = byte(0x16)
	clpHexByte     = byte(0x17)
	clpUUIDByte    = byte(0x18)
	clpHexRefByte  = byte(0x19)
	clpUUIDRefByte = byte(0x1a)
	clpMaxOpByte   = clpUUIDRefByte
	clpMaxBackref  = 32
)

func clpOpHasRefByte(b byte) bool {
	return b == clpStrRefByte || b == clpIntRefByte || b == clpIPv4RefByte || b == clpHexRefByte || b == clpUUIDRefByte
}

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
	HVars    []string
}

// clpScratch provides reusable buffers to encode CLP records with minimal allocations.
type clpScratch struct {
	tmpl       []byte
	sVars      []string
	iVars      []int64
	ipVars     []uint32
	hVars      []string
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
	HOff     uint32
	HLen     uint16
}

type clpArena struct {
	rows   []clpArenaRow
	sVars  []string
	iVars  []int64
	ipVars []uint32
	hVars  []string
}

func (a *clpArena) reset(n int) {
	a.rows = a.rows[:0]
	if cap(a.rows) < n {
		a.rows = make([]clpArenaRow, 0, n)
	}
	a.sVars = a.sVars[:0]
	a.iVars = a.iVars[:0]
	a.ipVars = a.ipVars[:0]
	a.hVars = a.hVars[:0]
}

func (a *clpArena) encodeRow(body string, staticHeaderNames bool, sc *clpScratch) clpArenaRow {
	sc.tmpl = sc.tmpl[:0]
	sc.sVars = sc.sVars[:0]
	sc.iVars = sc.iVars[:0]
	sc.ipVars = sc.ipVars[:0]
	sc.hVars = sc.hVars[:0]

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
	hOff := uint32(len(a.hVars))
	a.hVars = append(a.hVars, sc.hVars...)

	row := clpArenaRow{
		Template: tmpl,
		SOff:     sOff,
		SLen:     uint16(len(sc.sVars)),
		IOff:     iOff,
		ILen:     uint16(len(sc.iVars)),
		IPOff:    ipOff,
		IPLen:    uint16(len(sc.ipVars)),
		HOff:     hOff,
		HLen:     uint16(len(sc.hVars)),
	}
	a.rows = append(a.rows, row)
	return row
}

func appendCLPLiteralByte(dst []byte, b byte) []byte {
	if b >= clpEscByte && b <= clpMaxOpByte {
		return append(dst, clpEscByte, b)
	}
	return append(dst, b)
}

func appendCLPLiteralBytes(dst []byte, s string) []byte {
	// Fast scan for 0x10..0x17; most strings have none.
	for i := 0; i < len(s); i++ {
		if s[i] >= clpEscByte && s[i] <= clpMaxOpByte {
			start := 0
			for j := 0; j < len(s); j++ {
				b := s[j]
				if b >= clpEscByte && b <= clpMaxOpByte {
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

func emitCLPStr(sc *clpScratch, s string) {
	if len(s) >= 12 {
		limit := min(len(sc.sVars), clpMaxBackref)
		for k := 0; k < limit; k++ {
			if sc.sVars[k] == s {
				sc.tmpl = append(sc.tmpl, clpStrRefByte, byte(k))
				return
			}
		}
	}
	sc.tmpl = append(sc.tmpl, clpStrByte)
	sc.sVars = append(sc.sVars, s)
}

func emitCLPInt(sc *clpScratch, iv int64) {
	if iv < 0 || iv > 10000 {
		limit := min(len(sc.iVars), clpMaxBackref)
		for k := 0; k < limit; k++ {
			if sc.iVars[k] == iv {
				sc.tmpl = append(sc.tmpl, clpIntRefByte, byte(k))
				return
			}
		}
	}
	sc.tmpl = append(sc.tmpl, clpIntByte)
	sc.iVars = append(sc.iVars, iv)
}

func emitCLPIPv4(sc *clpScratch, ip uint32) {
	limit := min(len(sc.ipVars), clpMaxBackref)
	for k := 0; k < limit; k++ {
		if sc.ipVars[k] == ip {
			sc.tmpl = append(sc.tmpl, clpIPv4RefByte, byte(k))
			return
		}
	}
	sc.tmpl = append(sc.tmpl, clpIPv4Byte)
	sc.ipVars = append(sc.ipVars, ip)
}

const lowerHexDigits = "0123456789abcdef"

func isLowerHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

func decodeLowerHexPair(hi, lo byte) (byte, bool) {
	var a, b byte
	switch {
	case hi >= '0' && hi <= '9':
		a = hi - '0'
	case hi >= 'a' && hi <= 'f':
		a = hi - 'a' + 10
	default:
		return 0, false
	}
	switch {
	case lo >= '0' && lo <= '9':
		b = lo - '0'
	case lo >= 'a' && lo <= 'f':
		b = lo - 'a' + 10
	default:
		return 0, false
	}
	return (a << 4) | b, true
}

func appendLowerHexBytes(dst []byte, raw string) []byte {
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		dst = append(dst, lowerHexDigits[b>>4], lowerHexDigits[b&0x0f])
	}
	return dst
}

func appendCanonicalUUIDBytes(dst []byte, raw string) ([]byte, bool) {
	if len(raw) != 16 {
		return dst, false
	}
	for i := 0; i < 16; i++ {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			dst = append(dst, '-')
		}
		b := raw[i]
		dst = append(dst, lowerHexDigits[b>>4], lowerHexDigits[b&0x0f])
	}
	return dst, true
}

func emitCLPHexRaw(sc *clpScratch, op, refOp byte, raw []byte) {
	limit := min(len(sc.hVars), clpMaxBackref)
	for k := 0; k < limit; k++ {
		if len(sc.hVars[k]) == len(raw) && string(raw) == sc.hVars[k] {
			sc.tmpl = append(sc.tmpl, refOp, byte(k))
			return
		}
	}
	sc.tmpl = append(sc.tmpl, op)
	sc.hVars = append(sc.hVars, string(raw))
}

func tryEmitCLPHexOrUUID(sc *clpScratch, s string) bool {
	n := len(s)
	if n == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' {
		var u [16]byte
		ui := 0
		for i := 0; i < 36; {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				i++
				continue
			}
			b, ok := decodeLowerHexPair(s[i], s[i+1])
			if !ok {
				ui = -1
				break
			}
			u[ui] = b
			ui++
			i += 2
		}
		if ui == 16 {
			emitCLPHexRaw(sc, clpUUIDByte, clpUUIDRefByte, u[:])
			return true
		}
	}
	if n < 12 || n > 160 {
		return false
	}
	// Find a single clean delimited lower-hex run of even length >= 12 (<= 128).
	var hStart, hEnd int
	for i := 0; i < n; {
		if !isLowerHexByte(s[i]) {
			i++
			continue
		}
		j := i + 1
		for j < n && isLowerHexByte(s[j]) {
			j++
		}
		if j-i >= 12 {
			hStart, hEnd = i, j
			break
		}
		i = j
	}
	hLen := hEnd - hStart
	if hLen < 12 || hLen > 128 || hLen%2 != 0 {
		return false
	}
	hasHexLetter := false
	for k := hStart; k < hEnd; k++ {
		if s[k] >= 'a' && s[k] <= 'f' {
			hasHexLetter = true
			break
		}
	}
	if !hasHexLetter && hLen < 24 {
		return false
	}
	if hStart > 16 || n-hEnd > 16 {
		return false
	}
	if hStart > 0 && isASCIIAlnum(s[hStart-1]) {
		return false
	}
	if hEnd < n && isASCIIAlnum(s[hEnd]) {
		return false
	}
	prefix := s[:hStart]
	suffix := s[hEnd:]
	if tokenHasDigit(prefix) && prefix != "sha256:" && prefix != "sha512:" && prefix != "md5:" {
		return false
	}
	if tokenHasDigit(suffix) {
		return false
	}
	var rawBuf [64]byte
	if _, err := hex.Decode(rawBuf[:hLen/2], unsafe.Slice(unsafe.StringData(s[hStart:hEnd]), hLen)); err != nil {
		return false
	}
	sc.tmpl = appendCLPLiteralBytes(sc.tmpl, prefix)
	emitCLPHexRaw(sc, clpHexByte, clpHexRefByte, rawBuf[:hLen/2])
	sc.tmpl = appendCLPLiteralBytes(sc.tmpl, suffix)
	return true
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
	sc.hVars = sc.hVars[:0]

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
	var hOut []string
	if len(sc.hVars) > 0 {
		hOut = make([]string, len(sc.hVars))
		copy(hOut, sc.hVars)
	}
	return CLPRecord{
		Template: string(sc.tmpl),
		SVars:    sOut,
		IVars:    iOut,
		IPVars:   ipOut,
		HVars:    hOut,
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
				emitCLPIPv4(sc, ip)
			} else if !tryEmitCLPHexOrUUID(sc, inner) {
				emitCLPStr(sc, inner)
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
					emitCLPInt(sc, iv)
				} else {
					emitCLPStr(sc, tok)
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
			emitCLPIPv4(sc, ip)
		} else if iv, ok := parseCanonicalInt64(tok); ok {
			emitCLPInt(sc, iv)
		} else if tryEmitCLPHexOrUUID(sc, tok) {
		} else if afterEq || tokenHasDigit(tok) {
			emitCLPStr(sc, tok)
		} else {
			sc.tmpl = appendCLPLiteralBytes(sc.tmpl, tok)
		}
	}
}

// DecodeCLP reconstructs the exact original log body from tmpl and variable slices.
func DecodeCLP(tmpl string, sVars []string, iVars []int64, ipVars []uint32) (string, error) {
	var buf []byte
	out, err := appendDecodedCLP(buf, tmpl, sVars, iVars, ipVars, nil)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// DecodeCLPRecord reconstructs the exact original log body from a CLPRecord.
func DecodeCLPRecord(rec CLPRecord) (string, error) {
	var buf []byte
	out, err := appendDecodedCLP(buf, rec.Template, rec.SVars, rec.IVars, rec.IPVars, rec.HVars)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func appendDecodedCLP(dst []byte, tmpl string, sVars []string, iVars []int64, ipVars []uint32, hVars []string) ([]byte, error) {
	est := len(tmpl) + len(sVars)*16 + len(iVars)*10 + len(ipVars)*15 + len(hVars)*36 + 32
	if cap(dst)-len(dst) < est {
		grown := make([]byte, len(dst), len(dst)+est)
		copy(grown, dst)
		dst = grown
	}

	var si, ii, ipi, hi int
	n := len(tmpl)
	litStart := 0
	for i := 0; i < n; i++ {
		b := tmpl[i]
		if b < clpEscByte || b > clpMaxOpByte {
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
		case clpHexByte:
			if hi >= len(hVars) {
				return nil, errCLPVarUnderflow
			}
			dst = appendLowerHexBytes(dst, hVars[hi])
			hi++
		case clpUUIDByte:
			if hi >= len(hVars) {
				return nil, errCLPVarUnderflow
			}
			var ok bool
			dst, ok = appendCanonicalUUIDBytes(dst, hVars[hi])
			if !ok {
				return nil, errCLPCorruptTemplate
			}
			hi++
		case clpStrRefByte:
			i++
			if i >= n {
				return nil, errCLPCorruptTemplate
			}
			idx := int(tmpl[i])
			if idx >= si || idx >= len(sVars) {
				return nil, errCLPVarUnderflow
			}
			dst = append(dst, sVars[idx]...)
		case clpIntRefByte:
			i++
			if i >= n {
				return nil, errCLPCorruptTemplate
			}
			idx := int(tmpl[i])
			if idx >= ii || idx >= len(iVars) {
				return nil, errCLPVarUnderflow
			}
			dst = strconv.AppendInt(dst, iVars[idx], 10)
		case clpIPv4RefByte:
			i++
			if i >= n {
				return nil, errCLPCorruptTemplate
			}
			idx := int(tmpl[i])
			if idx >= ipi || idx >= len(ipVars) {
				return nil, errCLPVarUnderflow
			}
			dst = appendIPv4(dst, ipVars[idx])
		case clpHexRefByte:
			i++
			if i >= n {
				return nil, errCLPCorruptTemplate
			}
			idx := int(tmpl[i])
			if idx >= hi || idx >= len(hVars) {
				return nil, errCLPVarUnderflow
			}
			dst = appendLowerHexBytes(dst, hVars[idx])
		case clpUUIDRefByte:
			i++
			if i >= n {
				return nil, errCLPCorruptTemplate
			}
			idx := int(tmpl[i])
			if idx >= hi || idx >= len(hVars) {
				return nil, errCLPVarUnderflow
			}
			var ok bool
			dst, ok = appendCanonicalUUIDBytes(dst, hVars[idx])
			if !ok {
				return nil, errCLPCorruptTemplate
			}
		default:
			return nil, errCLPCorruptTemplate
		}
		litStart = i + 1
	}
	if litStart < n {
		dst = append(dst, tmpl[litStart:]...)
	}
	if si != len(sVars) || ii != len(iVars) || ipi != len(ipVars) || hi != len(hVars) {
		return nil, errCLPVarUnderflow
	}
	return dst, nil
}

type clpTmplOp struct {
	lit string
	op  byte // 0 = literal string, clpIntByte..clpUUIDRefByte
	ref int
}

type compiledCLPTmpl struct {
	ops    []clpTmplOp
	minCap int
	varOps int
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
	varOps := 0
	for i := 0; i < n; i++ {
		b := tmpl[i]
		if b < clpEscByte || b > clpMaxOpByte {
			continue
		}
		if b == clpEscByte {
			if i > litStart {
				litBuf = append(litBuf, tmpl[litStart:i]...)
			}
			i++
			if i >= n {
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
		ref := 0
		if clpOpHasRefByte(b) {
			i++
			if i >= n {
				return nil
			}
			ref = int(tmpl[i])
		}
		ops = append(ops, clpTmplOp{op: b, ref: ref})
		varOps++
		litStart = i + 1
	}
	if litStart < n {
		minCap += n - litStart
	}
	flushLit(n)
	return &compiledCLPTmpl{ops: ops, minCap: minCap, varOps: varOps}
}

func appendDecodedCompiledCLP(dst []byte, ct *compiledCLPTmpl, sVars []string, iVars []int64, ipVars []uint32, hVars []string) ([]byte, error) {
	var si, ii, ipi, hi int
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
		case clpHexByte:
			if hi >= len(hVars) {
				return nil, errCLPVarUnderflow
			}
			dst = appendLowerHexBytes(dst, hVars[hi])
			hi++
		case clpUUIDByte:
			if hi >= len(hVars) {
				return nil, errCLPVarUnderflow
			}
			var ok bool
			dst, ok = appendCanonicalUUIDBytes(dst, hVars[hi])
			if !ok {
				return nil, errCLPCorruptTemplate
			}
			hi++
		case clpStrRefByte:
			if op.ref >= si || op.ref >= len(sVars) {
				return nil, errCLPVarUnderflow
			}
			dst = append(dst, sVars[op.ref]...)
		case clpIntRefByte:
			if op.ref >= ii || op.ref >= len(iVars) {
				return nil, errCLPVarUnderflow
			}
			dst = strconv.AppendInt(dst, iVars[op.ref], 10)
		case clpIPv4RefByte:
			if op.ref >= ipi || op.ref >= len(ipVars) {
				return nil, errCLPVarUnderflow
			}
			dst = appendIPv4(dst, ipVars[op.ref])
		case clpHexRefByte:
			if op.ref >= hi || op.ref >= len(hVars) {
				return nil, errCLPVarUnderflow
			}
			dst = appendLowerHexBytes(dst, hVars[op.ref])
		case clpUUIDRefByte:
			if op.ref >= hi || op.ref >= len(hVars) {
				return nil, errCLPVarUnderflow
			}
			var ok bool
			dst, ok = appendCanonicalUUIDBytes(dst, hVars[op.ref])
			if !ok {
				return nil, errCLPCorruptTemplate
			}
		}
	}
	if si != len(sVars) || ii != len(iVars) || ipi != len(ipVars) || hi != len(hVars) {
		return nil, errCLPVarUnderflow
	}
	return dst, nil
}

// clpBodySlab allocates immutable 256 KiB byte chunks so thousands of decoded Body strings
// share a handful of GC-tracked slabs without per-row string heap allocations.
type clpBodySlab struct {
	buf []byte
}

func (s *clpBodySlab) allocString(ct *compiledCLPTmpl, tmpl string, sVars []string, iVars []int64, ipVars []uint32, hVars []string) (string, error) {
	est := len(tmpl) + len(sVars)*16 + len(iVars)*12 + len(ipVars)*15 + len(hVars)*36 + 32
	if ct != nil {
		est = ct.minCap + ct.varOps*24 + 32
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
		s.buf, err = appendDecodedCompiledCLP(s.buf, ct, sVars, iVars, ipVars, hVars)
	} else {
		s.buf, err = appendDecodedCLP(s.buf, tmpl, sVars, iVars, ipVars, hVars)
	}
	if err != nil {
		return "", err
	}
	end := len(s.buf)
	if end == start {
		return "", nil
	}
	return unsafe.String(&s.buf[start], end-start), nil
}
