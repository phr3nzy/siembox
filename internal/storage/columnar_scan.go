package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/bits"
	"sort"

	"github.com/parquet-go/parquet-go"
	"github.com/phr3nzy/siembox/internal/model"
)

// bytesHasTokenASCII checks if b (pure ASCII) contains lowerTok (pure ASCII lowercase alnum)
// with exact alphanumeric token boundaries. Falls back to textHasToken if non-ASCII byte found.
func bytesHasToken(b []byte, lowerTok string, tokASCII bool) bool {
	if len(b) == 0 || lowerTok == "" {
		return false
	}
	if !tokASCII {
		return textHasToken(string(b), lowerTok, false)
	}
	n := len(lowerTok)
	if len(b) < n {
		for _, c := range b {
			if c >= 0x80 {
				return textHasToken(string(b), lowerTok, true)
			}
		}
		return false
	}
	c0 := lowerTok[0]
	limit := len(b) - n
	hasNonASCII := false
	for i := 0; i <= limit; i++ {
		c := b[i]
		if c >= 0x80 {
			hasNonASCII = true
			break
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != c0 {
			continue
		}
		if i > 0 && isASCIIAlnum(b[i-1]) {
			continue
		}
		if i+n < len(b) && isASCIIAlnum(b[i+n]) {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			cj := b[i+j]
			if cj >= 0x80 {
				hasNonASCII = true
				matched = false
				break
			}
			if cj >= 'A' && cj <= 'Z' {
				cj += 'a' - 'A'
			}
			if cj != lowerTok[j] {
				matched = false
				break
			}
		}
		if hasNonASCII {
			break
		}
		if matched {
			return true
		}
	}
	if hasNonASCII {
		return textHasToken(string(b), lowerTok, true)
	}
	// Check tail for non-ASCII only if we didn't match.
	for i := limit + 1; i < len(b); i++ {
		if b[i] >= 0x80 {
			return textHasToken(string(b), lowerTok, true)
		}
	}
	return false
}

// bytesContainsFoldASCIIOrNonASCII returns true if lowerTok appears case-insensitively anywhere in data,
// OR if data contains any non-ASCII byte (conservative page-level skip check).
func bytesContainsFoldASCIIOrNonASCII(data []byte, lowerTok string) bool {
	n := len(lowerTok)
	if n == 0 {
		return true
	}
	if len(data) < n {
		for _, c := range data {
			if c >= 0x80 {
				return true
			}
		}
		return false
	}
	c0Lo := lowerTok[0]
	c0Hi := c0Lo
	if c0Lo >= 'a' && c0Lo <= 'z' {
		c0Hi = c0Lo - ('a' - 'A')
	}
	limit := len(data) - n
	for i := 0; i <= limit; i++ {
		c := data[i]
		if c >= 0x80 {
			return true
		}
		if c != c0Lo && c != c0Hi {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			cj := data[i+j]
			if cj >= 0x80 {
				return true
			}
			if cj >= 'A' && cj <= 'Z' {
				cj += 'a' - 'A'
			}
			if cj != lowerTok[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	for i := limit + 1; i < len(data); i++ {
		if data[i] >= 0x80 {
			return true
		}
	}
	return false
}

func attrsBytesHasToken(raw []byte, lowerTok string, tokASCII bool) bool {
	if len(raw) == 0 {
		return false
	}
	if raw[0] == attrsBinMagic {
		count, off, ok := readUvarintBytes(raw, 1)
		if !ok || count == 0 {
			return false
		}
		for i := uint64(0); i < count; i++ {
			kLen, nextOff, ok := readUvarintBytes(raw, off)
			if !ok || kLen > uint64(len(raw)-nextOff) {
				return false
			}
			off = nextOff
			k := raw[off : off+int(kLen)]
			off += int(kLen)

			vLen, nextOff, ok := readUvarintBytes(raw, off)
			if !ok || vLen > uint64(len(raw)-nextOff) {
				return false
			}
			off = nextOff
			v := raw[off : off+int(vLen)]
			off += int(vLen)

			if bytesHasToken(k, lowerTok, tokASCII) || bytesHasToken(v, lowerTok, tokASCII) {
				return true
			}
		}
		return false
	}
	return attrsRawHasToken(string(raw), lowerTok, tokASCII)
}

func readUvarintBytes(b []byte, off int) (uint64, int, bool) {
	var x uint64
	var shift uint
	for i := 0; i < 10 && off+i < len(b); i++ {
		c := b[off+i]
		if c < 0x80 {
			if i == 9 && c > 1 {
				return 0, 0, false
			}
			return x | uint64(c)<<shift, off + i + 1, true
		}
		x |= uint64(c&0x7f) << shift
		shift += 7
	}
	return 0, 0, false
}

type logColMap struct {
	tenantID    int
	seq         int
	timestamp   int
	ingestTS    int
	traceID     int
	spanID      int
	severity    int
	severityNum int
	service     int
	host        int
	body        int
	user        int
	srcIP       int
	attrsJSON   int
}

func resolveLogColMap(rg parquet.RowGroup) (logColMap, bool) {
	cm := logColMap{
		tenantID: -1, seq: -1, timestamp: -1, ingestTS: -1,
		traceID: -1, spanID: -1, severity: -1, severityNum: -1,
		service: -1, host: -1, body: -1, user: -1, srcIP: -1, attrsJSON: -1,
	}
	cols := rg.Schema().Columns()
	for i, path := range cols {
		if len(path) != 1 {
			continue
		}
		switch path[0] {
		case "tenant_id":
			cm.tenantID = i
		case "seq":
			cm.seq = i
		case "timestamp":
			cm.timestamp = i
		case "ingest_ts":
			cm.ingestTS = i
		case "trace_id":
			cm.traceID = i
		case "span_id":
			cm.spanID = i
		case "severity":
			cm.severity = i
		case "severity_num":
			cm.severityNum = i
		case "service":
			cm.service = i
		case "host":
			cm.host = i
		case "body":
			cm.body = i
		case "user":
			cm.user = i
		case "src_ip":
			cm.srcIP = i
		case "attrs_json":
			cm.attrsJSON = i
		}
	}
	ok := cm.tenantID >= 0 && cm.seq >= 0 && cm.timestamp >= 0 && cm.service >= 0 && cm.host >= 0 && cm.severity >= 0 && cm.body >= 0 && cm.attrsJSON >= 0
	return cm, ok
}

// forEachByteArrayRow iterates raw byte slices for a required ByteArray column chunk without allocating Go strings.
// For dictionary-encoded pages, dictFn (if non-nil) is invoked once per dictionary entry so the caller can skip
// entire pages in O(dict.Len()). Returns supported=false if the column uses nulls or an unsupported encoding.
func scanByteArrayColumn(
	chunk parquet.ColumnChunk,
	numRows int,
	rowBits []uint64,
	pagePrecheck func(data []byte) bool,
	matchBytes func(b []byte) bool,
	onMatch func(rowIdx int),
) (supported bool, err error) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()

	rowBase := 0
	for rowBase < numRows {
		page, rErr := pages.ReadPage()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return true, rErr
		}
		if page.NumNulls() > 0 {
			parquet.Release(page)
			return false, nil
		}
		pRows := int(page.NumValues())
		dict := page.Dictionary()
		if dict != nil {
			dictPage := dict.Page()
			dictVals := dictPage.Data()
			dData, dOffs := dictVals.ByteArray()
			dLen := len(dOffs) - 1
			if dLen < 0 {
				parquet.Release(page)
				return false, nil
			}
			var stackDict [64]bool
			var dictHit []bool
			if dLen <= len(stackDict) {
				dictHit = stackDict[:dLen]
			} else {
				dictHit = make([]bool, dLen)
			}
			anyDictHit := false
			for di := 0; di < dLen; di++ {
				if matchBytes(dData[dOffs[di]:dOffs[di+1]]) {
					dictHit[di] = true
					anyDictHit = true
				}
			}
			if anyDictHit {
				vals := page.Data()
				idxs := vals.Int32()
				if len(idxs) < pRows {
					parquet.Release(page)
					return false, nil
				}
				for i := 0; i < pRows && rowBase+i < numRows; i++ {
					ri := rowBase + i
					if rowBits != nil && (rowBits[ri>>6]&(1<<(uint(ri)&63))) == 0 {
						continue
					}
					di := int(idxs[i])
					if di >= 0 && di < dLen && dictHit[di] {
						onMatch(ri)
					}
				}
			}
		} else {
			vals := page.Data()
			data, offs := vals.ByteArray()
			if len(offs) <= pRows {
				parquet.Release(page)
				return false, nil
			}
			if pagePrecheck == nil || pagePrecheck(data) {
				for i := 0; i < pRows && rowBase+i < numRows; i++ {
					ri := rowBase + i
					if rowBits != nil && (rowBits[ri>>6]&(1<<(uint(ri)&63))) == 0 {
						continue
					}
					if matchBytes(data[offs[i]:offs[i+1]]) {
						onMatch(ri)
					}
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return true, nil
}

// readStringColumnAt reads string values for a sorted slice of target row indices from a ByteArray column chunk.
// If sharePage is true (safe when emitting whole row group), plain pages share one backing string allocation.
func readStringColumnSelected(chunk parquet.ColumnChunk, numRows int, targets []int, dst []string, sharePage bool) (bool, error) {
	if len(targets) == 0 {
		return true, nil
	}
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()

	rowBase := 0
	tIdx := 0
	maxTarget := targets[len(targets)-1]
	for rowBase <= maxTarget && rowBase < numRows && tIdx < len(targets) {
		page, rErr := pages.ReadPage()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return true, rErr
		}
		if page.NumNulls() > 0 {
			parquet.Release(page)
			return false, nil
		}
		pRows := int(page.NumValues())
		pageEnd := rowBase + pRows
		if targets[tIdx] >= pageEnd {
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}

		dict := page.Dictionary()
		if dict != nil {
			dictPage := dict.Page()
			dictVals := dictPage.Data()
			dData, dOffs := dictVals.ByteArray()
			dLen := len(dOffs) - 1
			vals := page.Data()
			idxs := vals.Int32()
			if dLen < 0 || len(idxs) < pRows {
				parquet.Release(page)
				return false, nil
			}
			// Intern only unique dictionary entries once.
			var dictStrs []string
			if len(targets) > 4 {
				dictStrs = make([]string, dLen)
				dictBacking := string(dData)
				for di := 0; di < dLen; di++ {
					dictStrs[di] = dictBacking[dOffs[di]:dOffs[di+1]]
				}
			}
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				di := int(idxs[targets[tIdx]-rowBase])
				if di >= 0 && di < dLen {
					if dictStrs != nil {
						dst[tIdx] = dictStrs[di]
					} else {
						dst[tIdx] = string(dData[dOffs[di]:dOffs[di+1]])
					}
				}
				tIdx++
			}
		} else {
			vals := page.Data()
			data, offs := vals.ByteArray()
			if len(offs) <= pRows {
				parquet.Release(page)
				return false, nil
			}
			var pageStr string
			if sharePage {
				pageStr = string(data)
			}
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				li := targets[tIdx] - rowBase
				if sharePage {
					dst[tIdx] = pageStr[offs[li]:offs[li+1]]
				} else {
					dst[tIdx] = string(data[offs[li]:offs[li+1]])
				}
				tIdx++
			}
		}
		parquet.Release(page)
		rowBase = pageEnd
	}
	return true, nil
}

func readStringColumnAll(chunk parquet.ColumnChunk, numRows int, dst []string, sharePage bool) (bool, error) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()

	rowBase := 0
	for rowBase < numRows {
		page, rErr := pages.ReadPage()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return true, rErr
		}
		if page.NumNulls() > 0 {
			parquet.Release(page)
			return false, nil
		}
		pRows := int(page.NumValues())
		limit := pRows
		if rowBase+limit > numRows {
			limit = numRows - rowBase
		}
		dict := page.Dictionary()
		if dict != nil {
			dictPage := dict.Page()
			dictVals := dictPage.Data()
			dData, dOffs := dictVals.ByteArray()
			dLen := len(dOffs) - 1
			vals := page.Data()
			idxs := vals.Int32()
			if dLen < 0 || len(idxs) < limit {
				parquet.Release(page)
				return false, nil
			}
			dictBacking := string(dData)
			dictStrs := make([]string, dLen)
			for di := 0; di < dLen; di++ {
				dictStrs[di] = dictBacking[dOffs[di]:dOffs[di+1]]
			}
			for i := 0; i < limit; i++ {
				di := int(idxs[i])
				if di >= 0 && di < dLen {
					dst[rowBase+i] = dictStrs[di]
				}
			}
		} else {
			vals := page.Data()
			data, offs := vals.ByteArray()
			if len(offs) <= limit {
				parquet.Release(page)
				return false, nil
			}
			if sharePage {
				pageStr := string(data)
				for i := 0; i < limit; i++ {
					dst[rowBase+i] = pageStr[offs[i]:offs[i+1]]
				}
			} else {
				for i := 0; i < limit; i++ {
					dst[rowBase+i] = string(data[offs[i]:offs[i+1]])
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return true, nil
}

func readInt64ColumnAll(chunk parquet.ColumnChunk, numRows int, dst []int64) (bool, error) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	for rowBase < numRows {
		page, rErr := pages.ReadPage()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return true, rErr
		}
		if page.NumNulls() > 0 {
			parquet.Release(page)
			return false, nil
		}
		pRows := int(page.NumValues())
		limit := pRows
		if rowBase+limit > numRows {
			limit = numRows - rowBase
		}
		dict := page.Dictionary()
		if dict != nil {
			dv := dict.Page().Data()
			dVals := dv.Int64()
			pv := page.Data()
			idxs := pv.Int32()
			if len(idxs) < limit {
				parquet.Release(page)
				return false, nil
			}
			for i := 0; i < limit; i++ {
				di := int(idxs[i])
				if di < 0 || di >= len(dVals) {
					parquet.Release(page)
					return false, nil
				}
				dst[rowBase+i] = dVals[di]
			}
		} else {
			pv := page.Data()
			vals := pv.Int64()
			if len(vals) < limit {
				parquet.Release(page)
				return false, nil
			}
			copy(dst[rowBase:rowBase+limit], vals[:limit])
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return true, nil
}

func readUint64ColumnAll(chunk parquet.ColumnChunk, numRows int, dst []uint64) (bool, error) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	for rowBase < numRows {
		page, rErr := pages.ReadPage()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return true, rErr
		}
		if page.NumNulls() > 0 {
			parquet.Release(page)
			return false, nil
		}
		pRows := int(page.NumValues())
		limit := pRows
		if rowBase+limit > numRows {
			limit = numRows - rowBase
		}
		dict := page.Dictionary()
		if dict != nil {
			dv := dict.Page().Data()
			dVals := dv.Uint64()
			pv := page.Data()
			idxs := pv.Int32()
			if len(idxs) < limit {
				parquet.Release(page)
				return false, nil
			}
			for i := 0; i < limit; i++ {
				di := int(idxs[i])
				if di < 0 || di >= len(dVals) {
					parquet.Release(page)
					return false, nil
				}
				dst[rowBase+i] = dVals[di]
			}
		} else {
			pv := page.Data()
			vals := pv.Uint64()
			if len(vals) < limit {
				parquet.Release(page)
				return false, nil
			}
			copy(dst[rowBase:rowBase+limit], vals[:limit])
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return true, nil
}

func readInt32ColumnAll(chunk parquet.ColumnChunk, numRows int, dst []int32) (bool, error) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	for rowBase < numRows {
		page, rErr := pages.ReadPage()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return true, rErr
		}
		if page.NumNulls() > 0 {
			parquet.Release(page)
			return false, nil
		}
		pRows := int(page.NumValues())
		limit := pRows
		if rowBase+limit > numRows {
			limit = numRows - rowBase
		}
		dict := page.Dictionary()
		if dict != nil {
			dv := dict.Page().Data()
			dVals := dv.Int32()
			pv := page.Data()
			idxs := pv.Int32()
			if len(idxs) < limit {
				parquet.Release(page)
				return false, nil
			}
			for i := 0; i < limit; i++ {
				di := int(idxs[i])
				if di < 0 || di >= len(dVals) {
					parquet.Release(page)
					return false, nil
				}
				dst[rowBase+i] = dVals[di]
			}
		} else {
			pv := page.Data()
			vals := pv.Int32()
			if len(vals) < limit {
				parquet.Release(page)
				return false, nil
			}
			copy(dst[rowBase:rowBase+limit], vals[:limit])
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return true, nil
}

func readInt64ColumnSelected(chunk parquet.ColumnChunk, numRows int, targets []int, dst []int64) (bool, error) {
	if len(targets) == 0 {
		return true, nil
	}
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	tIdx := 0
	maxTarget := targets[len(targets)-1]
	for rowBase <= maxTarget && rowBase < numRows && tIdx < len(targets) {
		page, rErr := pages.ReadPage()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return true, rErr
		}
		if page.NumNulls() > 0 {
			parquet.Release(page)
			return false, nil
		}
		pRows := int(page.NumValues())
		pageEnd := rowBase + pRows
		if targets[tIdx] >= pageEnd {
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}
		dict := page.Dictionary()
		if dict != nil {
			dv := dict.Page().Data()
			dVals := dv.Int64()
			pv := page.Data()
			idxs := pv.Int32()
			if len(idxs) < pRows {
				parquet.Release(page)
				return false, nil
			}
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				di := int(idxs[targets[tIdx]-rowBase])
				if di < 0 || di >= len(dVals) {
					parquet.Release(page)
					return false, nil
				}
				dst[tIdx] = dVals[di]
				tIdx++
			}
		} else {
			pv := page.Data()
			vals := pv.Int64()
			if len(vals) < pRows {
				parquet.Release(page)
				return false, nil
			}
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				dst[tIdx] = vals[targets[tIdx]-rowBase]
				tIdx++
			}
		}
		parquet.Release(page)
		rowBase = pageEnd
	}
	return true, nil
}

func readUint64ColumnSelected(chunk parquet.ColumnChunk, numRows int, targets []int, dst []uint64) (bool, error) {
	if len(targets) == 0 {
		return true, nil
	}
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	tIdx := 0
	maxTarget := targets[len(targets)-1]
	for rowBase <= maxTarget && rowBase < numRows && tIdx < len(targets) {
		page, rErr := pages.ReadPage()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return true, rErr
		}
		if page.NumNulls() > 0 {
			parquet.Release(page)
			return false, nil
		}
		pRows := int(page.NumValues())
		pageEnd := rowBase + pRows
		if targets[tIdx] >= pageEnd {
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}
		dict := page.Dictionary()
		if dict != nil {
			dv := dict.Page().Data()
			dVals := dv.Uint64()
			pv := page.Data()
			idxs := pv.Int32()
			if len(idxs) < pRows {
				parquet.Release(page)
				return false, nil
			}
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				di := int(idxs[targets[tIdx]-rowBase])
				if di < 0 || di >= len(dVals) {
					parquet.Release(page)
					return false, nil
				}
				dst[tIdx] = dVals[di]
				tIdx++
			}
		} else {
			pv := page.Data()
			vals := pv.Uint64()
			if len(vals) < pRows {
				parquet.Release(page)
				return false, nil
			}
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				dst[tIdx] = vals[targets[tIdx]-rowBase]
				tIdx++
			}
		}
		parquet.Release(page)
		rowBase = pageEnd
	}
	return true, nil
}

func readInt32ColumnSelected(chunk parquet.ColumnChunk, numRows int, targets []int, dst []int32) (bool, error) {
	if len(targets) == 0 {
		return true, nil
	}
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	tIdx := 0
	maxTarget := targets[len(targets)-1]
	for rowBase <= maxTarget && rowBase < numRows && tIdx < len(targets) {
		page, rErr := pages.ReadPage()
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return true, rErr
		}
		if page.NumNulls() > 0 {
			parquet.Release(page)
			return false, nil
		}
		pRows := int(page.NumValues())
		pageEnd := rowBase + pRows
		if targets[tIdx] >= pageEnd {
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}
		dict := page.Dictionary()
		if dict != nil {
			dv := dict.Page().Data()
			dVals := dv.Int32()
			pv := page.Data()
			idxs := pv.Int32()
			if len(idxs) < pRows {
				parquet.Release(page)
				return false, nil
			}
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				di := int(idxs[targets[tIdx]-rowBase])
				if di < 0 || di >= len(dVals) {
					parquet.Release(page)
					return false, nil
				}
				dst[tIdx] = dVals[di]
				tIdx++
			}
		} else {
			pv := page.Data()
			vals := pv.Int32()
			if len(vals) < pRows {
				parquet.Release(page)
				return false, nil
			}
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				dst[tIdx] = vals[targets[tIdx]-rowBase]
				tIdx++
			}
		}
		parquet.Release(page)
		rowBase = pageEnd
	}
	return true, nil
}

func bitsetAny(bitsSlice []uint64) bool {
	for _, w := range bitsSlice {
		if w != 0 {
			return true
		}
	}
	return false
}

func bitsetInitAll(n int) []uint64 {
	words := (n + 63) / 64
	b := make([]uint64, words)
	for i := range b {
		b[i] = ^uint64(0)
	}
	if rem := uint(n % 64); rem != 0 {
		b[words-1] = (uint64(1) << rem) - 1
	}
	return b
}

func bitsetCollectIndices(bs []uint64, limit int) []int {
	var out []int
	for wi, w := range bs {
		for w != 0 {
			tz := bits.TrailingZeros64(w)
			out = append(out, wi*64+tz)
			if limit > 0 && len(out) >= limit {
				return out
			}
			w &= w - 1
		}
	}
	return out
}

// scanLogRowGroupSelective executes two-phase columnar late materialization for token/bloom-filtered log scans:
// Phase 1 scans ONLY predicate columns as zero-copy []byte slices (skipping entire dictionary/plain pages);
// Phase 2 materializes full LogRecords ONLY for the surviving matching row indices.
func scanLogRowGroupSelective(
	ctx context.Context,
	rg parquet.RowGroup,
	segTenantID string,
	opts ScanOptions,
	reqTokens []string,
	reqASCII []bool,
	remainingLimit int,
	emit func(model.LogRecord) bool,
) (scanned int64, emitted int, stop bool, supported bool, err error) {
	numRows := int(rg.NumRows())
	if numRows <= 0 {
		return 0, 0, false, true, nil
	}
	cm, ok := resolveLogColMap(rg)
	if !ok {
		return 0, 0, false, false, nil
	}
	chunks := rg.ColumnChunks()
	words := (numRows + 63) / 64

	// Start with all rows active.
	active := bitsetInitAll(numRows)

	// 1. Tenant filter (usually single-entry dictionary -> O(1)).
	tenantBytes := []byte(segTenantID)
	tenantMask := make([]uint64, words)
	sup, err := scanByteArrayColumn(chunks[cm.tenantID], numRows, nil, nil,
		func(b []byte) bool { return bytes.Equal(b, tenantBytes) },
		func(ri int) { tenantMask[ri>>6] |= 1 << (uint(ri) & 63) },
	)
	if !sup || err != nil {
		return 0, 0, false, sup, err
	}
	for i := range active {
		active[i] &= tenantMask[i]
	}
	if !bitsetAny(active) {
		return int64(numRows), 0, false, true, nil
	}

	// 2. Time range filter if bounded.
	if opts.MinTS > 0 || opts.MaxTS > 0 {
		tsBuf := make([]int64, numRows)
		sup, err := readInt64ColumnAll(chunks[cm.timestamp], numRows, tsBuf)
		if !sup || err != nil {
			return 0, 0, false, sup, err
		}
		for i := 0; i < numRows; i++ {
			if (active[i>>6] & (1 << (uint(i) & 63))) == 0 {
				continue
			}
			if !matchesTS(tsBuf[i], opts) {
				active[i>>6] &^= 1 << (uint(i) & 63)
			}
		}
		if !bitsetAny(active) {
			return int64(numRows), 0, false, true, nil
		}
	}

	// 3. BloomEquals filters (handles trace_id, span_id, service, host, user, src_ip directly; falls back for arbitrary attrs).
	if len(opts.BloomEquals) > 0 {
		for field, vals := range opts.BloomEquals {
			norm := normalizeBloomField(field)
			valBytes := make([][]byte, len(vals))
			for i, v := range vals {
				valBytes[i] = []byte(v)
			}
			matchAnyBytes := func(b []byte) bool {
				for _, vb := range valBytes {
					if bytes.Equal(b, vb) {
						return true
					}
				}
				return false
			}
			colIdx := -1
			needAttrsFallback := false
			switch norm {
			case "trace_id":
				colIdx = cm.traceID
			case "span_id":
				colIdx = cm.spanID
			case "service":
				colIdx = cm.service
				needAttrsFallback = true
			case "host":
				colIdx = cm.host
				needAttrsFallback = true
			default:
				// Complex attr-backed bloom equality (user/src_ip/custom): let caller fall back cleanly.
				return 0, 0, false, false, nil
			}
			if colIdx < 0 {
				return 0, 0, false, false, nil
			}
			hitMask := make([]uint64, words)
			sup, err := scanByteArrayColumn(chunks[colIdx], numRows, active, nil, matchAnyBytes,
				func(ri int) { hitMask[ri>>6] |= 1 << (uint(ri) & 63) },
			)
			if !sup || err != nil {
				return 0, 0, false, sup, err
			}
			if needAttrsFallback {
				// Also check attrs_json for service.name/service or host.name/host on rows not yet matched.
				var unhit []uint64
				hasUnhit := false
				for wi := range active {
					u := active[wi] &^ hitMask[wi]
					if u != 0 {
						if unhit == nil {
							unhit = make([]uint64, words)
						}
						unhit[wi] = u
						hasUnhit = true
					}
				}
				if hasUnhit {
					k1, k2 := "service.name", "service"
					if norm == "host" {
						k1, k2 = "host.name", "host"
					}
					sup, err = scanByteArrayColumn(chunks[cm.attrsJSON], numRows, unhit, nil,
						func(b []byte) bool {
							s := string(b)
							for _, v := range vals {
								if av, ok := attrsRawLookupKey(s, k1); ok && av == v {
									return true
								}
								if av, ok := attrsRawLookupKey(s, k2); ok && av == v {
									return true
								}
							}
							return false
						},
						func(ri int) { hitMask[ri>>6] |= 1 << (uint(ri) & 63) },
					)
					if !sup || err != nil {
						return 0, 0, false, sup, err
					}
				}
			}
			for wi := range active {
				active[wi] &= hitMask[wi]
			}
			if !bitsetAny(active) {
				return int64(numRows), 0, false, true, nil
			}
		}
	}

	// 4. SearchTokens filter: process longest (rarest) tokens first to prune maximum rows on the first column pass.
	if len(reqTokens) > 0 {
		tokOrder := make([]int, len(reqTokens))
		for i := range tokOrder {
			tokOrder[i] = i
		}
		sort.Slice(tokOrder, func(a, b int) bool {
			return len(reqTokens[tokOrder[a]]) > len(reqTokens[tokOrder[b]])
		})

		tokHit := make([]uint64, words)
		remMask := make([]uint64, words)
		searchCols := []int{cm.body, cm.service, cm.host, cm.severity, cm.traceID, cm.spanID}

		for _, ti := range tokOrder {
			if err := ctx.Err(); err != nil {
				return int64(numRows), 0, false, true, err
			}
			rt := reqTokens[ti]
			ascii := reqASCII[ti]
			clear(tokHit)
			var precheck func([]byte) bool
			if ascii {
				precheck = func(data []byte) bool { return bytesContainsFoldASCIIOrNonASCII(data, rt) }
			}
			matchFn := func(b []byte) bool { return bytesHasToken(b, rt, ascii) }
			setHit := func(ri int) { tokHit[ri>>6] |= 1 << (uint(ri) & 63) }

			// First check body (most likely match) against all active rows.
			sup, err := scanByteArrayColumn(chunks[cm.body], numRows, active, precheck, matchFn, setHit)
			if !sup || err != nil {
				return 0, 0, false, sup, err
			}

			// For remaining active rows not yet matched in body, check other scalar columns & attrs_json.
			for _, ci := range searchCols[1:] {
				if ci < 0 {
					continue
				}
				hasRem := false
				for wi := range active {
					r := active[wi] &^ tokHit[wi]
					remMask[wi] = r
					if r != 0 {
						hasRem = true
					}
				}
				if !hasRem {
					break
				}
				sup, err = scanByteArrayColumn(chunks[ci], numRows, remMask, precheck, matchFn, setHit)
				if !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}

			hasRem := false
			for wi := range active {
				r := active[wi] &^ tokHit[wi]
				remMask[wi] = r
				if r != 0 {
					hasRem = true
				}
			}
			if hasRem {
				sup, err = scanByteArrayColumn(chunks[cm.attrsJSON], numRows, remMask, precheck,
					func(b []byte) bool { return attrsBytesHasToken(b, rt, ascii) },
					setHit,
				)
				if !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}

			for wi := range active {
				active[wi] &= tokHit[wi]
			}
			if !bitsetAny(active) {
				return int64(numRows), 0, false, true, nil
			}
		}
	}

	// Phase 2: Late Materialization ONLY for surviving matching rows!
	targets := bitsetCollectIndices(active, remainingLimit)
	if len(targets) == 0 {
		return int64(numRows), 0, false, true, nil
	}
	m := len(targets)
	seqs := make([]uint64, m)
	tss := make([]int64, m)
	ingestTSs := make([]int64, m)
	sevNums := make([]int32, m)
	traceIDs := make([]string, m)
	spanIDs := make([]string, m)
	sevs := make([]string, m)
	svcs := make([]string, m)
	hosts := make([]string, m)
	bodies := make([]string, m)
	var attrsRaws []string

	if sup, err = readUint64ColumnSelected(chunks[cm.seq], numRows, targets, seqs); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if sup, err = readInt64ColumnSelected(chunks[cm.timestamp], numRows, targets, tss); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if cm.ingestTS >= 0 {
		if sup, err = readInt64ColumnSelected(chunks[cm.ingestTS], numRows, targets, ingestTSs); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.severityNum >= 0 {
		if sup, err = readInt32ColumnSelected(chunks[cm.severityNum], numRows, targets, sevNums); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.traceID >= 0 {
		if sup, err = readStringColumnSelected(chunks[cm.traceID], numRows, targets, traceIDs, false); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.spanID >= 0 {
		if sup, err = readStringColumnSelected(chunks[cm.spanID], numRows, targets, spanIDs, false); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if sup, err = readStringColumnSelected(chunks[cm.severity], numRows, targets, sevs, false); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if sup, err = readStringColumnSelected(chunks[cm.service], numRows, targets, svcs, false); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if sup, err = readStringColumnSelected(chunks[cm.host], numRows, targets, hosts, false); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if sup, err = readStringColumnSelected(chunks[cm.body], numRows, targets, bodies, false); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if !opts.SkipAttrs {
		attrsRaws = make([]string, m)
		if sup, err = readStringColumnSelected(chunks[cm.attrsJSON], numRows, targets, attrsRaws, false); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}

	for i := 0; i < m; i++ {
		var attrs map[string]string
		if !opts.SkipAttrs && attrsRaws[i] != "" {
			attrs, err = decodeAttrs(attrsRaws[i])
			if err != nil {
				return int64(numRows), emitted, false, true, err
			}
		}
		rec := model.LogRecord{
			TenantID:    segTenantID,
			Seq:         seqs[i],
			Timestamp:   tss[i],
			IngestTS:    ingestTSs[i],
			TraceID:     traceIDs[i],
			SpanID:      spanIDs[i],
			Severity:    sevs[i],
			SeverityNum: sevNums[i],
			Service:     svcs[i],
			Host:        hosts[i],
			Body:        bodies[i],
			Attrs:       attrs,
		}
		if emit != nil && !emit(rec) {
			return int64(numRows), emitted, true, true, nil
		}
		emitted++
		if remainingLimit > 0 && emitted >= remainingLimit {
			return int64(numRows), emitted, true, true, nil
		}
	}
	return int64(numRows), emitted, false, true, nil
}

// scanLogRowGroupCoreDirect reads ONLY the 7 core columns (tenant_id, seq, timestamp, severity, severity_num, service, host)
// directly from Parquet pages with zero reflection and dictionary string sharing.
func scanLogRowGroupCoreDirect(
	rg parquet.RowGroup,
	segTenantID string,
	opts ScanOptions,
	remainingLimit int,
	emit func(model.LogRecord) bool,
) (scanned int64, emitted int, stop bool, supported bool, err error) {
	numRows := int(rg.NumRows())
	if numRows <= 0 {
		return 0, 0, false, true, nil
	}
	cm, ok := resolveLogColMap(rg)
	if !ok {
		return 0, 0, false, false, nil
	}
	chunks := rg.ColumnChunks()

	tenants := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.tenantID], numRows, tenants, true); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	seqs := make([]uint64, numRows)
	if sup, err := readUint64ColumnAll(chunks[cm.seq], numRows, seqs); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	tss := make([]int64, numRows)
	if sup, err := readInt64ColumnAll(chunks[cm.timestamp], numRows, tss); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	sevs := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.severity], numRows, sevs, true); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	sevNums := make([]int32, numRows)
	if cm.severityNum >= 0 {
		if sup, err := readInt32ColumnAll(chunks[cm.severityNum], numRows, sevNums); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	svcs := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.service], numRows, svcs, true); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	hosts := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.host], numRows, hosts, true); !sup || err != nil {
		return 0, 0, false, sup, err
	}

	hasBloom := len(opts.BloomEquals) > 0
	for i := 0; i < numRows; i++ {
		scanned++
		if tenants[i] != segTenantID {
			continue
		}
		if !matchesTS(tss[i], opts) {
			continue
		}
		if hasBloom {
			pr := parquetLogCoreRow{Service: svcs[i], Host: hosts[i], Timestamp: tss[i]}
			if !matchesCoreLogPredicates(&pr, opts) {
				continue
			}
		}
		rec := model.LogRecord{
			TenantID:    tenants[i],
			Seq:         seqs[i],
			Timestamp:   tss[i],
			Severity:    sevs[i],
			SeverityNum: sevNums[i],
			Service:     svcs[i],
			Host:        hosts[i],
		}
		if emit != nil && !emit(rec) {
			return scanned, emitted, true, true, nil
		}
		emitted++
		if remainingLimit > 0 && emitted >= remainingLimit {
			return scanned, emitted, true, true, nil
		}
	}
	return scanned, emitted, false, true, nil
}

// scanLogRowGroupFullDirect reads all log columns directly without parquet-go reflection,
// sharing dictionary strings and page backing slices for full row-group scans.
func scanLogRowGroupFullDirect(
	rg parquet.RowGroup,
	segTenantID string,
	opts ScanOptions,
	remainingLimit int,
	emit func(model.LogRecord) bool,
) (scanned int64, emitted int, stop bool, supported bool, err error) {
	numRows := int(rg.NumRows())
	if numRows <= 0 {
		return 0, 0, false, true, nil
	}
	cm, ok := resolveLogColMap(rg)
	if !ok {
		return 0, 0, false, false, nil
	}
	chunks := rg.ColumnChunks()
	sharePage := remainingLimit <= 0 || remainingLimit >= numRows

	tenants := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.tenantID], numRows, tenants, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	seqs := make([]uint64, numRows)
	if sup, err := readUint64ColumnAll(chunks[cm.seq], numRows, seqs); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	tss := make([]int64, numRows)
	if sup, err := readInt64ColumnAll(chunks[cm.timestamp], numRows, tss); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	ingestTSs := make([]int64, numRows)
	if cm.ingestTS >= 0 {
		if sup, err := readInt64ColumnAll(chunks[cm.ingestTS], numRows, ingestTSs); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	traceIDs := make([]string, numRows)
	if cm.traceID >= 0 {
		if sup, err := readStringColumnAll(chunks[cm.traceID], numRows, traceIDs, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	spanIDs := make([]string, numRows)
	if cm.spanID >= 0 {
		if sup, err := readStringColumnAll(chunks[cm.spanID], numRows, spanIDs, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	sevs := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.severity], numRows, sevs, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	sevNums := make([]int32, numRows)
	if cm.severityNum >= 0 {
		if sup, err := readInt32ColumnAll(chunks[cm.severityNum], numRows, sevNums); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	svcs := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.service], numRows, svcs, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	hosts := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.host], numRows, hosts, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	bodies := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.body], numRows, bodies, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	var attrsRaws []string
	if !opts.SkipAttrs {
		attrsRaws = make([]string, numRows)
		if sup, err := readStringColumnAll(chunks[cm.attrsJSON], numRows, attrsRaws, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}

	for i := 0; i < numRows; i++ {
		scanned++
		if tenants[i] != segTenantID {
			continue
		}
		if !matchesTS(tss[i], opts) {
			continue
		}
		var attrs map[string]string
		if !opts.SkipAttrs && attrsRaws[i] != "" {
			attrs, err = decodeAttrs(attrsRaws[i])
			if err != nil {
				return scanned, emitted, false, true, err
			}
		}
		rec := model.LogRecord{
			TenantID:    tenants[i],
			Seq:         seqs[i],
			Timestamp:   tss[i],
			IngestTS:    ingestTSs[i],
			TraceID:     traceIDs[i],
			SpanID:      spanIDs[i],
			Severity:    sevs[i],
			SeverityNum: sevNums[i],
			Service:     svcs[i],
			Host:        hosts[i],
			Body:        bodies[i],
			Attrs:       attrs,
		}
		if emit != nil && !emit(rec) {
			return scanned, emitted, true, true, nil
		}
		emitted++
		if remainingLimit > 0 && emitted >= remainingLimit {
			return scanned, emitted, true, true, nil
		}
	}
	return scanned, emitted, false, true, nil
}
