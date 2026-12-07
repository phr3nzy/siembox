package storage

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"math/bits"
	"strconv"
	"strings"
	"sync"

	"github.com/parquet-go/parquet-go"
	"github.com/phr3nzy/siembox/internal/model"
)

func hexRawBytesHasToken(b []byte, rt string) bool {
	if len(b)*2 > maxIndexedTokenLen {
		return true
	}
	var hb [maxIndexedTokenLen]byte
	hl := len(b) * 2
	for i, c := range b {
		hb[i*2] = lowerHexDigits[c>>4]
		hb[i*2+1] = lowerHexDigits[c&0x0f]
	}
	hexSlice := hb[:hl]
	if string(hexSlice) == rt {
		return true
	}
	if len(b) == 16 {
		return string(hexSlice[0:8]) == rt || string(hexSlice[8:12]) == rt ||
			string(hexSlice[12:16]) == rt || string(hexSlice[16:20]) == rt ||
			string(hexSlice[20:32]) == rt
	}
	return false
}

func isParquetV2(pf *parquet.File) bool {
	if v, ok := pf.Lookup(v2FormatKey); ok && v == v2FormatVal {
		return true
	}
	for _, path := range pf.Schema().Columns() {
		if len(path) == 1 && (path[0] == "body_tmpl" || path[0] == "attrs_bin" || path[0] == "events_bin" || path[0] == "buckets_bin" || path[0] == "end_ts_delta" || path[0] == "ingest_delta" || path[0] == "trace_id_bin") {
			return true
		}
	}
	return false
}

type logV2ColMap struct {
	tenantID    int
	seq         int
	timestamp   int
	ingestDelta int
	traceBin    int
	traceRaw    int
	spanBin     int
	spanRaw     int
	severity    int
	severityNum int
	service     int
	host        int
	body        int
	bodyTmpl    int
	bvS         []int
	bvI         []int
	bvIP        []int
	bvH         []int
	bvOverflow  int
	promoKeys   []string
	promoCols   []int
	promoIsIPv4 []bool
	promoMap    map[string]int // key -> index in promoCols
	attrsBin    int
}

func parseIndexedSuffix(name, prefix string) (int, bool) {
	if !strings.HasPrefix(name, prefix) {
		return 0, false
	}
	idx, err := strconv.Atoi(name[len(prefix):])
	if err != nil || idx < 0 {
		return 0, false
	}
	return idx, true
}

func resolveLogV2ColMap(rg parquet.RowGroup) (logV2ColMap, bool) {
	cm := logV2ColMap{
		tenantID: -1, seq: -1, timestamp: -1, ingestDelta: -1,
		traceBin: -1, traceRaw: -1, spanBin: -1, spanRaw: -1,
		severity: -1, severityNum: -1, service: -1, host: -1,
		body: -1, bodyTmpl: -1, bvOverflow: -1, attrsBin: -1,
	}
	var maxS, maxI, maxIP, maxH int
	cols := rg.Schema().Columns()
	for _, path := range cols {
		if len(path) != 1 {
			continue
		}
		name := path[0]
		if idx, ok := parseIndexedSuffix(name, "bv_s"); ok && idx+1 > maxS {
			maxS = idx + 1
		} else if idx, ok := parseIndexedSuffix(name, "bv_i"); ok && idx+1 > maxI {
			maxI = idx + 1
		} else if idx, ok := parseIndexedSuffix(name, "bv_ip"); ok && idx+1 > maxIP {
			maxIP = idx + 1
		} else if idx, ok := parseIndexedSuffix(name, "bv_h"); ok && idx+1 > maxH {
			maxH = idx + 1
		}
	}
	if maxS > 0 {
		cm.bvS = make([]int, maxS)
		for i := range cm.bvS {
			cm.bvS[i] = -1
		}
	}
	if maxI > 0 {
		cm.bvI = make([]int, maxI)
		for i := range cm.bvI {
			cm.bvI[i] = -1
		}
	}
	if maxIP > 0 {
		cm.bvIP = make([]int, maxIP)
		for i := range cm.bvIP {
			cm.bvIP[i] = -1
		}
	}
	if maxH > 0 {
		cm.bvH = make([]int, maxH)
		for i := range cm.bvH {
			cm.bvH[i] = -1
		}
	}

	for i, path := range cols {
		if len(path) != 1 {
			continue
		}
		name := path[0]
		switch {
		case name == "tenant_id":
			cm.tenantID = i
		case name == "seq":
			cm.seq = i
		case name == "timestamp":
			cm.timestamp = i
		case name == "ingest_delta":
			cm.ingestDelta = i
		case name == "trace_id_bin":
			cm.traceBin = i
		case name == "trace_id_raw":
			cm.traceRaw = i
		case name == "span_id_bin":
			cm.spanBin = i
		case name == "span_id_raw":
			cm.spanRaw = i
		case name == "severity":
			cm.severity = i
		case name == "severity_num":
			cm.severityNum = i
		case name == "service":
			cm.service = i
		case name == "host":
			cm.host = i
		case name == "body":
			cm.body = i
		case name == "body_tmpl":
			cm.bodyTmpl = i
		case name == "bv_overflow":
			cm.bvOverflow = i
		case name == "attrs_bin":
			cm.attrsBin = i
		case strings.HasPrefix(name, "attr."):
			pk := name[len("attr."):]
			if cm.promoMap == nil {
				cm.promoMap = make(map[string]int, 16)
			}
			cm.promoMap[pk] = len(cm.promoKeys)
			cm.promoKeys = append(cm.promoKeys, pk)
			cm.promoCols = append(cm.promoCols, i)
			cm.promoIsIPv4 = append(cm.promoIsIPv4, false)
		case strings.HasPrefix(name, "attr_ip."):
			pk := name[len("attr_ip."):]
			if cm.promoMap == nil {
				cm.promoMap = make(map[string]int, 16)
			}
			cm.promoMap[pk] = len(cm.promoKeys)
			cm.promoKeys = append(cm.promoKeys, pk)
			cm.promoCols = append(cm.promoCols, i)
			cm.promoIsIPv4 = append(cm.promoIsIPv4, true)
		default:
			if idx, ok := parseIndexedSuffix(name, "bv_s"); ok {
				cm.bvS[idx] = i
			} else if idx, ok := parseIndexedSuffix(name, "bv_i"); ok {
				cm.bvI[idx] = i
			} else if idx, ok := parseIndexedSuffix(name, "bv_ip"); ok {
				cm.bvIP[idx] = i
			} else if idx, ok := parseIndexedSuffix(name, "bv_h"); ok {
				cm.bvH[idx] = i
			}
		}
	}
	ok := cm.tenantID >= 0 && cm.seq >= 0 && cm.timestamp >= 0 && cm.severity >= 0 && cm.service >= 0 && cm.host >= 0 && (cm.bodyTmpl >= 0 || cm.body >= 0)
	return cm, ok
}

func readOptStringColumnAll(chunk parquet.ColumnChunk, numRows int, dst []string, present []bool, sharePage bool) (bool, error) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return true, err
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			for i := 0; i < limit; i++ {
				present[rowBase+i] = false
				dst[rowBase+i] = ""
			}
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		if numNulls > 0 && len(defLevels) < limit {
			parquet.Release(page)
			return false, nil
		}

		dict := page.Dictionary()
		if dict != nil {
			dictVals := dict.Page().Data()
			dData, dOffs := dictVals.ByteArray()
			dLen := len(dOffs) - 1
			pVals := page.Data()
			idxs := pVals.Int32()
			if dLen < 0 {
				parquet.Release(page)
				return false, nil
			}
			dictBacking := string(dData)
			dictStrs := make([]string, dLen)
			for di := 0; di < dLen; di++ {
				dictStrs[di] = dictBacking[dOffs[di]:dOffs[di+1]]
			}
			if numNulls == 0 {
				if len(idxs) < limit {
					parquet.Release(page)
					return false, nil
				}
				for i := 0; i < limit; i++ {
					present[rowBase+i] = true
					di := int(idxs[i])
					if di >= 0 && di < dLen {
						dst[rowBase+i] = dictStrs[di]
					}
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						present[rowBase+i] = true
						if vi < len(idxs) {
							di := int(idxs[vi])
							if di >= 0 && di < dLen {
								dst[rowBase+i] = dictStrs[di]
							}
						}
						vi++
					} else {
						present[rowBase+i] = false
						dst[rowBase+i] = ""
					}
				}
			}
		} else {
			pVals := page.Data()
			data, offs := pVals.ByteArray()
			var pageStr string
			if sharePage {
				pageStr = string(data)
			}
			if numNulls == 0 {
				if len(offs) <= limit {
					parquet.Release(page)
					return false, nil
				}
				for i := 0; i < limit; i++ {
					present[rowBase+i] = true
					if sharePage {
						dst[rowBase+i] = pageStr[offs[i]:offs[i+1]]
					} else {
						dst[rowBase+i] = string(data[offs[i]:offs[i+1]])
					}
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						present[rowBase+i] = true
						if vi+1 < len(offs) {
							if sharePage {
								dst[rowBase+i] = pageStr[offs[vi]:offs[vi+1]]
							} else {
								dst[rowBase+i] = string(data[offs[vi]:offs[vi+1]])
							}
						}
						vi++
					} else {
						present[rowBase+i] = false
						dst[rowBase+i] = ""
					}
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return true, nil
}

func readOptInt64ColumnAll(chunk parquet.ColumnChunk, numRows int, dst []int64, present []bool) (bool, error) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return true, err
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			for i := 0; i < limit; i++ {
				present[rowBase+i] = false
			}
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		if numNulls > 0 && len(defLevels) < limit {
			parquet.Release(page)
			return false, nil
		}
		dict := page.Dictionary()
		if dict != nil {
			dictVals := dict.Page().Data()
			dVals := dictVals.Int64()
			pVals := page.Data()
			idxs := pVals.Int32()
			if numNulls == 0 {
				for i := 0; i < limit; i++ {
					present[rowBase+i] = true
					dst[rowBase+i] = dVals[idxs[i]]
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						present[rowBase+i] = true
						dst[rowBase+i] = dVals[idxs[vi]]
						vi++
					} else {
						present[rowBase+i] = false
					}
				}
			}
		} else {
			pVals := page.Data()
		vals := pVals.Int64()
			if numNulls == 0 {
				copy(dst[rowBase:rowBase+limit], vals[:limit])
				for i := 0; i < limit; i++ {
					present[rowBase+i] = true
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						present[rowBase+i] = true
						dst[rowBase+i] = vals[vi]
						vi++
					} else {
						present[rowBase+i] = false
					}
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return true, nil
}

func readOptUint32ColumnAll(chunk parquet.ColumnChunk, numRows int, dst []uint32, present []bool) (bool, error) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return true, err
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			for i := 0; i < limit; i++ {
				present[rowBase+i] = false
			}
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		if numNulls > 0 && len(defLevels) < limit {
			parquet.Release(page)
			return false, nil
		}
		dict := page.Dictionary()
		if dict != nil {
			dictVals := dict.Page().Data()
			dVals := dictVals.Uint32()
			pVals := page.Data()
			idxs := pVals.Int32()
			if numNulls == 0 {
				for i := 0; i < limit; i++ {
					present[rowBase+i] = true
					dst[rowBase+i] = dVals[idxs[i]]
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						present[rowBase+i] = true
						dst[rowBase+i] = dVals[idxs[vi]]
						vi++
					} else {
						present[rowBase+i] = false
					}
				}
			}
		} else {
			pVals := page.Data()
			vals := pVals.Uint32()
			if numNulls == 0 {
				copy(dst[rowBase:rowBase+limit], vals[:limit])
				for i := 0; i < limit; i++ {
					present[rowBase+i] = true
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						present[rowBase+i] = true
						dst[rowBase+i] = vals[vi]
						vi++
					} else {
						present[rowBase+i] = false
					}
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return true, nil
}

func readOptFixedHexColumnAll(chunk parquet.ColumnChunk, numRows, byteLen int, dst []string) (bool, error) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	var hexBuf [32]byte
	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return true, err
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		if numNulls > 0 && len(defLevels) < limit {
			parquet.Release(page)
			return false, nil
		}
		dict := page.Dictionary()
		if dict != nil {
			dictVals := dict.Page().Data()
			dData, dSize := dictVals.FixedLenByteArray()
			pVals := page.Data()
			idxs := pVals.Int32()
			if dSize != byteLen {
				parquet.Release(page)
				return false, nil
			}
			dLen := len(dData) / byteLen
			dictStrs := make([]string, dLen)
			for di := 0; di < dLen; di++ {
				hex.Encode(hexBuf[:byteLen*2], dData[di*byteLen:(di+1)*byteLen])
				dictStrs[di] = string(hexBuf[:byteLen*2])
			}
			if numNulls == 0 {
				for i := 0; i < limit; i++ {
					dst[rowBase+i] = dictStrs[idxs[i]]
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						dst[rowBase+i] = dictStrs[idxs[vi]]
						vi++
					}
				}
			}
		} else {
			pVals := page.Data()
		data, sz := pVals.FixedLenByteArray()
			if sz != byteLen {
				parquet.Release(page)
				return false, nil
			}
			if numNulls == 0 {
				for i := 0; i < limit; i++ {
					hex.Encode(hexBuf[:byteLen*2], data[i*byteLen:(i+1)*byteLen])
					dst[rowBase+i] = string(hexBuf[:byteLen*2])
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						hex.Encode(hexBuf[:byteLen*2], data[vi*byteLen:(vi+1)*byteLen])
						dst[rowBase+i] = string(hexBuf[:byteLen*2])
						vi++
					}
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return true, nil
}

func readOptFixedHexColumnSelected(chunk parquet.ColumnChunk, numRows, byteLen int, targets []int, dst []string) (bool, error) {
	if len(targets) == 0 {
		return true, nil
	}
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	tIdx := 0
	maxTarget := targets[len(targets)-1]
	var hexBuf [32]byte
	for rowBase <= maxTarget && rowBase < numRows && tIdx < len(targets) {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return true, err
		}
		pRows := int(page.NumValues())
		pageEnd := rowBase + pRows
		if targets[tIdx] >= pageEnd {
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				tIdx++
			}
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}
		defLevels := page.DefinitionLevels()
		if numNulls > 0 && len(defLevels) < pRows {
			parquet.Release(page)
			return false, nil
		}
		// Build prefix non-null index only if numNulls > 0.
		var valIdxMap []int
		if numNulls > 0 {
			valIdxMap = make([]int, pRows)
			vi := 0
			for i := 0; i < pRows; i++ {
				if defLevels[i] != 0 {
					valIdxMap[i] = vi
					vi++
				} else {
					valIdxMap[i] = -1
				}
			}
		}
		pVals := page.Data()
		data, sz := pVals.FixedLenByteArray()
		if sz != byteLen {
			parquet.Release(page)
			return false, nil
		}
		for tIdx < len(targets) && targets[tIdx] < pageEnd {
			li := targets[tIdx] - rowBase
			vi := li
			if valIdxMap != nil {
				vi = valIdxMap[li]
			}
			if vi >= 0 {
				hex.Encode(hexBuf[:byteLen*2], data[vi*byteLen:(vi+1)*byteLen])
				dst[tIdx] = string(hexBuf[:byteLen*2])
			}
			tIdx++
		}
		parquet.Release(page)
		rowBase = pageEnd
	}
	return true, nil
}

func readOptStringColumnSelected(chunk parquet.ColumnChunk, numRows int, targets []int, dst []string, present []bool, sharePage bool) (bool, error) {
	if len(targets) == 0 {
		return true, nil
	}
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	tIdx := 0
	maxTarget := targets[len(targets)-1]
	for rowBase <= maxTarget && rowBase < numRows && tIdx < len(targets) {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return true, err
		}
		pRows := int(page.NumValues())
		pageEnd := rowBase + pRows
		if targets[tIdx] >= pageEnd {
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				present[tIdx] = false
				tIdx++
			}
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}
		defLevels := page.DefinitionLevels()
		if numNulls > 0 && len(defLevels) < pRows {
			parquet.Release(page)
			return false, nil
		}
		var valIdxMap []int
		if numNulls > 0 {
			valIdxMap = make([]int, pRows)
			vi := 0
			for i := 0; i < pRows; i++ {
				if defLevels[i] != 0 {
					valIdxMap[i] = vi
					vi++
				} else {
					valIdxMap[i] = -1
				}
			}
		}

		dict := page.Dictionary()
		if dict != nil {
			dictVals := dict.Page().Data()
			dData, dOffs := dictVals.ByteArray()
			dLen := len(dOffs) - 1
			pVals := page.Data()
			idxs := pVals.Int32()
			var dictStrs []string
			if len(targets) > 4 {
				dictStrs = make([]string, dLen)
				dictBacking := string(dData)
				for di := 0; di < dLen; di++ {
					dictStrs[di] = dictBacking[dOffs[di]:dOffs[di+1]]
				}
			}
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				li := targets[tIdx] - rowBase
				vi := li
				if valIdxMap != nil {
					vi = valIdxMap[li]
				}
				if vi >= 0 && vi < len(idxs) {
					present[tIdx] = true
					di := int(idxs[vi])
					if di >= 0 && di < dLen {
						if dictStrs != nil {
							dst[tIdx] = dictStrs[di]
						} else {
							dst[tIdx] = string(dData[dOffs[di]:dOffs[di+1]])
						}
					}
				} else {
					present[tIdx] = false
				}
				tIdx++
			}
		} else {
			pVals := page.Data()
			data, offs := pVals.ByteArray()
			var pageStr string
			if sharePage {
				pageStr = string(data)
			}
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				li := targets[tIdx] - rowBase
				vi := li
				if valIdxMap != nil {
					vi = valIdxMap[li]
				}
				if vi >= 0 && vi+1 < len(offs) {
					present[tIdx] = true
					if sharePage {
						dst[tIdx] = pageStr[offs[vi]:offs[vi+1]]
					} else {
						dst[tIdx] = string(data[offs[vi]:offs[vi+1]])
					}
				} else {
					present[tIdx] = false
				}
				tIdx++
			}
		}
		parquet.Release(page)
		rowBase = pageEnd
	}
	return true, nil
}

func readOptInt64ColumnSelected(chunk parquet.ColumnChunk, numRows int, targets []int, dst []int64, present []bool) (bool, error) {
	if len(targets) == 0 {
		return true, nil
	}
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	tIdx := 0
	maxTarget := targets[len(targets)-1]
	for rowBase <= maxTarget && rowBase < numRows && tIdx < len(targets) {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return true, err
		}
		pRows := int(page.NumValues())
		pageEnd := rowBase + pRows
		if targets[tIdx] >= pageEnd {
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				present[tIdx] = false
				tIdx++
			}
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}
		defLevels := page.DefinitionLevels()
		var valIdxMap []int
		if numNulls > 0 {
			valIdxMap = make([]int, pRows)
			vi := 0
			for i := 0; i < pRows; i++ {
				if defLevels[i] != 0 {
					valIdxMap[i] = vi
					vi++
				} else {
					valIdxMap[i] = -1
				}
			}
		}
		dict := page.Dictionary()
		if dict != nil {
			dictVals := dict.Page().Data()
			dVals := dictVals.Int64()
			pVals := page.Data()
			idxs := pVals.Int32()
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				li := targets[tIdx] - rowBase
				vi := li
				if valIdxMap != nil {
					vi = valIdxMap[li]
				}
				if vi >= 0 {
					present[tIdx] = true
					dst[tIdx] = dVals[idxs[vi]]
				} else {
					present[tIdx] = false
				}
				tIdx++
			}
		} else {
			pVals := page.Data()
		vals := pVals.Int64()
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				li := targets[tIdx] - rowBase
				vi := li
				if valIdxMap != nil {
					vi = valIdxMap[li]
				}
				if vi >= 0 {
					present[tIdx] = true
					dst[tIdx] = vals[vi]
				} else {
					present[tIdx] = false
				}
				tIdx++
			}
		}
		parquet.Release(page)
		rowBase = pageEnd
	}
	return true, nil
}

func readOptUint32ColumnSelected(chunk parquet.ColumnChunk, numRows int, targets []int, dst []uint32, present []bool) (bool, error) {
	if len(targets) == 0 {
		return true, nil
	}
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	tIdx := 0
	maxTarget := targets[len(targets)-1]
	for rowBase <= maxTarget && rowBase < numRows && tIdx < len(targets) {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return true, err
		}
		pRows := int(page.NumValues())
		pageEnd := rowBase + pRows
		if targets[tIdx] >= pageEnd {
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				present[tIdx] = false
				tIdx++
			}
			parquet.Release(page)
			rowBase = pageEnd
			continue
		}
		defLevels := page.DefinitionLevels()
		var valIdxMap []int
		if numNulls > 0 {
			valIdxMap = make([]int, pRows)
			vi := 0
			for i := 0; i < pRows; i++ {
				if defLevels[i] != 0 {
					valIdxMap[i] = vi
					vi++
				} else {
					valIdxMap[i] = -1
				}
			}
		}
		dict := page.Dictionary()
		if dict != nil {
			dictVals := dict.Page().Data()
			dVals := dictVals.Uint32()
			pVals := page.Data()
			idxs := pVals.Int32()
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				li := targets[tIdx] - rowBase
				vi := li
				if valIdxMap != nil {
					vi = valIdxMap[li]
				}
				if vi >= 0 {
					present[tIdx] = true
					dst[tIdx] = dVals[idxs[vi]]
				} else {
					present[tIdx] = false
				}
				tIdx++
			}
		} else {
			pVals := page.Data()
			vals := pVals.Uint32()
			for tIdx < len(targets) && targets[tIdx] < pageEnd {
				li := targets[tIdx] - rowBase
				vi := li
				if valIdxMap != nil {
					vi = valIdxMap[li]
				}
				if vi >= 0 {
					present[tIdx] = true
					dst[tIdx] = vals[vi]
				} else {
					present[tIdx] = false
				}
				tIdx++
			}
		}
		parquet.Release(page)
		rowBase = pageEnd
	}
	return true, nil
}

func readFloat64ColumnAll(chunk parquet.ColumnChunk, numRows int, dst []float64) (bool, error) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return true, err
		}
		if page.NumNulls() > 0 {
			parquet.Release(page)
			return false, nil
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		dict := page.Dictionary()
		if dict != nil {
			dictVals := dict.Page().Data()
			dVals := dictVals.Double()
			pVals := page.Data()
			idxs := pVals.Int32()
			for i := 0; i < limit; i++ {
				dst[rowBase+i] = dVals[idxs[i]]
			}
		} else {
			pVals := page.Data()
			vals := pVals.Double()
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

// scanOptByteArrayColumn scans an optional or required ByteArray column for matching rows,
// evaluating dict entries once per page when dictionary-encoded.
func scanOptByteArrayColumn(
	chunk parquet.ColumnChunk,
	numRows int,
	rowBits []uint64,
	pagePrecheck func(data []byte) bool,
	matchBytes func(b []byte) bool,
	onMatch func(rowIdx int),
	onNull func(rowIdx int),
) error {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			if onNull != nil {
				for i := 0; i < limit; i++ {
					ri := rowBase + i
					if rowBits != nil && (rowBits[ri>>6]&(1<<(uint(ri)&63))) == 0 {
						continue
					}
					onNull(ri)
				}
			}
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		dict := page.Dictionary()
		if dict != nil {
			dictVals := dict.Page().Data()
			dData, dOffs := dictVals.ByteArray()
			dLen := len(dOffs) - 1
			dictHit := make([]bool, dLen)
			anyHit := false
			for di := 0; di < dLen; di++ {
				if matchBytes(dData[dOffs[di]:dOffs[di+1]]) {
					dictHit[di] = true
					anyHit = true
				}
			}
			if anyHit || onNull != nil {
				pVals := page.Data()
				idxs := pVals.Int32()
				if numNulls == 0 {
					if anyHit {
						for i := 0; i < limit; i++ {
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
					vi := 0
					for i := 0; i < limit; i++ {
						ri := rowBase + i
						active := rowBits == nil || (rowBits[ri>>6]&(1<<(uint(ri)&63))) != 0
						if defLevels[i] != 0 {
							if active && anyHit {
								di := int(idxs[vi])
								if di >= 0 && di < dLen && dictHit[di] {
									onMatch(ri)
								}
							}
							vi++
						} else if active && onNull != nil {
							onNull(ri)
						}
					}
				}
			}
		} else {
			pVals := page.Data()
			data, offs := pVals.ByteArray()
			checkVals := pagePrecheck == nil || pagePrecheck(data)
			if checkVals || onNull != nil {
				if numNulls == 0 {
					if checkVals {
						for i := 0; i < limit; i++ {
							ri := rowBase + i
							if rowBits != nil && (rowBits[ri>>6]&(1<<(uint(ri)&63))) == 0 {
								continue
							}
							if matchBytes(data[offs[i]:offs[i+1]]) {
								onMatch(ri)
							}
						}
					}
				} else {
					vi := 0
					for i := 0; i < limit; i++ {
						ri := rowBase + i
						active := rowBits == nil || (rowBits[ri>>6]&(1<<(uint(ri)&63))) != 0
						if defLevels[i] != 0 {
							if active && checkVals && matchBytes(data[offs[vi]:offs[vi+1]]) {
								onMatch(ri)
							}
							vi++
						} else if active && onNull != nil {
							onNull(ri)
						}
					}
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return nil
}

func scanOptFixedHexColumn(
	chunk parquet.ColumnChunk,
	numRows, byteLen int,
	rowBits []uint64,
	targets [][]byte,
	onMatch func(rowIdx int),
) error {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		pVals := page.Data()
		data, sz := pVals.FixedLenByteArray()
		if sz == byteLen {
			if numNulls == 0 {
				for i := 0; i < limit; i++ {
					ri := rowBase + i
					if rowBits != nil && (rowBits[ri>>6]&(1<<(uint(ri)&63))) == 0 {
						continue
					}
					item := data[i*byteLen : (i+1)*byteLen]
					for _, tb := range targets {
						if bytes.Equal(item, tb) {
							onMatch(ri)
							break
						}
					}
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					ri := rowBase + i
					active := rowBits == nil || (rowBits[ri>>6]&(1<<(uint(ri)&63))) != 0
					if defLevels[i] != 0 {
						if active {
							item := data[vi*byteLen : (vi+1)*byteLen]
							for _, tb := range targets {
								if bytes.Equal(item, tb) {
									onMatch(ri)
									break
								}
							}
						}
						vi++
					}
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return nil
}

func scanOptInt64TokenColumn(chunk parquet.ColumnChunk, numRows int, rowBits []uint64, target int64, allowNeg bool, onMatch func(rowIdx int)) error {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		pVals := page.Data()
		vals := pVals.Int64()
		if numNulls == 0 {
			for i := 0; i < limit; i++ {
				ri := rowBase + i
				if rowBits != nil && (rowBits[ri>>6]&(1<<(uint(ri)&63))) == 0 {
					continue
				}
				v := vals[i]
				if v == target || (allowNeg && v == -target) {
					onMatch(ri)
				}
			}
		} else {
			vi := 0
			for i := 0; i < limit; i++ {
				ri := rowBase + i
				active := rowBits == nil || (rowBits[ri>>6]&(1<<(uint(ri)&63))) != 0
				if defLevels[i] != 0 {
					if active {
						v := vals[vi]
						if v == target || (allowNeg && v == -target) {
							onMatch(ri)
						}
					}
					vi++
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return nil
}

func scanOptIPv4OctetColumn(chunk parquet.ColumnChunk, numRows int, rowBits []uint64, octet byte, onMatch func(rowIdx int)) error {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		dict := page.Dictionary()
		if dict != nil {
			dictVals := dict.Page().Data()
			dVals := dictVals.Uint32()
			dictHit := make([]bool, len(dVals))
			anyHit := false
			for di, ip := range dVals {
				if byte(ip>>24) == octet || byte(ip>>16) == octet || byte(ip>>8) == octet || byte(ip) == octet {
					dictHit[di] = true
					anyHit = true
				}
			}
			if anyHit {
				pVals := page.Data()
				idxs := pVals.Int32()
				if numNulls == 0 {
					for i := 0; i < limit; i++ {
						ri := rowBase + i
						if rowBits != nil && (rowBits[ri>>6]&(1<<(uint(ri)&63))) == 0 {
							continue
						}
						if dictHit[idxs[i]] {
							onMatch(ri)
						}
					}
				} else {
					vi := 0
					for i := 0; i < limit; i++ {
						ri := rowBase + i
						active := rowBits == nil || (rowBits[ri>>6]&(1<<(uint(ri)&63))) != 0
						if defLevels[i] != 0 {
							if active && dictHit[idxs[vi]] {
								onMatch(ri)
							}
							vi++
						}
					}
				}
			}
		} else {
			pVals := page.Data()
			vals := pVals.Uint32()
			if numNulls == 0 {
				for i := 0; i < limit; i++ {
					ri := rowBase + i
					if rowBits != nil && (rowBits[ri>>6]&(1<<(uint(ri)&63))) == 0 {
						continue
					}
					ip := vals[i]
					if byte(ip>>24) == octet || byte(ip>>16) == octet || byte(ip>>8) == octet || byte(ip) == octet {
						onMatch(ri)
					}
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					ri := rowBase + i
					active := rowBits == nil || (rowBits[ri>>6]&(1<<(uint(ri)&63))) != 0
					if defLevels[i] != 0 {
						if active {
							ip := vals[vi]
							if byte(ip>>24) == octet || byte(ip>>16) == octet || byte(ip>>8) == octet || byte(ip) == octet {
								onMatch(ri)
							}
						}
						vi++
					}
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return nil
}

func scanOptUint32SetColumn(
	chunk parquet.ColumnChunk,
	numRows int,
	rowBits []uint64,
	want []uint32,
	matchAllPresent bool,
	onMatch func(rowIdx int),
	onPresent func(rowIdx int),
) error {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	containsIP := func(v uint32) bool {
		for _, w := range want {
			if v == w {
				return true
			}
		}
		return false
	}
	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		dict := page.Dictionary()
		if dict != nil {
			dictVals := dict.Page().Data()
			dVals := dictVals.Uint32()
			var dictHit []bool
			anyHit := matchAllPresent
			if !matchAllPresent {
				dictHit = make([]bool, len(dVals))
				for di, ip := range dVals {
					if containsIP(ip) {
						dictHit[di] = true
						anyHit = true
					}
				}
			}
			if anyHit || onPresent != nil {
				pVals := page.Data()
				idxs := pVals.Int32()
				if numNulls == 0 {
					for i := 0; i < limit; i++ {
						ri := rowBase + i
						if rowBits != nil && (rowBits[ri>>6]&(1<<(uint(ri)&63))) == 0 {
							continue
						}
						if onPresent != nil {
							onPresent(ri)
						}
						if matchAllPresent || dictHit[idxs[i]] {
							onMatch(ri)
						}
					}
				} else {
					vi := 0
					for i := 0; i < limit; i++ {
						ri := rowBase + i
						active := rowBits == nil || (rowBits[ri>>6]&(1<<(uint(ri)&63))) != 0
						if defLevels[i] != 0 {
							if active {
								if onPresent != nil {
									onPresent(ri)
								}
								if matchAllPresent || dictHit[idxs[vi]] {
									onMatch(ri)
								}
							}
							vi++
						}
					}
				}
			}
		} else {
			pVals := page.Data()
			vals := pVals.Uint32()
			if numNulls == 0 {
				for i := 0; i < limit; i++ {
					ri := rowBase + i
					if rowBits != nil && (rowBits[ri>>6]&(1<<(uint(ri)&63))) == 0 {
						continue
					}
					if onPresent != nil {
						onPresent(ri)
					}
					if matchAllPresent || containsIP(vals[i]) {
						onMatch(ri)
					}
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					ri := rowBase + i
					active := rowBits == nil || (rowBits[ri>>6]&(1<<(uint(ri)&63))) != 0
					if defLevels[i] != 0 {
						if active {
							if onPresent != nil {
								onPresent(ri)
							}
							if matchAllPresent || containsIP(vals[vi]) {
								onMatch(ri)
							}
						}
						vi++
					}
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return nil
}

func readOptIPv4DictColData(chunk parquet.ColumnChunk, numRows int, synthDict bool, usePool bool) (dictColData, bool) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()

	var out dictColData
	var codes []int32
	if usePool {
		codes = borrowInt32Slice(numRows)
	} else {
		codes = make([]int32, numRows)
	}
	rowBase := 0
	var ipMap map[uint32]int32
	var dictList []string
	if usePool {
		dictList = borrowStrSlice(0)
	}
	abort := func() (dictColData, bool) {
		if usePool {
			returnInt32Slice(codes)
			returnStrSlice(dictList)
		}
		return out, false
	}

	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return abort()
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			for i := 0; i < limit; i++ {
				codes[rowBase+i] = -1
			}
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		if numNulls > 0 && len(defLevels) < limit {
			parquet.Release(page)
			return abort()
		}

		dict := page.Dictionary()
		if dict == nil {
			if !synthDict {
				parquet.Release(page)
				return abort()
			}
			pVals := page.Data()
			vals := pVals.Uint32()
			if ipMap == nil {
				ipMap = make(map[uint32]int32, min(numRows, 4096))
			}
			if numNulls == 0 {
				if len(vals) < limit {
					parquet.Release(page)
					return abort()
				}
				for i := 0; i < limit; i++ {
					ip := vals[i]
					gid, ok := ipMap[ip]
					if !ok {
						gid = int32(len(dictList))
						dictList = append(dictList, formatIPv4(ip))
						ipMap[ip] = gid
					}
					codes[rowBase+i] = gid
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						if vi >= len(vals) {
							parquet.Release(page)
							return abort()
						}
						ip := vals[vi]
						vi++
						gid, ok := ipMap[ip]
						if !ok {
							gid = int32(len(dictList))
							dictList = append(dictList, formatIPv4(ip))
							ipMap[ip] = gid
						}
						codes[rowBase+i] = gid
					} else {
						codes[rowBase+i] = -1
					}
				}
			}
			parquet.Release(page)
			rowBase += pRows
			continue
		}

		dictVals := dict.Page().Data()
		dVals := dictVals.Uint32()
		pVals := page.Data()
		idxs := pVals.Int32()
		if rowBase == 0 && pRows >= numRows {
			if usePool {
				dictList = borrowStrSlice(len(dVals))
			} else {
				dictList = make([]string, len(dVals))
			}
			for di, ip := range dVals {
				dictList[di] = formatIPv4(ip)
			}
			if numNulls == 0 {
				if len(idxs) < limit {
					parquet.Release(page)
					return abort()
				}
				copy(codes, idxs[:limit])
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						if vi >= len(idxs) {
							parquet.Release(page)
							return abort()
						}
						codes[i] = idxs[vi]
						vi++
					} else {
						codes[i] = -1
					}
				}
			}
			parquet.Release(page)
			return dictColData{dict: dictList, codes: codes, isDict: true, pooled: usePool}, true
		}

		if ipMap == nil {
			ipMap = make(map[uint32]int32, len(dVals)*2)
		}
		var remap []int32
		if usePool {
			remap = borrowInt32Slice(len(dVals))
		} else {
			remap = make([]int32, len(dVals))
		}
		for di, ip := range dVals {
			if gid, ok := ipMap[ip]; ok {
				remap[di] = gid
			} else {
				gid = int32(len(dictList))
				dictList = append(dictList, formatIPv4(ip))
				ipMap[ip] = gid
				remap[di] = gid
			}
		}
		if numNulls == 0 {
			for i := 0; i < limit; i++ {
				codes[rowBase+i] = remap[idxs[i]]
			}
		} else {
			vi := 0
			for i := 0; i < limit; i++ {
				if defLevels[i] != 0 {
					codes[rowBase+i] = remap[idxs[vi]]
					vi++
				} else {
					codes[rowBase+i] = -1
				}
			}
		}
		if usePool {
			returnInt32Slice(remap)
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return dictColData{dict: dictList, codes: codes, isDict: true, pooled: usePool}, true
}

func readOptIPv4StrOrDictAll(chunk parquet.ColumnChunk, numRows int) (optStrCol, bool, error) {
	if dc, ok := readOptIPv4DictColData(chunk, numRows, false, false); ok {
		return optStrCol{isDict: true, dc: dc}, true, nil
	}
	u32 := make([]uint32, numRows)
	pres := make([]bool, numRows)
	sup, err := readOptUint32ColumnAll(chunk, numRows, u32, pres)
	if !sup || err != nil {
		return optStrCol{}, sup, err
	}
	vals := make([]string, numRows)
	for i := 0; i < numRows; i++ {
		if pres[i] {
			vals[i] = formatIPv4(u32[i])
		}
	}
	return optStrCol{isDict: false, vals: vals, pres: pres}, true, nil
}

func readOptIPv4StrColumnSelected(chunk parquet.ColumnChunk, numRows int, targets []int, dst []string, present []bool) (bool, error) {
	u32 := make([]uint32, len(targets))
	sup, err := readOptUint32ColumnSelected(chunk, numRows, targets, u32, present)
	if !sup || err != nil {
		return sup, err
	}
	for i := range targets {
		if present[i] {
			dst[i] = formatIPv4(u32[i])
		}
	}
	return true, nil
}

func scanLogRowGroupV2Core(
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
	cm, ok := resolveLogV2ColMap(rg)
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

func scanLogRowGroupV2Full(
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
	cm, ok := resolveLogV2ColMap(rg)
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
	var ingestDeltas []int64
	if cm.ingestDelta >= 0 {
		ingestDeltas = make([]int64, numRows)
		if sup, err := readInt64ColumnAll(chunks[cm.ingestDelta], numRows, ingestDeltas); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	traceIDs := make([]string, numRows)
	if cm.traceBin >= 0 {
		if sup, err := readOptFixedHexColumnAll(chunks[cm.traceBin], numRows, 16, traceIDs); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.traceRaw >= 0 {
		rawT := make([]string, numRows)
		rawPres := make([]bool, numRows)
		if sup, err := readOptStringColumnAll(chunks[cm.traceRaw], numRows, rawT, rawPres, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
		for i := 0; i < numRows; i++ {
			if rawPres[i] {
				traceIDs[i] = rawT[i]
			}
		}
	}
	spanIDs := make([]string, numRows)
	if cm.spanBin >= 0 {
		if sup, err := readOptFixedHexColumnAll(chunks[cm.spanBin], numRows, 8, spanIDs); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.spanRaw >= 0 {
		rawS := make([]string, numRows)
		rawPres := make([]bool, numRows)
		if sup, err := readOptStringColumnAll(chunks[cm.spanRaw], numRows, rawS, rawPres, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
		for i := 0; i < numRows; i++ {
			if rawPres[i] {
				spanIDs[i] = rawS[i]
			}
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

	var (
		plainBodies  []string
		bodyTmplCol  optStrCol
		compiledTmpl []*compiledCLPTmpl
		tmplCache    map[string]*compiledCLPTmpl
		sCols        []optStrCol
		iCols        [][]int64
		iPres        [][]bool
		ipCols       [][]uint32
		ipPres       [][]bool
		hCols        []optStrCol
		overflows    []string
		overPres     []bool
	)
	useCLP := cm.bodyTmpl >= 0
	if useCLP {
		var sup bool
		bodyTmplCol, sup, err = readOptStrOrDictAll(chunks[cm.bodyTmpl], numRows, sharePage)
		if !sup || err != nil {
			return 0, 0, false, sup, err
		}
		if bodyTmplCol.isDict {
			compiledTmpl = make([]*compiledCLPTmpl, len(bodyTmplCol.dc.dict))
			for di, t := range bodyTmplCol.dc.dict {
				compiledTmpl[di] = compileCLPTemplate(t)
			}
		} else {
			tmplCache = make(map[string]*compiledCLPTmpl, 8)
		}
		sCols = make([]optStrCol, len(cm.bvS))
		for k, ci := range cm.bvS {
			if ci >= 0 {
				sCols[k], sup, err = readOptStrOrDictAll(chunks[ci], numRows, sharePage)
				if !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		iCols = make([][]int64, len(cm.bvI))
		iPres = make([][]bool, len(cm.bvI))
		for k, ci := range cm.bvI {
			if ci >= 0 {
				iCols[k] = make([]int64, numRows)
				iPres[k] = make([]bool, numRows)
				if sup, err := readOptInt64ColumnAll(chunks[ci], numRows, iCols[k], iPres[k]); !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		ipCols = make([][]uint32, len(cm.bvIP))
		ipPres = make([][]bool, len(cm.bvIP))
		for k, ci := range cm.bvIP {
			if ci >= 0 {
				ipCols[k] = make([]uint32, numRows)
				ipPres[k] = make([]bool, numRows)
				if sup, err := readOptUint32ColumnAll(chunks[ci], numRows, ipCols[k], ipPres[k]); !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		hCols = make([]optStrCol, len(cm.bvH))
		for k, ci := range cm.bvH {
			if ci >= 0 {
				hCols[k], sup, err = readOptStrOrDictAll(chunks[ci], numRows, sharePage)
				if !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		if cm.bvOverflow >= 0 {
			overflows = make([]string, numRows)
			overPres = make([]bool, numRows)
			if sup, err := readOptStringColumnAll(chunks[cm.bvOverflow], numRows, overflows, overPres, sharePage); !sup || err != nil {
				return 0, 0, false, sup, err
			}
		}
	} else {
		plainBodies = make([]string, numRows)
		if sup, err := readStringColumnAll(chunks[cm.body], numRows, plainBodies, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}

	var (
		promoCols []optStrCol
		attrsBins []string
		attrsPres []bool
	)
	if !opts.SkipAttrs {
		if len(cm.promoCols) > 0 {
			promoCols = make([]optStrCol, len(cm.promoCols))
			for pi, ci := range cm.promoCols {
				var sup bool
				if cm.promoIsIPv4[pi] {
					promoCols[pi], sup, err = readOptIPv4StrOrDictAll(chunks[ci], numRows)
				} else {
					promoCols[pi], sup, err = readOptStrOrDictAll(chunks[ci], numRows, sharePage)
				}
				if !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		if cm.attrsBin >= 0 {
			attrsBins = make([]string, numRows)
			attrsPres = make([]bool, numRows)
			if sup, err := readOptStringColumnAll(chunks[cm.attrsBin], numRows, attrsBins, attrsPres, sharePage); !sup || err != nil {
				return 0, 0, false, sup, err
			}
		}
	}

	var sScratch []string
	var iScratch []int64
	var ipScratch []uint32
	var hScratch []string
	var bodySlab clpBodySlab

	for i := 0; i < numRows; i++ {
		scanned++
		if tenants[i] != segTenantID || !matchesTS(tss[i], opts) {
			continue
		}
		var ingestTS int64
		if ingestDeltas != nil {
			ingestTS = tss[i] + ingestDeltas[i]
		}
		var body string
		if useCLP {
			sScratch = sScratch[:0]
			for k := range sCols {
				if v, ok := sCols[k].at(i); ok {
					sScratch = append(sScratch, v)
				} else {
					break
				}
			}
			iScratch = iScratch[:0]
			for k := range iCols {
				if iPres[k] != nil && iPres[k][i] {
					iScratch = append(iScratch, iCols[k][i])
				} else {
					break
				}
			}
			ipScratch = ipScratch[:0]
			for k := range ipCols {
				if ipPres[k] != nil && ipPres[k][i] {
					ipScratch = append(ipScratch, ipCols[k][i])
				} else {
					break
				}
			}
			hScratch = hScratch[:0]
			for k := range hCols {
				if v, ok := hCols[k].at(i); ok {
					hScratch = append(hScratch, v)
				} else {
					break
				}
			}
			if overPres != nil && overPres[i] && overflows[i] != "" {
				if err := decodeCLPOverflow(stringToReadOnlyBytes(overflows[i]), &sScratch, &iScratch, &ipScratch, &hScratch); err != nil {
					return scanned, emitted, false, true, err
				}
			}
			var tmpl string
			var ct *compiledCLPTmpl
			if bodyTmplCol.isDict {
				code := bodyTmplCol.dc.codes[i]
				if code >= 0 && int(code) < len(compiledTmpl) {
					tmpl = bodyTmplCol.dc.dict[code]
					ct = compiledTmpl[code]
				}
			} else {
				tmpl, _ = bodyTmplCol.at(i)
				if ct = tmplCache[tmpl]; ct == nil {
					ct = compileCLPTemplate(tmpl)
					tmplCache[tmpl] = ct
				}
			}
			body, err = bodySlab.allocString(ct, tmpl, sScratch, iScratch, ipScratch, hScratch)
			if err != nil {
				return scanned, emitted, false, true, err
			}
		} else {
			body = plainBodies[i]
		}

		var attrs map[string]string
		if !opts.SkipAttrs {
			if attrsPres != nil && attrsPres[i] && attrsBins[i] != "" {
				attrs, err = decodeAttrs(attrsBins[i])
				if err != nil {
					return scanned, emitted, false, true, err
				}
			}
			for pi, pk := range cm.promoKeys {
				if v, ok := promoCols[pi].at(i); ok {
					if attrs == nil {
						attrs = make(map[string]string, len(cm.promoKeys))
					}
					attrs[pk] = v
				}
			}
		}

		rec := model.LogRecord{
			TenantID:    tenants[i],
			Seq:         seqs[i],
			Timestamp:   tss[i],
			IngestTS:    ingestTS,
			TraceID:     traceIDs[i],
			SpanID:      spanIDs[i],
			Severity:    sevs[i],
			SeverityNum: sevNums[i],
			Service:     svcs[i],
			Host:        hosts[i],
			Body:        body,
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

func scanLogRowGroupV2Selective(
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
	cm, ok := resolveLogV2ColMap(rg)
	if !ok {
		return 0, 0, false, false, nil
	}
	chunks := rg.ColumnChunks()
	words := (numRows + 63) / 64

	active := bitsetInitAll(numRows)

	// 1. Tenant filter.
	tenantBytes := []byte(segTenantID)
	tenantMask := make([]uint64, words)
	if err := scanOptByteArrayColumn(chunks[cm.tenantID], numRows, nil, nil,
		func(b []byte) bool { return bytes.Equal(b, tenantBytes) },
		func(ri int) { tenantMask[ri>>6] |= 1 << (uint(ri) & 63) },
		nil,
	); err != nil {
		return 0, 0, false, true, err
	}
	for i := range active {
		active[i] &= tenantMask[i]
	}
	if !bitsetAny(active) {
		return int64(numRows), 0, false, true, nil
	}

	// 2. Time range filter.
	if opts.MinTS > 0 || opts.MaxTS > 0 {
		tsBuf := make([]int64, numRows)
		if sup, err := readInt64ColumnAll(chunks[cm.timestamp], numRows, tsBuf); !sup || err != nil {
			return 0, 0, false, sup, err
		}
		for i := 0; i < numRows; i++ {
			if (active[i>>6]&(1<<(uint(i)&63))) != 0 && !matchesTS(tsBuf[i], opts) {
				active[i>>6] &^= 1 << (uint(i) & 63)
			}
		}
		if !bitsetAny(active) {
			return int64(numRows), 0, false, true, nil
		}
	}

	// 3. BloomEquals filter.
	if len(opts.BloomEquals) > 0 {
		hitMask := make([]uint64, words)
		unhit := make([]uint64, words)
		for field, vals := range opts.BloomEquals {
			norm := normalizeBloomField(field)
			clear(hitMask)
			matchAnyBytes := func(b []byte) bool {
				for _, v := range vals {
					if bytes.Equal(b, stringToReadOnlyBytes(v)) {
						return true
					}
				}
				return false
			}
			setHit := func(ri int) { hitMask[ri>>6] |= 1 << (uint(ri) & 63) }

			switch norm {
			case "trace_id":
				if err := matchHexOrRawIDFilter(chunks, cm.traceBin, cm.traceRaw, numRows, 16, active, vals, setHit); err != nil {
					return 0, 0, false, true, err
				}
			case "span_id":
				if err := matchHexOrRawIDFilter(chunks, cm.spanBin, cm.spanRaw, numRows, 8, active, vals, setHit); err != nil {
					return 0, 0, false, true, err
				}
			case "service", "host":
				mainCol := cm.service
				k1, k2 := "service.name", "service"
				if norm == "host" {
					mainCol = cm.host
					k1, k2 = "host.name", "host"
				}
				if err := scanOptByteArrayColumn(chunks[mainCol], numRows, active, nil, matchAnyBytes, setHit, nil); err != nil {
					return 0, 0, false, true, err
				}
				if hasRemBits(active, hitMask, unhit) {
					if err := matchAttrKeysInV2(chunks, &cm, numRows, unhit, []string{k1, k2}, vals, false, setHit); err != nil {
						return 0, 0, false, true, err
					}
				}
			case "user":
				allowEmpty := false
				for _, v := range vals {
					if v == "" {
						allowEmpty = true
						break
					}
				}
				if err := matchAttrKeysInV2(chunks, &cm, numRows, active, userAttrKeys, vals, allowEmpty, setHit); err != nil {
					return 0, 0, false, true, err
				}
			case "src_ip":
				allowEmpty := false
				for _, v := range vals {
					if v == "" {
						allowEmpty = true
						break
					}
				}
				if err := matchAttrKeysInV2(chunks, &cm, numRows, active, srcIPAttrKeys, vals, allowEmpty, setHit); err != nil {
					return 0, 0, false, true, err
				}
			default:
				allowEmpty := false
				for _, v := range vals {
					if v == "" {
						allowEmpty = true
						break
					}
				}
				if err := matchAttrKeysInV2(chunks, &cm, numRows, active, []string{field}, vals, allowEmpty, setHit); err != nil {
					return 0, 0, false, true, err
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

	// 4. SearchTokens filter (dict-level pruning across body_tmpl/bv_*/scalar/attr.*).
	if len(reqTokens) > 0 {
		tokHit := make([]uint64, words)
		remMask := make([]uint64, words)
		setHit := func(ri int) { tokHit[ri>>6] |= 1 << (uint(ri) & 63) }

		for ti, rt := range reqTokens {
			if err := ctx.Err(); err != nil {
				return int64(numRows), 0, false, true, err
			}
			ascii := reqASCII[ti]
			clear(tokHit)
			var precheck func([]byte) bool
			if ascii {
				precheck = func(data []byte) bool { return bytesContainsFoldASCIIOrNonASCII(data, rt) }
			}
			matchFn := func(b []byte) bool { return bytesHasToken(b, rt, ascii) }

			// Check body_tmpl (or plain body) first.
			if cm.bodyTmpl >= 0 {
				if err := scanOptByteArrayColumn(chunks[cm.bodyTmpl], numRows, active, precheck, matchFn, setHit, nil); err != nil {
					return 0, 0, false, true, err
				}
				for _, ci := range cm.bvS {
					if ci < 0 || !hasRemBits(active, tokHit, remMask) {
						continue
					}
					if err := scanOptByteArrayColumn(chunks[ci], numRows, remMask, precheck, matchFn, setHit, nil); err != nil {
						return 0, 0, false, true, err
					}
				}
				if isNumHexTokenString(rt) {
					if iv, parseErr := strconv.ParseInt(rt, 10, 64); parseErr == nil {
						for _, ci := range cm.bvI {
							if ci < 0 || !hasRemBits(active, tokHit, remMask) {
								continue
							}
							if err := scanOptInt64TokenColumn(chunks[ci], numRows, remMask, iv, true, setHit); err != nil {
								return 0, 0, false, true, err
							}
						}
					} else if rt == "9223372036854775808" {
						for _, ci := range cm.bvI {
							if ci < 0 || !hasRemBits(active, tokHit, remMask) {
								continue
							}
							if err := scanOptInt64TokenColumn(chunks[ci], numRows, remMask, math.MinInt64, false, setHit); err != nil {
								return 0, 0, false, true, err
							}
						}
					}
					if oct, parseErr := strconv.ParseUint(rt, 10, 8); parseErr == nil && len(strconv.FormatUint(oct, 10)) == len(rt) {
						for _, ci := range cm.bvIP {
							if ci < 0 || !hasRemBits(active, tokHit, remMask) {
								continue
							}
							if err := scanOptIPv4OctetColumn(chunks[ci], numRows, remMask, byte(oct), setHit); err != nil {
								return 0, 0, false, true, err
							}
						}
					}
					for _, ci := range cm.bvH {
						if ci < 0 || !hasRemBits(active, tokHit, remMask) {
							continue
						}
						if err := scanOptByteArrayColumn(chunks[ci], numRows, remMask, nil, func(b []byte) bool {
							return hexRawBytesHasToken(b, rt)
						}, setHit, nil); err != nil {
							return 0, 0, false, true, err
						}
					}
				}
				if cm.bvOverflow >= 0 && hasRemBits(active, tokHit, remMask) {
					var sV []string
					var iV []int64
					var ipV []uint32
					var hV []string
					if err := scanOptByteArrayColumn(chunks[cm.bvOverflow], numRows, remMask, nil, func(b []byte) bool {
						sV, iV, ipV, hV = sV[:0], iV[:0], ipV[:0], hV[:0]
						if decodeCLPOverflow(b, &sV, &iV, &ipV, &hV) != nil {
							return false
						}
						for _, s := range sV {
							if textHasToken(s, rt, ascii) {
								return true
							}
						}
						for _, iv := range iV {
							if textHasToken(strconv.FormatInt(iv, 10), rt, ascii) {
								return true
							}
						}
						for _, ip := range ipV {
							if textHasToken(formatIPv4(ip), rt, ascii) {
								return true
							}
						}
						if isNumHexTokenString(rt) {
							for _, hv := range hV {
								if hexRawBytesHasToken(stringToReadOnlyBytes(hv), rt) {
									return true
								}
							}
						}
						return false
					}, setHit, nil); err != nil {
						return 0, 0, false, true, err
					}
				}
			} else if cm.body >= 0 {
				if err := scanOptByteArrayColumn(chunks[cm.body], numRows, active, precheck, matchFn, setHit, nil); err != nil {
					return 0, 0, false, true, err
				}
			}

			// Check scalar string columns.
			for _, ci := range []int{cm.service, cm.host, cm.severity, cm.traceRaw, cm.spanRaw} {
				if ci < 0 || !hasRemBits(active, tokHit, remMask) {
					continue
				}
				if err := scanOptByteArrayColumn(chunks[ci], numRows, remMask, precheck, matchFn, setHit, nil); err != nil {
					return 0, 0, false, true, err
				}
			}
			// Check binary trace_id/span_id if token looks like hex.
			if isNumHexTokenString(rt) {
				for _, spec := range []struct {
					ci      int
					byteLen int
				}{{cm.traceBin, 16}, {cm.spanBin, 8}} {
					if spec.ci < 0 || !hasRemBits(active, tokHit, remMask) {
						continue
					}
					if err := scanOptFixedHexToken(chunks[spec.ci], numRows, spec.byteLen, remMask, rt, setHit); err != nil {
						return 0, 0, false, true, err
					}
				}
			}

			// Check promoted attrs & attrs_bin.
			for pi, ci := range cm.promoCols {
				if !hasRemBits(active, tokHit, remMask) {
					break
				}
				keyMatch := textHasToken(cm.promoKeys[pi], rt, ascii)
				if cm.promoIsIPv4[pi] {
					if keyMatch {
						if err := scanOptUint32SetColumn(chunks[ci], numRows, remMask, nil, true, setHit, nil); err != nil {
							return 0, 0, false, true, err
						}
					} else if isNumHexTokenString(rt) {
						if oct, parseErr := strconv.ParseUint(rt, 10, 8); parseErr == nil && len(strconv.FormatUint(oct, 10)) == len(rt) {
							if err := scanOptIPv4OctetColumn(chunks[ci], numRows, remMask, byte(oct), setHit); err != nil {
								return 0, 0, false, true, err
							}
						}
					}
					continue
				}
				if keyMatch {
					if err := scanOptByteArrayColumn(chunks[ci], numRows, remMask, nil, func([]byte) bool { return true }, setHit, nil); err != nil {
						return 0, 0, false, true, err
					}
				} else {
					if err := scanOptByteArrayColumn(chunks[ci], numRows, remMask, precheck, matchFn, setHit, nil); err != nil {
						return 0, 0, false, true, err
					}
				}
			}
			if cm.attrsBin >= 0 && hasRemBits(active, tokHit, remMask) {
				if err := scanOptByteArrayColumn(chunks[cm.attrsBin], numRows, remMask, precheck,
					func(b []byte) bool { return attrsBytesHasToken(b, rt, ascii) },
					setHit, nil,
				); err != nil {
					return 0, 0, false, true, err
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

	// Phase 2: Late Materialization for matching rows only.
	targets := bitsetCollectIndices(active, remainingLimit)
	if len(targets) == 0 {
		return int64(numRows), 0, false, true, nil
	}
	m := len(targets)
	seqs := make([]uint64, m)
	tss := make([]int64, m)
	var ingestDeltas []int64
	if sup, err := readUint64ColumnSelected(chunks[cm.seq], numRows, targets, seqs); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if sup, err := readInt64ColumnSelected(chunks[cm.timestamp], numRows, targets, tss); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if cm.ingestDelta >= 0 {
		ingestDeltas = make([]int64, m)
		if sup, err := readInt64ColumnSelected(chunks[cm.ingestDelta], numRows, targets, ingestDeltas); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	traceIDs := make([]string, m)
	if cm.traceBin >= 0 {
		if sup, err := readOptFixedHexColumnSelected(chunks[cm.traceBin], numRows, 16, targets, traceIDs); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.traceRaw >= 0 {
		rawT := make([]string, m)
		rawPres := make([]bool, m)
		if sup, err := readOptStringColumnSelected(chunks[cm.traceRaw], numRows, targets, rawT, rawPres, false); !sup || err != nil {
			return 0, 0, false, sup, err
		}
		for i := 0; i < m; i++ {
			if rawPres[i] {
				traceIDs[i] = rawT[i]
			}
		}
	}
	spanIDs := make([]string, m)
	if cm.spanBin >= 0 {
		if sup, err := readOptFixedHexColumnSelected(chunks[cm.spanBin], numRows, 8, targets, spanIDs); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.spanRaw >= 0 {
		rawS := make([]string, m)
		rawPres := make([]bool, m)
		if sup, err := readOptStringColumnSelected(chunks[cm.spanRaw], numRows, targets, rawS, rawPres, false); !sup || err != nil {
			return 0, 0, false, sup, err
		}
		for i := 0; i < m; i++ {
			if rawPres[i] {
				spanIDs[i] = rawS[i]
			}
		}
	}
	sevs := make([]string, m)
	sevNums := make([]int32, m)
	svcs := make([]string, m)
	hosts := make([]string, m)
	if sup, err := readStringColumnSelected(chunks[cm.severity], numRows, targets, sevs, false); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if cm.severityNum >= 0 {
		if sup, err := readInt32ColumnSelected(chunks[cm.severityNum], numRows, targets, sevNums); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if sup, err := readStringColumnSelected(chunks[cm.service], numRows, targets, svcs, false); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if sup, err := readStringColumnSelected(chunks[cm.host], numRows, targets, hosts, false); !sup || err != nil {
		return 0, 0, false, sup, err
	}

	useCLP := cm.bodyTmpl >= 0
	var (
		plainBodies []string
		bodyTmpls   []string
		sCols       [][]string
		sPres       [][]bool
		iCols       [][]int64
		iPres       [][]bool
		ipCols      [][]uint32
		ipPres      [][]bool
		hCols       [][]string
		hPres       [][]bool
		overflows   []string
		overPres    []bool
	)
	if useCLP {
		bodyTmpls = make([]string, m)
		if sup, err := readStringColumnSelected(chunks[cm.bodyTmpl], numRows, targets, bodyTmpls, false); !sup || err != nil {
			return 0, 0, false, sup, err
		}
		sCols = make([][]string, len(cm.bvS))
		sPres = make([][]bool, len(cm.bvS))
		for k, ci := range cm.bvS {
			if ci >= 0 {
				sCols[k] = make([]string, m)
				sPres[k] = make([]bool, m)
				if sup, err := readOptStringColumnSelected(chunks[ci], numRows, targets, sCols[k], sPres[k], false); !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		iCols = make([][]int64, len(cm.bvI))
		iPres = make([][]bool, len(cm.bvI))
		for k, ci := range cm.bvI {
			if ci >= 0 {
				iCols[k] = make([]int64, m)
				iPres[k] = make([]bool, m)
				if sup, err := readOptInt64ColumnSelected(chunks[ci], numRows, targets, iCols[k], iPres[k]); !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		ipCols = make([][]uint32, len(cm.bvIP))
		ipPres = make([][]bool, len(cm.bvIP))
		for k, ci := range cm.bvIP {
			if ci >= 0 {
				ipCols[k] = make([]uint32, m)
				ipPres[k] = make([]bool, m)
				if sup, err := readOptUint32ColumnSelected(chunks[ci], numRows, targets, ipCols[k], ipPres[k]); !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		hCols = make([][]string, len(cm.bvH))
		hPres = make([][]bool, len(cm.bvH))
		for k, ci := range cm.bvH {
			if ci >= 0 {
				hCols[k] = make([]string, m)
				hPres[k] = make([]bool, m)
				if sup, err := readOptStringColumnSelected(chunks[ci], numRows, targets, hCols[k], hPres[k], false); !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		if cm.bvOverflow >= 0 {
			overflows = make([]string, m)
			overPres = make([]bool, m)
			if sup, err := readOptStringColumnSelected(chunks[cm.bvOverflow], numRows, targets, overflows, overPres, false); !sup || err != nil {
				return 0, 0, false, sup, err
			}
		}
	} else {
		plainBodies = make([]string, m)
		if sup, err := readStringColumnSelected(chunks[cm.body], numRows, targets, plainBodies, false); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}

	var (
		promoVals [][]string
		promoPres [][]bool
		attrsBins []string
		attrsPres []bool
	)
	if !opts.SkipAttrs {
		if len(cm.promoCols) > 0 {
			promoVals = make([][]string, len(cm.promoCols))
			promoPres = make([][]bool, len(cm.promoCols))
			for pi, ci := range cm.promoCols {
				promoVals[pi] = make([]string, m)
				promoPres[pi] = make([]bool, m)
				var sup bool
				if cm.promoIsIPv4[pi] {
					sup, err = readOptIPv4StrColumnSelected(chunks[ci], numRows, targets, promoVals[pi], promoPres[pi])
				} else {
					sup, err = readOptStringColumnSelected(chunks[ci], numRows, targets, promoVals[pi], promoPres[pi], false)
				}
				if !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		if cm.attrsBin >= 0 {
			attrsBins = make([]string, m)
			attrsPres = make([]bool, m)
			if sup, err := readOptStringColumnSelected(chunks[cm.attrsBin], numRows, targets, attrsBins, attrsPres, false); !sup || err != nil {
				return 0, 0, false, sup, err
			}
		}
	}

	var sScratch []string
	var iScratch []int64
	var ipScratch []uint32
	var hScratch []string
	var bodyBuf []byte

	for i := 0; i < m; i++ {
		var ingestTS int64
		if ingestDeltas != nil {
			ingestTS = tss[i] + ingestDeltas[i]
		}
		var body string
		if useCLP {
			sScratch = sScratch[:0]
			for k := range sCols {
				if sPres[k] != nil && sPres[k][i] {
					sScratch = append(sScratch, sCols[k][i])
				} else {
					break
				}
			}
			iScratch = iScratch[:0]
			for k := range iCols {
				if iPres[k] != nil && iPres[k][i] {
					iScratch = append(iScratch, iCols[k][i])
				} else {
					break
				}
			}
			ipScratch = ipScratch[:0]
			for k := range ipCols {
				if ipPres[k] != nil && ipPres[k][i] {
					ipScratch = append(ipScratch, ipCols[k][i])
				} else {
					break
				}
			}
			hScratch = hScratch[:0]
			for k := range hCols {
				if hPres[k] != nil && hPres[k][i] {
					hScratch = append(hScratch, hCols[k][i])
				} else {
					break
				}
			}
			if overPres != nil && overPres[i] && overflows[i] != "" {
				if err := decodeCLPOverflow(stringToReadOnlyBytes(overflows[i]), &sScratch, &iScratch, &ipScratch, &hScratch); err != nil {
					return int64(numRows), emitted, false, true, err
				}
			}
			bodyBuf, err = appendDecodedCLP(bodyBuf[:0], bodyTmpls[i], sScratch, iScratch, ipScratch, hScratch)
			if err != nil {
				return int64(numRows), emitted, false, true, err
			}
			body = string(bodyBuf)
		} else {
			body = plainBodies[i]
		}

		var attrs map[string]string
		if !opts.SkipAttrs {
			if attrsPres != nil && attrsPres[i] && attrsBins[i] != "" {
				attrs, err = decodeAttrs(attrsBins[i])
				if err != nil {
					return int64(numRows), emitted, false, true, err
				}
			}
			for pi, pk := range cm.promoKeys {
				if promoPres[pi][i] {
					if attrs == nil {
						attrs = make(map[string]string, len(cm.promoKeys))
					}
					attrs[pk] = promoVals[pi][i]
				}
			}
		}

		rec := model.LogRecord{
			TenantID:    segTenantID,
			Seq:         seqs[i],
			Timestamp:   tss[i],
			IngestTS:    ingestTS,
			TraceID:     traceIDs[i],
			SpanID:      spanIDs[i],
			Severity:    sevs[i],
			SeverityNum: sevNums[i],
			Service:     svcs[i],
			Host:        hosts[i],
			Body:        body,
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

func hasRemBits(active, hit, rem []uint64) bool {
	anyRem := false
	for wi := range active {
		r := active[wi] &^ hit[wi]
		rem[wi] = r
		if r != 0 {
			anyRem = true
		}
	}
	return anyRem
}

func matchHexOrRawIDFilter(chunks []parquet.ColumnChunk, binCol, rawCol, numRows, byteLen int, active []uint64, vals []string, setHit func(int)) error {
	var hexTargets [][]byte
	var rawTargets [][]byte
	for _, v := range vals {
		if v == "" {
			continue
		}
		buf := make([]byte, byteLen)
		if decodeLowerHexInto(v, buf) {
			hexTargets = append(hexTargets, buf)
		} else {
			rawTargets = append(rawTargets, []byte(v))
		}
	}
	if binCol >= 0 && len(hexTargets) > 0 {
		if err := scanOptFixedHexColumn(chunks[binCol], numRows, byteLen, active, hexTargets, setHit); err != nil {
			return err
		}
	}
	if rawCol >= 0 && len(rawTargets) > 0 {
		if err := scanOptByteArrayColumn(chunks[rawCol], numRows, active, nil, func(b []byte) bool {
			for _, rt := range rawTargets {
				if bytes.Equal(b, rt) {
					return true
				}
			}
			return false
		}, setHit, nil); err != nil {
			return err
		}
	}
	return nil
}

func scanOptFixedHexToken(chunk parquet.ColumnChunk, numRows, byteLen int, rowBits []uint64, lowerTok string, onMatch func(int)) error {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()
	rowBase := 0
	var hexBuf [32]byte
	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		pVals := page.Data()
		data, sz := pVals.FixedLenByteArray()
		if sz == byteLen {
			if numNulls == 0 {
				for i := 0; i < limit; i++ {
					ri := rowBase + i
					if rowBits != nil && (rowBits[ri>>6]&(1<<(uint(ri)&63))) == 0 {
						continue
					}
					hex.Encode(hexBuf[:byteLen*2], data[i*byteLen:(i+1)*byteLen])
					if bytes.Equal(hexBuf[:byteLen*2], stringToReadOnlyBytes(lowerTok)) {
						onMatch(ri)
					}
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					ri := rowBase + i
					active := rowBits == nil || (rowBits[ri>>6]&(1<<(uint(ri)&63))) != 0
					if defLevels[i] != 0 {
						if active {
							hex.Encode(hexBuf[:byteLen*2], data[vi*byteLen:(vi+1)*byteLen])
							if bytes.Equal(hexBuf[:byteLen*2], stringToReadOnlyBytes(lowerTok)) {
								onMatch(ri)
							}
						}
						vi++
					}
				}
			}
		}
		parquet.Release(page)
		rowBase += pRows
	}
	return nil
}

func matchAttrKeysInV2(
	chunks []parquet.ColumnChunk,
	cm *logV2ColMap,
	numRows int,
	active []uint64,
	keys []string,
	vals []string,
	allowEmpty bool,
	setHit func(int),
) error {
	words := len(active)
	seenAnyKey := make([]uint64, words)
	var rem []uint64

	// Check promoted attr columns first.
	for _, k := range keys {
		if pi, ok := cm.promoMap[k]; ok {
			ci := cm.promoCols[pi]
			if cm.promoIsIPv4[pi] {
				var wantIPs []uint32
				for _, v := range vals {
					if ip, okIP := parseCanonicalIPv4(v); okIP {
						wantIPs = append(wantIPs, ip)
					}
				}
				var onPres func(int)
				if allowEmpty {
					onPres = func(ri int) { seenAnyKey[ri>>6] |= 1 << (uint(ri) & 63) }
				}
				if len(wantIPs) > 0 || allowEmpty {
					if err := scanOptUint32SetColumn(chunks[ci], numRows, active, wantIPs, false,
						func(ri int) {
							seenAnyKey[ri>>6] |= 1 << (uint(ri) & 63)
							setHit(ri)
						},
						onPres,
					); err != nil {
						return err
					}
				}
				continue
			}
			if err := scanOptByteArrayColumn(chunks[ci], numRows, active, nil,
				func(b []byte) bool {
					for _, v := range vals {
						if bytes.Equal(b, stringToReadOnlyBytes(v)) {
							return true
						}
					}
					return false
				},
				func(ri int) {
					seenAnyKey[ri>>6] |= 1 << (uint(ri) & 63)
					setHit(ri)
				},
				nil,
			); err != nil {
				return err
			}
			if allowEmpty {
				// Record rows where this promoted key was non-null (present).
				if err := scanOptByteArrayColumn(chunks[ci], numRows, active, nil,
					func(b []byte) bool { return len(b) > 0 },
					func(ri int) { seenAnyKey[ri>>6] |= 1 << (uint(ri) & 63) },
					nil,
				); err != nil {
					return err
				}
			}
		}
	}

	if cm.attrsBin >= 0 {
		// Check attrs_bin only for rows not already matched.
		rem = active
		if err := scanOptByteArrayColumn(chunks[cm.attrsBin], numRows, rem, nil,
			func(b []byte) bool {
				s := string(b)
				for _, v := range vals {
					if attrsRawMatchValues(s, keys, v) {
						return true
					}
				}
				return false
			},
			func(ri int) {
				seenAnyKey[ri>>6] |= 1 << (uint(ri) & 63)
				setHit(ri)
			},
			func(ri int) {
				if allowEmpty && (seenAnyKey[ri>>6]&(1<<(uint(ri)&63))) == 0 {
					setHit(ri)
				}
			},
		); err != nil {
			return err
		}
	} else if allowEmpty {
		// No attrs_bin column: any row with none of the promoted keys non-empty matches "".
		for i := 0; i < numRows; i++ {
			if (active[i>>6]&(1<<(uint(i)&63))) != 0 && (seenAnyKey[i>>6]&(1<<(uint(i)&63))) == 0 {
				setHit(i)
			}
		}
	}
	return nil
}

// --- Spans V2 and Metrics V2 Readers ---

type spanV2ColMap struct {
	tenantID    int
	seq         int
	timestamp   int
	durationNS  int
	endTSDelta  int
	traceBin    int
	traceRaw    int
	spanBin     int
	spanRaw     int
	parentBin   int
	parentRaw   int
	service     int
	operation   int
	kind        int
	statusCode  int
	statusMsg   int
	host        int
	eventsBin   int
	promoKeys   []string
	promoCols   []int
	attrsBin    int
}

func resolveSpanV2ColMap(rg parquet.RowGroup) (spanV2ColMap, bool) {
	cm := spanV2ColMap{
		tenantID: -1, seq: -1, timestamp: -1, durationNS: -1, endTSDelta: -1,
		traceBin: -1, traceRaw: -1, spanBin: -1, spanRaw: -1, parentBin: -1, parentRaw: -1,
		service: -1, operation: -1, kind: -1, statusCode: -1, statusMsg: -1, host: -1,
		eventsBin: -1, attrsBin: -1,
	}
	for i, path := range rg.Schema().Columns() {
		if len(path) != 1 {
			continue
		}
		name := path[0]
		switch {
		case name == "tenant_id":
			cm.tenantID = i
		case name == "seq":
			cm.seq = i
		case name == "timestamp":
			cm.timestamp = i
		case name == "duration_ns":
			cm.durationNS = i
		case name == "end_ts_delta":
			cm.endTSDelta = i
		case name == "trace_id_bin":
			cm.traceBin = i
		case name == "trace_id_raw":
			cm.traceRaw = i
		case name == "span_id_bin":
			cm.spanBin = i
		case name == "span_id_raw":
			cm.spanRaw = i
		case name == "parent_span_id_bin":
			cm.parentBin = i
		case name == "parent_span_id_raw":
			cm.parentRaw = i
		case name == "service":
			cm.service = i
		case name == "operation":
			cm.operation = i
		case name == "kind":
			cm.kind = i
		case name == "status_code":
			cm.statusCode = i
		case name == "status_msg":
			cm.statusMsg = i
		case name == "host":
			cm.host = i
		case name == "events_bin":
			cm.eventsBin = i
		case name == "attrs_bin":
			cm.attrsBin = i
		case strings.HasPrefix(name, "attr."):
			cm.promoKeys = append(cm.promoKeys, name[len("attr."):])
			cm.promoCols = append(cm.promoCols, i)
		}
	}
	ok := cm.tenantID >= 0 && cm.seq >= 0 && cm.timestamp >= 0 && cm.durationNS >= 0 && cm.service >= 0 && cm.operation >= 0 && cm.kind >= 0 && cm.statusCode >= 0 && cm.host >= 0
	return cm, ok
}

func scanSpanRowGroupV2(
	rg parquet.RowGroup,
	segTenantID string,
	opts ScanOptions,
	reqTokens []string,
	reqASCII []bool,
	coreOnly bool,
	remainingLimit int,
	emit func(model.SpanRecord) bool,
) (scanned int64, emitted int, stop bool, supported bool, err error) {
	numRows := int(rg.NumRows())
	if numRows <= 0 {
		return 0, 0, false, true, nil
	}
	cm, ok := resolveSpanV2ColMap(rg)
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
	durs := make([]int64, numRows)
	if sup, err := readInt64ColumnAll(chunks[cm.durationNS], numRows, durs); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	var endDeltas []int64
	if cm.endTSDelta >= 0 {
		endDeltas = make([]int64, numRows)
		if sup, err := readInt64ColumnAll(chunks[cm.endTSDelta], numRows, endDeltas); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	traceIDs := make([]string, numRows)
	if cm.traceBin >= 0 {
		if sup, err := readOptFixedHexColumnAll(chunks[cm.traceBin], numRows, 16, traceIDs); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.traceRaw >= 0 {
		rt := make([]string, numRows)
		rp := make([]bool, numRows)
		if sup, err := readOptStringColumnAll(chunks[cm.traceRaw], numRows, rt, rp, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
		for i := 0; i < numRows; i++ {
			if rp[i] {
				traceIDs[i] = rt[i]
			}
		}
	}
	spanIDs := make([]string, numRows)
	if cm.spanBin >= 0 {
		if sup, err := readOptFixedHexColumnAll(chunks[cm.spanBin], numRows, 8, spanIDs); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.spanRaw >= 0 {
		rs := make([]string, numRows)
		rp := make([]bool, numRows)
		if sup, err := readOptStringColumnAll(chunks[cm.spanRaw], numRows, rs, rp, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
		for i := 0; i < numRows; i++ {
			if rp[i] {
				spanIDs[i] = rs[i]
			}
		}
	}
	parentIDs := make([]string, numRows)
	if cm.parentBin >= 0 {
		if sup, err := readOptFixedHexColumnAll(chunks[cm.parentBin], numRows, 8, parentIDs); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.parentRaw >= 0 {
		rps := make([]string, numRows)
		rp := make([]bool, numRows)
		if sup, err := readOptStringColumnAll(chunks[cm.parentRaw], numRows, rps, rp, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
		for i := 0; i < numRows; i++ {
			if rp[i] {
				parentIDs[i] = rps[i]
			}
		}
	}

	svcs := make([]string, numRows)
	ops := make([]string, numRows)
	kinds := make([]string, numRows)
	codes := make([]string, numRows)
	hosts := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.service], numRows, svcs, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if sup, err := readStringColumnAll(chunks[cm.operation], numRows, ops, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if sup, err := readStringColumnAll(chunks[cm.kind], numRows, kinds, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if sup, err := readStringColumnAll(chunks[cm.statusCode], numRows, codes, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	if sup, err := readStringColumnAll(chunks[cm.host], numRows, hosts, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}

	var statusMsgs []string
	var statusPres []bool
	var eventsBins []string
	var eventsPres []bool
	if !coreOnly {
		if cm.statusMsg >= 0 {
			statusMsgs = make([]string, numRows)
			statusPres = make([]bool, numRows)
			if sup, err := readOptStringColumnAll(chunks[cm.statusMsg], numRows, statusMsgs, statusPres, sharePage); !sup || err != nil {
				return 0, 0, false, sup, err
			}
		}
		if cm.eventsBin >= 0 {
			eventsBins = make([]string, numRows)
			eventsPres = make([]bool, numRows)
			if sup, err := readOptStringColumnAll(chunks[cm.eventsBin], numRows, eventsBins, eventsPres, sharePage); !sup || err != nil {
				return 0, 0, false, sup, err
			}
		}
	}

	var (
		promoVals [][]string
		promoPres [][]bool
		attrsBins []string
		attrsPres []bool
	)
	if !coreOnly && !opts.SkipAttrs {
		if len(cm.promoCols) > 0 {
			promoVals = make([][]string, len(cm.promoCols))
			promoPres = make([][]bool, len(cm.promoCols))
			for pi, ci := range cm.promoCols {
				promoVals[pi] = make([]string, numRows)
				promoPres[pi] = make([]bool, numRows)
				if sup, err := readOptStringColumnAll(chunks[ci], numRows, promoVals[pi], promoPres[pi], sharePage); !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		if cm.attrsBin >= 0 {
			attrsBins = make([]string, numRows)
			attrsPres = make([]bool, numRows)
			if sup, err := readOptStringColumnAll(chunks[cm.attrsBin], numRows, attrsBins, attrsPres, sharePage); !sup || err != nil {
				return 0, 0, false, sup, err
			}
		}
	}

	needPredicates := len(opts.BloomEquals) > 0 || len(reqTokens) > 0
	for i := 0; i < numRows; i++ {
		scanned++
		if tenants[i] != segTenantID || !matchesTS(tss[i], opts) {
			continue
		}
		endTS := tss[i] + durs[i]
		if endDeltas != nil {
			endTS += endDeltas[i]
		}
		var statusMsg string
		if statusPres != nil && statusPres[i] {
			statusMsg = statusMsgs[i]
		}
		var events []model.SpanEvent
		if eventsPres != nil && eventsPres[i] && eventsBins[i] != "" {
			events, err = decodeSpanEventsBinary(tss[i], stringToReadOnlyBytes(eventsBins[i]))
			if err != nil {
				return scanned, emitted, false, true, err
			}
		}
		var attrs map[string]string
		if !coreOnly && !opts.SkipAttrs {
			if attrsPres != nil && attrsPres[i] && attrsBins[i] != "" {
				attrs, err = decodeAttrs(attrsBins[i])
				if err != nil {
					return scanned, emitted, false, true, err
				}
			}
			for pi, pk := range cm.promoKeys {
				if promoPres[pi][i] {
					if attrs == nil {
						attrs = make(map[string]string, len(cm.promoKeys))
					}
					attrs[pk] = promoVals[pi][i]
				}
			}
		}
		rec := model.SpanRecord{
			TenantID:     tenants[i],
			Seq:          seqs[i],
			Timestamp:    tss[i],
			EndTimestamp: endTS,
			DurationNS:   durs[i],
			TraceID:      traceIDs[i],
			SpanID:       spanIDs[i],
			ParentSpanID: parentIDs[i],
			Service:      svcs[i],
			Operation:    ops[i],
			Kind:         kinds[i],
			StatusCode:   codes[i],
			StatusMsg:    statusMsg,
			Host:         hosts[i],
			Attrs:        attrs,
			Events:       events,
		}
		if needPredicates && !matchesSpanPredicates(&rec, opts, reqTokens) {
			continue
		}
		if emit != nil && !emit(rec) {
			return scanned, emitted, true, true, nil
		}
		emitted++
		if remainingLimit > 0 && emitted >= remainingLimit {
			return scanned, emitted, true, true, nil
		}
	}
	_ = reqASCII
	return scanned, emitted, false, true, nil
}

type metricV2ColMap struct {
	tenantID    int
	seq         int
	timestamp   int
	name        int
	kind        int
	value       int
	count       int
	sum         int
	bucketsBin  int
	countsBin   int
	service     int
	host        int
	exTraceBin  int
	exTraceRaw  int
	exSpanBin   int
	exSpanRaw   int
	promoKeys   []string
	promoCols   []int
	attrsBin    int
}

func resolveMetricV2ColMap(rg parquet.RowGroup) (metricV2ColMap, bool) {
	cm := metricV2ColMap{
		tenantID: -1, seq: -1, timestamp: -1, name: -1, kind: -1, value: -1,
		count: -1, sum: -1, bucketsBin: -1, countsBin: -1, service: -1, host: -1,
		exTraceBin: -1, exTraceRaw: -1, exSpanBin: -1, exSpanRaw: -1, attrsBin: -1,
	}
	for i, path := range rg.Schema().Columns() {
		if len(path) != 1 {
			continue
		}
		name := path[0]
		switch {
		case name == "tenant_id":
			cm.tenantID = i
		case name == "seq":
			cm.seq = i
		case name == "timestamp":
			cm.timestamp = i
		case name == "name":
			cm.name = i
		case name == "kind":
			cm.kind = i
		case name == "value":
			cm.value = i
		case name == "count":
			cm.count = i
		case name == "sum":
			cm.sum = i
		case name == "buckets_bin":
			cm.bucketsBin = i
		case name == "bucket_counts_bin":
			cm.countsBin = i
		case name == "service":
			cm.service = i
		case name == "host":
			cm.host = i
		case name == "exemplar_trace_id_bin":
			cm.exTraceBin = i
		case name == "exemplar_trace_id_raw":
			cm.exTraceRaw = i
		case name == "exemplar_span_id_bin":
			cm.exSpanBin = i
		case name == "exemplar_span_id_raw":
			cm.exSpanRaw = i
		case name == "attrs_bin":
			cm.attrsBin = i
		case strings.HasPrefix(name, "attr."):
			cm.promoKeys = append(cm.promoKeys, name[len("attr."):])
			cm.promoCols = append(cm.promoCols, i)
		}
	}
	ok := cm.tenantID >= 0 && cm.seq >= 0 && cm.timestamp >= 0 && cm.name >= 0 && cm.kind >= 0 && cm.value >= 0 && cm.service >= 0 && cm.host >= 0
	return cm, ok
}

func scanMetricRowGroupV2(
	rg parquet.RowGroup,
	segTenantID string,
	opts ScanOptions,
	reqTokens []string,
	remainingLimit int,
	emit func(model.MetricPoint) bool,
) (scanned int64, emitted int, stop bool, supported bool, err error) {
	numRows := int(rg.NumRows())
	if numRows <= 0 {
		return 0, 0, false, true, nil
	}
	cm, ok := resolveMetricV2ColMap(rg)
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
	names := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.name], numRows, names, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	kinds := make([]string, numRows)
	if sup, err := readStringColumnAll(chunks[cm.kind], numRows, kinds, sharePage); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	vals := make([]float64, numRows)
	if sup, err := readFloat64ColumnAll(chunks[cm.value], numRows, vals); !sup || err != nil {
		return 0, 0, false, sup, err
	}
	var counts []uint64
	if cm.count >= 0 {
		counts = make([]uint64, numRows)
		if sup, err := readUint64ColumnAll(chunks[cm.count], numRows, counts); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	var sums []float64
	if cm.sum >= 0 {
		sums = make([]float64, numRows)
		if sup, err := readFloat64ColumnAll(chunks[cm.sum], numRows, sums); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	var bucketsBins []string
	var bucketsPres []bool
	if cm.bucketsBin >= 0 {
		bucketsBins = make([]string, numRows)
		bucketsPres = make([]bool, numRows)
		if sup, err := readOptStringColumnAll(chunks[cm.bucketsBin], numRows, bucketsBins, bucketsPres, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	var countsBins []string
	var countsPres []bool
	if cm.countsBin >= 0 {
		countsBins = make([]string, numRows)
		countsPres = make([]bool, numRows)
		if sup, err := readOptStringColumnAll(chunks[cm.countsBin], numRows, countsBins, countsPres, sharePage); !sup || err != nil {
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
	exTraces := make([]string, numRows)
	if cm.exTraceBin >= 0 {
		if sup, err := readOptFixedHexColumnAll(chunks[cm.exTraceBin], numRows, 16, exTraces); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.exTraceRaw >= 0 {
		et := make([]string, numRows)
		ep := make([]bool, numRows)
		if sup, err := readOptStringColumnAll(chunks[cm.exTraceRaw], numRows, et, ep, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
		for i := 0; i < numRows; i++ {
			if ep[i] {
				exTraces[i] = et[i]
			}
		}
	}
	exSpans := make([]string, numRows)
	if cm.exSpanBin >= 0 {
		if sup, err := readOptFixedHexColumnAll(chunks[cm.exSpanBin], numRows, 8, exSpans); !sup || err != nil {
			return 0, 0, false, sup, err
		}
	}
	if cm.exSpanRaw >= 0 {
		es := make([]string, numRows)
		ep := make([]bool, numRows)
		if sup, err := readOptStringColumnAll(chunks[cm.exSpanRaw], numRows, es, ep, sharePage); !sup || err != nil {
			return 0, 0, false, sup, err
		}
		for i := 0; i < numRows; i++ {
			if ep[i] {
				exSpans[i] = es[i]
			}
		}
	}

	var (
		promoVals [][]string
		promoPres [][]bool
		attrsBins []string
		attrsPres []bool
	)
	if !opts.SkipAttrs {
		if len(cm.promoCols) > 0 {
			promoVals = make([][]string, len(cm.promoCols))
			promoPres = make([][]bool, len(cm.promoCols))
			for pi, ci := range cm.promoCols {
				promoVals[pi] = make([]string, numRows)
				promoPres[pi] = make([]bool, numRows)
				if sup, err := readOptStringColumnAll(chunks[ci], numRows, promoVals[pi], promoPres[pi], sharePage); !sup || err != nil {
					return 0, 0, false, sup, err
				}
			}
		}
		if cm.attrsBin >= 0 {
			attrsBins = make([]string, numRows)
			attrsPres = make([]bool, numRows)
			if sup, err := readOptStringColumnAll(chunks[cm.attrsBin], numRows, attrsBins, attrsPres, sharePage); !sup || err != nil {
				return 0, 0, false, sup, err
			}
		}
	}

	// Cache decoded buckets slices by raw byte string because histograms share identical bucket arrays.
	bucketCache := make(map[string][]float64, 4)
	needPredicates := len(opts.BloomEquals) > 0 || len(reqTokens) > 0
	for i := 0; i < numRows; i++ {
		scanned++
		if tenants[i] != segTenantID || !matchesTS(tss[i], opts) {
			continue
		}
		var cnt uint64
		if counts != nil {
			cnt = counts[i]
		}
		var sum float64
		if sums != nil {
			sum = sums[i]
		}
		var buckets []float64
		if bucketsPres != nil && bucketsPres[i] && bucketsBins[i] != "" {
			if cached, ok := bucketCache[bucketsBins[i]]; ok {
				buckets = cached
			} else {
				buckets, err = decodeBucketsBinary(stringToReadOnlyBytes(bucketsBins[i]))
				if err != nil {
					return scanned, emitted, false, true, err
				}
				bucketCache[bucketsBins[i]] = buckets
			}
		}
		var bucketCounts []uint64
		if countsPres != nil && countsPres[i] && countsBins[i] != "" {
			bucketCounts, err = decodeBucketCountsBinary(stringToReadOnlyBytes(countsBins[i]))
			if err != nil {
				return scanned, emitted, false, true, err
			}
		}
		var attrs map[string]string
		if !opts.SkipAttrs {
			if attrsPres != nil && attrsPres[i] && attrsBins[i] != "" {
				attrs, err = decodeAttrs(attrsBins[i])
				if err != nil {
					return scanned, emitted, false, true, err
				}
			}
			for pi, pk := range cm.promoKeys {
				if promoPres[pi][i] {
					if attrs == nil {
						attrs = make(map[string]string, len(cm.promoKeys))
					}
					attrs[pk] = promoVals[pi][i]
				}
			}
		}
		rec := model.MetricPoint{
			TenantID:        tenants[i],
			Seq:             seqs[i],
			Timestamp:       tss[i],
			Name:            names[i],
			Kind:            kinds[i],
			Value:           vals[i],
			Count:           cnt,
			Sum:             sum,
			Buckets:         buckets,
			BucketCounts:    bucketCounts,
			Service:         svcs[i],
			Host:            hosts[i],
			Attrs:           attrs,
			ExemplarTraceID: exTraces[i],
			ExemplarSpanID:  exSpans[i],
		}
		if needPredicates && !matchesMetricPredicates(&rec, opts, reqTokens) {
			continue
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

type optStrCol struct {
	isDict bool
	dc     dictColData
	vals   []string
	pres   []bool
}

func (c *optStrCol) at(i int) (string, bool) {
	if c.isDict {
		if i < len(c.dc.codes) {
			code := c.dc.codes[i]
			if code >= 0 && int(code) < len(c.dc.dict) {
				return c.dc.dict[code], true
			}
		}
		return "", false
	}
	if i < len(c.pres) && c.pres[i] {
		return c.vals[i], true
	}
	return "", false
}

func readOptStrOrDictAll(chunk parquet.ColumnChunk, numRows int, sharePage bool) (optStrCol, bool, error) {
	if dc, ok := readDictColData(chunk, numRows, true, false, false); ok {
		return optStrCol{isDict: true, dc: dc}, true, nil
	}
	vals := make([]string, numRows)
	pres := make([]bool, numRows)
	sup, err := readOptStringColumnAll(chunk, numRows, vals, pres, sharePage)
	return optStrCol{isDict: false, vals: vals, pres: pres}, sup, err
}

// --- Vectorized Dictionary-Code Log Aggregation (TryAggregateLogSegment) ---

var (
	aggInt32Pool   = sync.Pool{New: func() any { s := make([]int32, 0, 8192); return &s }}
	aggInt64Pool   = sync.Pool{New: func() any { s := make([]int64, 0, 8192); return &s }}
	aggUint64Pool  = sync.Pool{New: func() any { s := make([]uint64, 0, 1024); return &s }}
	aggStrPool     = sync.Pool{New: func() any { s := make([]string, 0, 256); return &s }}
	aggBoolPool    = sync.Pool{New: func() any { s := make([]bool, 0, 256); return &s }}
	aggDictMapPool = sync.Pool{New: func() any { m := make(map[string]int32, 256); return m }}
)

func borrowInt32Slice(n int) []int32 {
	sp := aggInt32Pool.Get().(*[]int32)
	s := *sp
	if cap(s) < n {
		s = make([]int32, n)
	} else {
		s = s[:n]
	}
	return s
}

func returnInt32Slice(s []int32) {
	if cap(s) > 0 && cap(s) <= 131072 {
		s = s[:0]
		aggInt32Pool.Put(&s)
	}
}

func borrowInt64Slice(n int) []int64 {
	sp := aggInt64Pool.Get().(*[]int64)
	s := *sp
	if cap(s) < n {
		s = make([]int64, n)
	} else {
		s = s[:n]
	}
	return s
}

func returnInt64Slice(s []int64) {
	if cap(s) > 0 && cap(s) <= 131072 {
		s = s[:0]
		aggInt64Pool.Put(&s)
	}
}

func borrowUint64Slice(n int) []uint64 {
	sp := aggUint64Pool.Get().(*[]uint64)
	s := *sp
	if cap(s) < n {
		s = make([]uint64, n)
	} else {
		s = s[:n]
	}
	return s
}

func returnUint64Slice(s []uint64) {
	if cap(s) > 0 && cap(s) <= 131072 {
		s = s[:0]
		aggUint64Pool.Put(&s)
	}
}

func borrowStrSlice(n int) []string {
	sp := aggStrPool.Get().(*[]string)
	s := *sp
	if cap(s) < n {
		s = make([]string, n)
	} else {
		s = s[:n]
	}
	return s
}

func returnStrSlice(s []string) {
	if cap(s) > 0 && cap(s) <= 16384 {
		clear(s[:cap(s)])
		s = s[:0]
		aggStrPool.Put(&s)
	}
}

func borrowBoolSlice(n int) []bool {
	sp := aggBoolPool.Get().(*[]bool)
	s := *sp
	if cap(s) < n {
		s = make([]bool, n)
	} else {
		s = s[:n]
	}
	return s
}

func returnBoolSlice(s []bool) {
	if cap(s) > 0 && cap(s) <= 16384 {
		s = s[:0]
		aggBoolPool.Put(&s)
	}
}

func borrowDictMap() map[string]int32 {
	m := aggDictMapPool.Get().(map[string]int32)
	clear(m)
	return m
}

func returnDictMap(m map[string]int32) {
	if m != nil && len(m) <= 16384 {
		clear(m)
		aggDictMapPool.Put(m)
	}
}

type dictColData struct {
	dict    []string
	codes   []int32 // per-row dictionary index (-1 if absent/null)
	isDict  bool
	plain   []string
	present []bool
	pooled  bool
}

func releaseDictColData(dc dictColData) {
	if !dc.pooled {
		return
	}
	returnStrSlice(dc.dict)
	returnInt32Slice(dc.codes)
}

func readDictColData(chunk parquet.ColumnChunk, numRows int, optional bool, synthDict bool, usePool bool) (dictColData, bool) {
	pages := chunk.Pages()
	defer func() { _ = pages.Close() }()

	// Fast path: check first page; if single-page dictionary, zero map overhead!
	var out dictColData
	var codes []int32
	if usePool {
		codes = borrowInt32Slice(numRows)
	} else {
		codes = make([]int32, numRows)
	}
	rowBase := 0
	var dictMap map[string]int32
	var dictList []string
	if usePool {
		dictList = borrowStrSlice(0)
	}
	abort := func() (dictColData, bool) {
		if usePool {
			returnInt32Slice(codes)
			returnStrSlice(dictList)
		}
		if dictMap != nil && usePool {
			returnDictMap(dictMap)
		}
		return out, false
	}

	for rowBase < numRows {
		page, err := pages.ReadPage()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return abort()
		}
		pRows := int(page.NumValues())
		limit := min(pRows, numRows-rowBase)
		numNulls := page.NumNulls()
		if numNulls == int64(pRows) {
			for i := 0; i < limit; i++ {
				codes[rowBase+i] = -1
			}
			parquet.Release(page)
			rowBase += pRows
			continue
		}
		defLevels := page.DefinitionLevels()
		if numNulls > 0 && len(defLevels) < limit {
			parquet.Release(page)
			return abort()
		}

		dict := page.Dictionary()
		if dict == nil {
			if !synthDict {
				parquet.Release(page)
				return abort()
			}
			pVals := page.Data()
			pData, pOffs := pVals.ByteArray()
			pBacking := string(pData)
			if dictMap == nil {
				if usePool {
					dictMap = borrowDictMap()
				} else {
					dictMap = make(map[string]int32, min(numRows, 4096))
				}
			}
			if numNulls == 0 {
				if len(pOffs) <= limit {
					parquet.Release(page)
					return abort()
				}
				for i := 0; i < limit; i++ {
					s := pBacking[pOffs[i]:pOffs[i+1]]
					gid, ok := dictMap[s]
					if !ok {
						gid = int32(len(dictList))
						dictList = append(dictList, s)
						dictMap[s] = gid
					}
					codes[rowBase+i] = gid
				}
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						if vi+1 >= len(pOffs) {
							parquet.Release(page)
							return abort()
						}
						s := pBacking[pOffs[vi]:pOffs[vi+1]]
						vi++
						gid, ok := dictMap[s]
						if !ok {
							gid = int32(len(dictList))
							dictList = append(dictList, s)
							dictMap[s] = gid
						}
						codes[rowBase+i] = gid
					} else {
						codes[rowBase+i] = -1
					}
				}
			}
			parquet.Release(page)
			rowBase += pRows
			continue
		}

		dictVals := dict.Page().Data()
		dData, dOffs := dictVals.ByteArray()
		dLen := len(dOffs) - 1
		if dLen < 0 {
			parquet.Release(page)
			return abort()
		}
		pVals := page.Data()
		idxs := pVals.Int32()

		dictBacking := string(dData)
		if rowBase == 0 && pRows >= numRows {
			// Single dictionary page for the whole row group: zero remapping!
			if usePool {
				dictList = borrowStrSlice(dLen)
			} else {
				dictList = make([]string, dLen)
			}
			for di := 0; di < dLen; di++ {
				dictList[di] = dictBacking[dOffs[di]:dOffs[di+1]]
			}
			if numNulls == 0 {
				if len(idxs) < limit {
					parquet.Release(page)
					return abort()
				}
				copy(codes, idxs[:limit])
			} else {
				vi := 0
				for i := 0; i < limit; i++ {
					if defLevels[i] != 0 {
						if vi >= len(idxs) {
							parquet.Release(page)
							return abort()
						}
						codes[i] = idxs[vi]
						vi++
					} else {
						codes[i] = -1
					}
				}
			}
			parquet.Release(page)
			return dictColData{dict: dictList, codes: codes, isDict: true, pooled: usePool}, true
		}

		// Multi-page RG: unify dictionary entries across pages.
		if dictMap == nil {
			if usePool {
				dictMap = borrowDictMap()
			} else {
				dictMap = make(map[string]int32, dLen*2)
			}
		}
		var remap []int32
		if usePool {
			remap = borrowInt32Slice(dLen)
		} else {
			remap = make([]int32, dLen)
		}
		for di := 0; di < dLen; di++ {
			s := dictBacking[dOffs[di]:dOffs[di+1]]
			if gid, ok := dictMap[s]; ok {
				remap[di] = gid
			} else {
				gid = int32(len(dictList))
				dictList = append(dictList, s)
				dictMap[s] = gid
				remap[di] = gid
			}
		}
		if numNulls == 0 {
			if len(idxs) < limit {
				if usePool {
					returnInt32Slice(remap)
				}
				parquet.Release(page)
				return abort()
			}
			for i := 0; i < limit; i++ {
				codes[rowBase+i] = remap[idxs[i]]
			}
		} else {
			vi := 0
			for i := 0; i < limit; i++ {
				if defLevels[i] != 0 {
					if vi >= len(idxs) {
						if usePool {
							returnInt32Slice(remap)
						}
						parquet.Release(page)
						return abort()
					}
					codes[rowBase+i] = remap[idxs[vi]]
					vi++
				} else {
					codes[rowBase+i] = -1
				}
			}
		}
		if usePool {
			returnInt32Slice(remap)
		}
		parquet.Release(page)
		rowBase += pRows
	}
	if dictMap != nil && usePool {
		returnDictMap(dictMap)
	}
	_ = optional
	return dictColData{dict: dictList, codes: codes, isDict: true, pooled: usePool}, true
}

// TryAggregateLogSegment aggregates a log segment directly over dictionary codes
// when all predicates, group-by fields, and aggregations are supported.
func (e *Engine) TryAggregateLogSegment(
	ctx context.Context,
	seg model.SegmentMeta,
	opts ScanOptions,
	extraFilters [][3]string,
	groupBy []string,
	binDurNS int64,
	aggs [][2]string,
	onGroup func(
		groupKeys []string,
		groupPresent []bool,
		binTS int64,
		count int64,
		fieldCounts []int64,
		sums []float64,
		mins []any,
		maxs []any,
		distincts [][]string,
	) error,
) (scanned int64, pruned bool, handled bool, err error) {
	if seg.Signal != model.SignalLogs {
		return 0, false, false, nil
	}
	// Validate supported aggs and groupBy fields before any I/O.
	for _, ag := range aggs {
		switch ag[0] {
		case "count", "sum", "avg", "min", "max", "dc":
		default:
			return 0, false, false, nil
		}
	}
	for _, f := range extraFilters {
		switch f[1] {
		case "==", "!=", "contains", "startswith", "endswith":
		default:
			return 0, false, false, nil
		}
	}
	binIdx := -1
	for i, gb := range groupBy {
		if gb == "@bin" {
			if binDurNS <= 0 || binIdx >= 0 {
				return 0, false, false, nil
			}
			binIdx = i
			continue
		}
		switch gb {
		case "seq", "timestamp", "ts", "ingest_ts", "severity_num", "attrs":
			return 0, false, false, nil
		}
	}

	targetRGs, skipSeg := e.evaluateIndexPruning(ctx, seg, opts)
	if skipSeg {
		return 0, true, true, nil
	}

	pf, closeFn, err := e.openSegmentParquet(ctx, seg)
	if err != nil {
		if isMissingBlobErr(err) && !opts.Strict {
			return 0, true, true, nil
		}
		return 0, false, false, err
	}
	defer closeFn()

	if !isParquetV2(pf) {
		return 0, false, false, nil
	}

	rgs := pf.RowGroups()
	rgIndices := selectRowGroupIndices(len(rgs), targetRGs)
	if len(rgIndices) == 0 {
		return 0, true, true, nil
	}

	// Segment-level accumulator merging across row groups.
	segGroups := make(map[string]*segAggBucket, 32)
	var segOrder []string
	var keyScratch []byte

	needAnyNumeric := false
	needAnyDC := false
	for _, ag := range aggs {
		switch ag[0] {
		case "sum", "avg", "min", "max":
			needAnyNumeric = true
		case "dc":
			needAnyDC = true
		}
	}

	// Helper to resolve a field column in a V2 RG.
	tenantBytes := []byte(seg.TenantID)
	for _, rgIdx := range rgIndices {
		if err := ctx.Err(); err != nil {
			return scanned, false, true, err
		}
		rgScanned, ok, err := aggregateLogV2RowGroup(
			rgs[rgIdx], seg.TenantID, tenantBytes, opts, extraFilters, groupBy, binIdx, binDurNS,
			aggs, needAnyNumeric, needAnyDC, &segGroups, &segOrder, &keyScratch,
		)
		scanned += rgScanned
		if err != nil {
			return scanned, false, true, err
		}
		if !ok {
			return 0, false, false, nil
		}
	}

	// Emit merged segment groups via onGroup.
	distincts := make([][]string, len(aggs))
	for _, sk := range segOrder {
		sb := segGroups[sk]
		for ai, ag := range aggs {
			if ag[0] == "dc" {
				set := sb.distinctSets[ai]
				list := make([]string, 0, len(set))
				for s := range set {
					list = append(list, s)
				}
				distincts[ai] = list
			} else {
				distincts[ai] = nil
			}
		}
		if err := onGroup(sb.groupKeys, sb.groupPresent, sb.binTS, sb.count, sb.fieldCounts, sb.sums, sb.mins, sb.maxs, distincts); err != nil {
			return scanned, false, true, err
		}
	}
	return scanned, false, true, nil
}

func aggregateLogV2RowGroup(
	rg parquet.RowGroup,
	tenantID string,
	tenantBytes []byte,
	opts ScanOptions,
	extraFilters [][3]string,
	groupBy []string,
	binIdx int,
	binDurNS int64,
	aggs [][2]string,
	needAnyNumeric bool,
	needAnyDC bool,
	segGroups *map[string]*segAggBucket,
	segOrder *[]string,
	keyScratch *[]byte,
) (int64, bool, error) {
	numRows := int(rg.NumRows())
	if numRows <= 0 {
		return 0, true, nil
	}
	cm, ok := resolveLogV2ColMap(rg)
	if !ok {
		return 0, false, nil
	}
	if !canAggV2WithoutRowDecode(&cm, extraFilters, groupBy, aggs) {
		return 0, false, nil
	}

	chunks := rg.ColumnChunks()
	words := (numRows + 63) / 64
	active := borrowUint64Slice(words)
	defer returnUint64Slice(active)
	for w := range active {
		active[w] = ^uint64(0)
	}
	if rem := numRows & 63; rem != 0 && len(active) > 0 {
		active[len(active)-1] = (uint64(1) << rem) - 1
	}

	// 1. Tenant check.
	_ = tenantID
	tMask := borrowUint64Slice(words)
	clear(tMask)
	if err := scanOptByteArrayColumn(chunks[cm.tenantID], numRows, nil, nil,
		func(b []byte) bool { return bytes.Equal(b, tenantBytes) },
		func(ri int) { tMask[ri>>6] |= 1 << (uint(ri) & 63) },
		nil,
	); err != nil {
		returnUint64Slice(tMask)
		return 0, true, err
	}
	for w := range active {
		active[w] &= tMask[w]
	}
	returnUint64Slice(tMask)
	scanned := int64(numRows)
	if !bitsetAny(active) {
		return scanned, true, nil
	}

	// 2. Timestamp range (or load timestamps if @bin or min/max(timestamp) needed).
	needTS := opts.MinTS > 0 || opts.MaxTS > 0 || binIdx >= 0
	if !needTS {
		for _, ag := range aggs {
			if ag[1] == "timestamp" || ag[1] == "ts" {
				needTS = true
				break
			}
		}
	}
	var tsBuf []int64
	if needTS {
		tsBuf = borrowInt64Slice(numRows)
		defer returnInt64Slice(tsBuf)
		if sup, err := readInt64ColumnAll(chunks[cm.timestamp], numRows, tsBuf); !sup || err != nil {
			return scanned, false, err
		}
		if opts.MinTS > 0 || opts.MaxTS > 0 {
			for i := 0; i < numRows; i++ {
				if (active[i>>6]&(1<<(uint(i)&63))) != 0 && !matchesTS(tsBuf[i], opts) {
					active[i>>6] &^= 1 << (uint(i) & 63)
				}
			}
			if !bitsetAny(active) {
				return scanned, true, nil
			}
		}
	}

	// 3. BloomEquals + SearchTokens.
	if len(opts.BloomEquals) > 0 {
		hitMask := borrowUint64Slice(words)
		unhit := borrowUint64Slice(words)
		defer returnUint64Slice(hitMask)
		defer returnUint64Slice(unhit)
		for field, vals := range opts.BloomEquals {
			norm := normalizeBloomField(field)
			clear(hitMask)
			matchAnyBytes := func(b []byte) bool {
				for _, v := range vals {
					if bytes.Equal(b, stringToReadOnlyBytes(v)) {
						return true
					}
				}
				return false
			}
			setHit := func(ri int) { hitMask[ri>>6] |= 1 << (uint(ri) & 63) }
			switch norm {
			case "trace_id":
				if err := matchHexOrRawIDFilter(chunks, cm.traceBin, cm.traceRaw, numRows, 16, active, vals, setHit); err != nil {
					return scanned, true, err
				}
			case "span_id":
				if err := matchHexOrRawIDFilter(chunks, cm.spanBin, cm.spanRaw, numRows, 8, active, vals, setHit); err != nil {
					return scanned, true, err
				}
			case "service", "host":
				mainCol := cm.service
				k1, k2 := "service.name", "service"
				if norm == "host" {
					mainCol = cm.host
					k1, k2 = "host.name", "host"
				}
				if err := scanOptByteArrayColumn(chunks[mainCol], numRows, active, nil, matchAnyBytes, setHit, nil); err != nil {
					return scanned, true, err
				}
				if hasRemBits(active, hitMask, unhit) {
					if err := matchAttrKeysInV2(chunks, &cm, numRows, unhit, []string{k1, k2}, vals, false, setHit); err != nil {
						return scanned, true, err
					}
				}
			default:
				allowEmpty := false
				for _, v := range vals {
					if v == "" {
						allowEmpty = true
						break
					}
				}
				keys := []string{field}
				if norm == "user" {
					keys = userAttrKeys
				} else if norm == "src_ip" {
					keys = srcIPAttrKeys
				}
				if err := matchAttrKeysInV2(chunks, &cm, numRows, active, keys, vals, allowEmpty, setHit); err != nil {
					return scanned, true, err
				}
			}
			for w := range active {
				active[w] &= hitMask[w]
			}
			if !bitsetAny(active) {
				break
			}
		}
		if !bitsetAny(active) {
			return scanned, true, nil
		}
	}
	if len(opts.SearchTokens) > 0 {
		return 0, false, nil
	}

	// Cache loaded dictColData per column index in this RG so shared filter/groupBy/agg columns are read once.
	colCache := make(map[int]dictColData, 8)
	defer func() {
		for _, dc := range colCache {
			releaseDictColData(dc)
		}
	}()
	getDictCol := func(ci int, optional, isIPv4 bool) (dictColData, bool) {
		if ci < 0 {
			return dictColData{}, false
		}
		if d, ok := colCache[ci]; ok {
			return d, true
		}
		var d dictColData
		var ok bool
		if isIPv4 {
			d, ok = readOptIPv4DictColData(chunks[ci], numRows, true, true)
		} else {
			d, ok = readDictColData(chunks[ci], numRows, optional, true, true)
		}
		if ok {
			colCache[ci] = d
		}
		return d, ok
	}

	// 4. Evaluate extraFilters directly over dictionary entries!
	for _, flt := range extraFilters {
		field, op, lit := flt[0], flt[1], flt[2]
		ci, isMain, isOpt, isIPv4 := resolveSimpleV2FieldCol(&cm, field)
		if ci < 0 {
			if op == "!=" {
				continue
			}
			clear(active)
			break
		}
		dc, ok := getDictCol(ci, isOpt, isIPv4)
		if !ok {
			return 0, false, nil
		}
		if isMain && cm.attrsBin >= 0 {
			for _, s := range dc.dict {
				if s == "" {
					return 0, false, nil
				}
			}
		}
		dictMatch := borrowBoolSlice(len(dc.dict))
		for di, s := range dc.dict {
			dictMatch[di] = matchStringOp(s, op, lit)
		}
		nullMatches := isOpt && (op == "!=")
		for i := 0; i < numRows; i++ {
			if (active[i>>6] & (1 << (uint(i) & 63))) == 0 {
				continue
			}
			c := dc.codes[i]
			if c < 0 {
				if !nullMatches {
					active[i>>6] &^= 1 << (uint(i) & 63)
				}
			} else if !dictMatch[c] {
				active[i>>6] &^= 1 << (uint(i) & 63)
			}
		}
		returnBoolSlice(dictMatch)
		if !bitsetAny(active) {
			break
		}
	}
	if !bitsetAny(active) {
		return scanned, true, nil
	}

	// 5. Load groupBy dictionary columns.
	gbCols := make([]dictColData, len(groupBy))
	gbAbsentCol := make([]bool, len(groupBy))
	for gi, gb := range groupBy {
		if gb == "@bin" {
			continue
		}
		ci, isMain, isOpt, isIPv4 := resolveSimpleV2FieldCol(&cm, gb)
		if ci < 0 {
			gbAbsentCol[gi] = true
			continue
		}
		dc, ok := getDictCol(ci, isOpt, isIPv4)
		if !ok {
			return 0, false, nil
		}
		if isMain && cm.attrsBin >= 0 {
			for _, s := range dc.dict {
				if s == "" {
					return 0, false, nil
				}
			}
		}
		gbCols[gi] = dc
	}

	// 6. Load aggregation columns (dc, count(field), sum/avg/min/max).
	aggDictCols := make([]dictColData, len(aggs))
	aggDictFloat := make([][]float64, len(aggs))
	aggDictFloatOK := make([][]bool, len(aggs))
	aggAbsent := make([]bool, len(aggs))
	var sevNums []int32
	defer func() {
		if sevNums != nil {
			returnInt32Slice(sevNums)
		}
		for _, okSlice := range aggDictFloatOK {
			if okSlice != nil {
				returnBoolSlice(okSlice)
			}
		}
	}()
	for ai, ag := range aggs {
		f := ag[1]
		if f == "" {
			continue
		}
		if f == "timestamp" || f == "ts" {
			continue
		}
		if f == "severity_num" {
			if sevNums == nil && cm.severityNum >= 0 {
				sevNums = borrowInt32Slice(numRows)
				if sup, err := readInt32ColumnAll(chunks[cm.severityNum], numRows, sevNums); !sup || err != nil {
					return scanned, false, err
				}
			}
			continue
		}
		ci, _, isOpt, isIPv4 := resolveSimpleV2FieldCol(&cm, f)
		if ci < 0 {
			aggAbsent[ai] = true
			continue
		}
		dc, ok := getDictCol(ci, isOpt, isIPv4)
		if !ok {
			return 0, false, nil
		}
		aggDictCols[ai] = dc
		if ag[0] == "sum" || ag[0] == "avg" {
			fVals := make([]float64, len(dc.dict))
			fOK := borrowBoolSlice(len(dc.dict))
			for di, s := range dc.dict {
				if fv, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil && !math.IsNaN(fv) {
					fVals[di] = fv
					fOK[di] = true
				} else {
					fOK[di] = false
				}
			}
			aggDictFloat[ai] = fVals
			aggDictFloatOK[ai] = fOK
		}
	}

	// 7. Ultra-fast direct-table path when len(groupBy) <= 2, no @bin, no numeric sum/min/max,
	// and product of dict cardinalities <= 4096 (e.g. stats count(), dc(host) by service, severity)!
	if binIdx < 0 && !needAnyNumeric && len(groupBy) <= 2 && len(aggs) <= 4 {
		if tryDirectDictTableAgg(active, numRows, groupBy, gbCols, gbAbsentCol, aggs, aggDictCols, aggAbsent, segGroups, segOrder, keyScratch) {
			return scanned, true, nil
		}
	}

	// General per-RG dictionary-code aggregation path.
	type rgGroupAcc struct {
		codes       []int32
		binTS       int64
		count       int64
		fieldCounts []int64
		sums        []float64
		mins        []any
		maxs        []any
		dcBits      [][]uint64
		dcExtra     []map[string]struct{}
	}
	rgMap := make(map[string]*rgGroupAcc, 32)
	var rgOrder []string
	var codeKeyBuf []byte
	numAggs := len(aggs)
	defer func() {
		for _, acc := range rgMap {
			for _, bitsSlice := range acc.dcBits {
				if bitsSlice != nil {
					returnUint64Slice(bitsSlice)
				}
			}
		}
	}()

	for w := 0; w < words; w++ {
		word := active[w]
		for word != 0 {
			tz := bits.TrailingZeros64(word)
			ri := w*64 + tz
			word &= word - 1
			if ri >= numRows {
				break
			}

			codeKeyBuf = codeKeyBuf[:0]
			var rowBinTS int64
			if binIdx >= 0 {
				ts := tsBuf[ri]
				rowBinTS = (ts / binDurNS) * binDurNS
				if ts < 0 && ts%binDurNS != 0 {
					rowBinTS -= binDurNS
				}
				codeKeyBuf = binary.LittleEndian.AppendUint64(codeKeyBuf, uint64(rowBinTS))
			}
			for gi := range groupBy {
				if gi == binIdx {
					continue
				}
				c := int32(-1)
				if !gbAbsentCol[gi] {
					c = gbCols[gi].codes[ri]
				}
				codeKeyBuf = binary.LittleEndian.AppendUint32(codeKeyBuf, uint32(c))
			}

			acc, ok := rgMap[string(codeKeyBuf)]
			if !ok {
				acc = &rgGroupAcc{
					codes: make([]int32, len(groupBy)),
					binTS: rowBinTS,
				}
				for gi := range groupBy {
					if gi == binIdx || gbAbsentCol[gi] {
						acc.codes[gi] = -1
					} else {
						acc.codes[gi] = gbCols[gi].codes[ri]
					}
				}
				if numAggs > 0 {
					acc.fieldCounts = make([]int64, numAggs)
					if needAnyNumeric {
						acc.sums = make([]float64, numAggs)
						acc.mins = make([]any, numAggs)
						acc.maxs = make([]any, numAggs)
					}
					if needAnyDC {
						acc.dcBits = make([][]uint64, numAggs)
						for ai, ag := range aggs {
							if ag[0] == "dc" && !aggAbsent[ai] && len(aggDictCols[ai].dict) > 0 && len(aggDictCols[ai].dict) <= 2048 {
								bs := borrowUint64Slice((len(aggDictCols[ai].dict) + 63) / 64)
								clear(bs)
								acc.dcBits[ai] = bs
							}
						}
					}
				}
				k := string(codeKeyBuf)
				rgMap[k] = acc
				rgOrder = append(rgOrder, k)
			}

			acc.count++
			for ai, ag := range aggs {
				f := ag[1]
				if f == "" {
					continue
				}
				switch ag[0] {
				case "count":
					if !aggAbsent[ai] && (f == "timestamp" || f == "ts" || f == "severity_num" || aggDictCols[ai].codes[ri] >= 0) {
						acc.fieldCounts[ai]++
					}
				case "dc":
					if !aggAbsent[ai] {
						if f == "timestamp" || f == "ts" || f == "severity_num" {
							if acc.dcExtra == nil {
								acc.dcExtra = make([]map[string]struct{}, numAggs)
							}
							if acc.dcExtra[ai] == nil {
								acc.dcExtra[ai] = make(map[string]struct{}, 16)
							}
							if f == "severity_num" && sevNums != nil {
								acc.dcExtra[ai][strconv.FormatInt(int64(sevNums[ri]), 10)] = struct{}{}
							} else if tsBuf != nil {
								acc.dcExtra[ai][strconv.FormatInt(tsBuf[ri], 10)] = struct{}{}
							}
						} else {
							dcCode := aggDictCols[ai].codes[ri]
							if dcCode >= 0 {
								if acc.dcBits[ai] != nil {
									acc.dcBits[ai][dcCode>>6] |= 1 << (uint(dcCode) & 63)
								} else {
									if acc.dcExtra == nil {
										acc.dcExtra = make([]map[string]struct{}, numAggs)
									}
									if acc.dcExtra[ai] == nil {
										acc.dcExtra[ai] = make(map[string]struct{}, 16)
									}
									acc.dcExtra[ai][aggDictCols[ai].dict[dcCode]] = struct{}{}
								}
							}
						}
					}
				case "sum", "avg":
					if f == "severity_num" && sevNums != nil {
						acc.sums[ai] += float64(sevNums[ri])
						acc.fieldCounts[ai]++
					} else if (f == "timestamp" || f == "ts") && tsBuf != nil {
						acc.sums[ai] += float64(tsBuf[ri])
						acc.fieldCounts[ai]++
					} else if !aggAbsent[ai] {
						c := aggDictCols[ai].codes[ri]
						if c >= 0 && aggDictFloatOK[ai][c] {
							acc.sums[ai] += aggDictFloat[ai][c]
							acc.fieldCounts[ai]++
						}
					}
				case "min", "max":
					isMax := ag[0] == "max"
					var val any
					if f == "severity_num" && sevNums != nil {
						val = int64(sevNums[ri])
					} else if (f == "timestamp" || f == "ts") && tsBuf != nil {
						val = tsBuf[ri]
					} else if !aggAbsent[ai] {
						c := aggDictCols[ai].codes[ri]
						if c >= 0 {
							val = aggDictCols[ai].dict[c]
						}
					}
					if val != nil {
						if isMax {
							if acc.maxs[ai] == nil || compareAggAny(val, acc.maxs[ai]) > 0 {
								acc.maxs[ai] = val
							}
						} else {
							if acc.mins[ai] == nil || compareAggAny(val, acc.mins[ai]) < 0 {
								acc.mins[ai] = val
							}
						}
					}
				}
			}
		}
	}

	// Merge RG groups into segment groups.
	for _, rk := range rgOrder {
		acc := rgMap[rk]
		gKeys := make([]string, len(groupBy))
		gPres := make([]bool, len(groupBy))
		*keyScratch = (*keyScratch)[:0]
		if binIdx >= 0 {
			*keyScratch = binary.LittleEndian.AppendUint64(*keyScratch, uint64(acc.binTS))
		}
		for gi := range groupBy {
			if gi == binIdx {
				gPres[gi] = true
				continue
			}
			c := acc.codes[gi]
			if c >= 0 {
				s := gbCols[gi].dict[c]
				gKeys[gi] = s
				gPres[gi] = true
				*keyScratch = append(*keyScratch, 1)
				*keyScratch = binary.LittleEndian.AppendUint32(*keyScratch, uint32(len(s)))
				*keyScratch = append(*keyScratch, s...)
			} else {
				*keyScratch = append(*keyScratch, 0)
			}
		}

		sb, exists := (*segGroups)[string(*keyScratch)]
		if !exists {
			sb = &segAggBucket{
				groupKeys:    gKeys,
				groupPresent: gPres,
				binTS:        acc.binTS,
				fieldCounts:  make([]int64, numAggs),
				sums:         make([]float64, numAggs),
				mins:         make([]any, numAggs),
				maxs:         make([]any, numAggs),
				distinctSets: make([]map[string]struct{}, numAggs),
			}
			for ai, ag := range aggs {
				if ag[0] == "dc" {
					sb.distinctSets[ai] = make(map[string]struct{}, 16)
				}
			}
			sk := string(*keyScratch)
			(*segGroups)[sk] = sb
			*segOrder = append(*segOrder, sk)
		}

		sb.count += acc.count
		for ai, ag := range aggs {
			switch ag[0] {
			case "count":
				if ag[1] != "" {
					sb.fieldCounts[ai] += acc.fieldCounts[ai]
				}
			case "sum", "avg":
				sb.sums[ai] += acc.sums[ai]
				sb.fieldCounts[ai] += acc.fieldCounts[ai]
			case "min":
				if acc.mins[ai] != nil && (sb.mins[ai] == nil || compareAggAny(acc.mins[ai], sb.mins[ai]) < 0) {
					sb.mins[ai] = acc.mins[ai]
				}
			case "max":
				if acc.maxs[ai] != nil && (sb.maxs[ai] == nil || compareAggAny(acc.maxs[ai], sb.maxs[ai]) > 0) {
					sb.maxs[ai] = acc.maxs[ai]
				}
			case "dc":
				if acc.dcBits != nil && acc.dcBits[ai] != nil {
					for wi, bw := range acc.dcBits[ai] {
						for bw != 0 {
							tz := bits.TrailingZeros64(bw)
							di := wi*64 + tz
							if di < len(aggDictCols[ai].dict) {
								sb.distinctSets[ai][aggDictCols[ai].dict[di]] = struct{}{}
							}
							bw &= bw - 1
						}
					}
				}
				if acc.dcExtra != nil && acc.dcExtra[ai] != nil {
					for s := range acc.dcExtra[ai] {
						sb.distinctSets[ai][s] = struct{}{}
					}
				}
			}
		}
	}
	return scanned, true, nil
}

func canAggV2WithoutRowDecode(cm *logV2ColMap, extraFilters [][3]string, groupBy []string, aggs [][2]string) bool {
	checkField := func(field string) bool {
		if field == "" || field == "@bin" || field == "timestamp" || field == "ts" || field == "severity_num" {
			return true
		}
		if field == "body" {
			return cm.body >= 0
		}
		ci, _, _, _ := resolveSimpleV2FieldCol(cm, field)
		if ci >= 0 {
			return true
		}
		// If field is not a promoted attr or main scalar, it might live in attrs_bin!
		return cm.attrsBin < 0
	}
	for _, f := range extraFilters {
		if !checkField(f[0]) {
			return false
		}
	}
	for _, gb := range groupBy {
		if !checkField(gb) {
			return false
		}
	}
	for _, ag := range aggs {
		if !checkField(ag[1]) {
			return false
		}
	}
	return true
}

func resolveSimpleV2FieldCol(cm *logV2ColMap, field string) (colIdx int, isMainScalar bool, isOpt bool, isIPv4 bool) {
	if strings.HasPrefix(field, "attrs.") {
		k := field[len("attrs."):]
		if pi, ok := cm.promoMap[k]; ok {
			return cm.promoCols[pi], false, true, cm.promoIsIPv4[pi]
		}
		return -1, false, true, false
	}
	switch field {
	case "tenant_id":
		return cm.tenantID, false, false, false
	case "service":
		return cm.service, true, false, false
	case "host":
		return cm.host, true, false, false
	case "severity":
		return cm.severity, true, false, false
	case "body":
		return cm.body, true, false, false
	case "trace_id":
		if cm.traceBin < 0 && cm.traceRaw >= 0 {
			return cm.traceRaw, true, true, false
		}
		return -1, true, true, false
	case "span_id":
		if cm.spanBin < 0 && cm.spanRaw >= 0 {
			return cm.spanRaw, true, true, false
		}
		return -1, true, true, false
	default:
		if pi, ok := cm.promoMap[field]; ok {
			return cm.promoCols[pi], false, true, cm.promoIsIPv4[pi]
		}
		return -1, false, true, false
	}
}

func matchStringOp(s, op, lit string) bool {
	switch op {
	case "==":
		return s == lit
	case "!=":
		return s != lit
	case "contains":
		return strings.Contains(s, lit)
	case "startswith":
		return strings.HasPrefix(s, lit)
	case "endswith":
		return strings.HasSuffix(s, lit)
	default:
		return false
	}
}

func compareAggAny(a, b any) int {
	switch x := a.(type) {
	case int64:
		if y, ok := b.(int64); ok {
			if x < y {
				return -1
			}
			if x > y {
				return 1
			}
			return 0
		}
	case string:
		if y, ok := b.(string); ok {
			return strings.Compare(x, y)
		}
	}
	return 0
}

type segAggBucket struct {
	groupKeys    []string
	groupPresent []bool
	binTS        int64
	count        int64
	fieldCounts  []int64
	sums         []float64
	mins         []any
	maxs         []any
	distinctSets []map[string]struct{}
}

// tryDirectDictTableAgg aggregates 0/1/2 string group-by columns directly into a flat L1-cache slice
// without map lookups or per-row allocations when dict cardinalities fit within 4096 slots.
func tryDirectDictTableAgg(
	active []uint64,
	numRows int,
	groupBy []string,
	gbCols []dictColData,
	gbAbsent []bool,
	aggs [][2]string,
	aggCols []dictColData,
	aggAbsent []bool,
	segGroups *map[string]*segAggBucket,
	segOrder *[]string,
	keyScratch *[]byte,
) bool {
	for _, ag := range aggs {
		if ag[1] == "timestamp" || ag[1] == "ts" || ag[1] == "severity_num" {
			return false
		}
		if ag[0] != "count" && ag[0] != "dc" {
			return false
		}
	}

	d0, d1 := 1, 1
	if len(groupBy) >= 1 && !gbAbsent[0] {
		d0 = len(gbCols[0].dict) + 1
	}
	if len(groupBy) >= 2 && !gbAbsent[1] {
		d1 = len(gbCols[1].dict) + 1
	}
	totalSlots := d0 * d1
	if totalSlots <= 0 || totalSlots > 4096 {
		return false
	}

	numAggs := len(aggs)
	var dcWords [4]int
	var dcFlats [4][]uint64
	needFieldCount := false
	for ai, ag := range aggs {
		if ag[0] == "count" && ag[1] != "" {
			needFieldCount = true
		} else if ag[0] == "dc" && !aggAbsent[ai] && len(aggCols[ai].dict) > 0 {
			w := (len(aggCols[ai].dict) + 63) / 64
			if totalSlots*w > 65536 {
				return false
			}
			dcWords[ai] = w
		}
	}

	counts := borrowInt64Slice(totalSlots)
	clear(counts)
	defer returnInt64Slice(counts)

	var fieldCountsFlat []int64
	if needFieldCount {
		fieldCountsFlat = borrowInt64Slice(totalSlots * numAggs)
		clear(fieldCountsFlat)
		defer returnInt64Slice(fieldCountsFlat)
	}
	for ai := 0; ai < numAggs; ai++ {
		if dcWords[ai] > 0 {
			bs := borrowUint64Slice(totalSlots * dcWords[ai])
			clear(bs)
			dcFlats[ai] = bs
		}
	}
	defer func() {
		for ai := 0; ai < numAggs; ai++ {
			if dcFlats[ai] != nil {
				returnUint64Slice(dcFlats[ai])
			}
		}
	}()

	var c0Arr, c1Arr []int32
	if len(groupBy) >= 1 && !gbAbsent[0] {
		c0Arr = gbCols[0].codes
	}
	if len(groupBy) >= 2 && !gbAbsent[1] {
		c1Arr = gbCols[1].codes
	}

	words := len(active)
	for w := 0; w < words; w++ {
		word := active[w]
		for word != 0 {
			tz := bits.TrailingZeros64(word)
			ri := w*64 + tz
			word &= word - 1
			if ri >= numRows {
				break
			}
			idx0 := 0
			if c0Arr != nil {
				idx0 = int(c0Arr[ri]) + 1
			}
			idx1 := 0
			if c1Arr != nil {
				idx1 = int(c1Arr[ri]) + 1
			}
			slot := idx0*d1 + idx1
			counts[slot]++
			for ai, ag := range aggs {
				if ag[1] == "" || aggAbsent[ai] {
					continue
				}
				c := aggCols[ai].codes[ri]
				if c < 0 {
					continue
				}
				if ag[0] == "count" {
					fieldCountsFlat[slot*numAggs+ai]++
				} else if ag[0] == "dc" && dcWords[ai] > 0 {
					dcFlats[ai][slot*dcWords[ai]+int(c)>>6] |= 1 << (uint(c) & 63)
				}
			}
		}
	}

	// Merge non-empty slots into segGroups.
	for slot := 0; slot < totalSlots; slot++ {
		cnt := counts[slot]
		if cnt == 0 {
			continue
		}
		idx0 := slot / d1
		idx1 := slot % d1

		gKeys := make([]string, len(groupBy))
		gPres := make([]bool, len(groupBy))
		*keyScratch = (*keyScratch)[:0]
		if len(groupBy) >= 1 {
			if idx0 > 0 && !gbAbsent[0] {
				s := gbCols[0].dict[idx0-1]
				gKeys[0] = s
				gPres[0] = true
				*keyScratch = append(*keyScratch, 1)
				*keyScratch = binary.LittleEndian.AppendUint32(*keyScratch, uint32(len(s)))
				*keyScratch = append(*keyScratch, s...)
			} else {
				*keyScratch = append(*keyScratch, 0)
			}
		}
		if len(groupBy) >= 2 {
			if idx1 > 0 && !gbAbsent[1] {
				s := gbCols[1].dict[idx1-1]
				gKeys[1] = s
				gPres[1] = true
				*keyScratch = append(*keyScratch, 1)
				*keyScratch = binary.LittleEndian.AppendUint32(*keyScratch, uint32(len(s)))
				*keyScratch = append(*keyScratch, s...)
			} else {
				*keyScratch = append(*keyScratch, 0)
			}
		}

		sb, exists := (*segGroups)[string(*keyScratch)]
		if !exists {
			sb = &segAggBucket{
				groupKeys:    gKeys,
				groupPresent: gPres,
				fieldCounts:  make([]int64, numAggs),
				sums:         make([]float64, numAggs),
				mins:         make([]any, numAggs),
				maxs:         make([]any, numAggs),
				distinctSets: make([]map[string]struct{}, numAggs),
			}
			for ai, ag := range aggs {
				if ag[0] == "dc" {
					sb.distinctSets[ai] = make(map[string]struct{}, 16)
				}
			}
			sk := string(*keyScratch)
			(*segGroups)[sk] = sb
			*segOrder = append(*segOrder, sk)
		}
		sb.count += cnt
		for ai, ag := range aggs {
			if ag[0] == "count" && ag[1] != "" {
				sb.fieldCounts[ai] += fieldCountsFlat[slot*numAggs+ai]
			} else if ag[0] == "dc" && dcWords[ai] > 0 {
				wCount := dcWords[ai]
				base := slot * wCount
				for wi := 0; wi < wCount; wi++ {
					bw := dcFlats[ai][base+wi]
					for bw != 0 {
						tz := bits.TrailingZeros64(bw)
						di := wi*64 + tz
						if di < len(aggCols[ai].dict) {
							sb.distinctSets[ai][aggCols[ai].dict[di]] = struct{}{}
						}
						bw &= bw - 1
					}
				}
			}
		}
	}
	return true
}
