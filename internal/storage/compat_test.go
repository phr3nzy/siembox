package storage

import (
	"encoding/binary"
	"hash/crc32"
	"reflect"
	"testing"
)

func TestSBIDXLegacyV1AndCompressedV2Compat(t *testing.T) {
	ib := newIndexBuilder(2)
	ib.observeTS(1000)
	ib.addBloom("trace_id", "trace-abc")
	ib.addBloom("service", "api")
	ib.addTokensFromText(0, "kernel panic")
	ib.addTokensFromText(1, "healthy check")
	idx := ib.build()

	// MarshalBinary produces v2 (or v1 if tiny). Force a v1 payload manually to verify v1 decoder.
	v2Bytes, err := idx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	decV2, err := UnmarshalSegmentIndex(v2Bytes)
	if err != nil {
		t.Fatalf("UnmarshalSegmentIndex(v2): %v", err)
	}
	if !decV2.MayContain("trace_id", "trace-abc") || decV2.MayContain("trace_id", "nope") {
		t.Fatalf("v2 bloom mismatch")
	}
	if rgs := decV2.MatchingRowGroups([]string{"kernel"}); !reflect.DeepEqual(rgs, []int{0}) {
		t.Fatalf("v2 postings mismatch: got %v", rgs)
	}

	// Build raw uncompressed v1 payload directly.
	var v1 []byte
	v1 = make([]byte, sbidxHeaderSize)
	copy(v1[0:4], sbidxMagic)
	binary.BigEndian.PutUint16(v1[8:10], sbidxVersion)
	binary.BigEndian.PutUint32(v1[10:14], 2)
	binary.BigEndian.PutUint64(v1[14:22], 1000)
	binary.BigEndian.PutUint64(v1[22:30], 2000)
	binary.BigEndian.PutUint64(v1[30:38], 2)

	var u16 [2]byte
	var u32 [4]byte
	var u64 [8]byte
	// 1 bloom field: trace_id
	binary.BigEndian.PutUint16(u16[:], 1)
	v1 = append(v1, u16[:]...)
	binary.BigEndian.PutUint16(u16[:], uint16(len("trace_id")))
	v1 = append(v1, u16[:]...)
	v1 = append(v1, "trace_id"...)
	v1 = append(v1, idx.blooms["trace_id"].k)
	binary.BigEndian.PutUint32(u32[:], uint32(len(idx.blooms["trace_id"].words)))
	v1 = append(v1, u32[:]...)
	for _, w := range idx.blooms["trace_id"].words {
		binary.BigEndian.PutUint64(u64[:], w)
		v1 = append(v1, u64[:]...)
	}
	// 1 posting: kernel -> RG 0
	binary.BigEndian.PutUint32(u32[:], 1)
	v1 = append(v1, u32[:]...)
	binary.BigEndian.PutUint32(u32[:], 1)
	v1 = append(v1, u32[:]...)
	binary.BigEndian.PutUint16(u16[:], uint16(len("kernel")))
	v1 = append(v1, u16[:]...)
	v1 = append(v1, "kernel"...)
	binary.BigEndian.PutUint64(u64[:], 1)
	v1 = append(v1, u64[:]...)

	crc := crc32.Checksum(v1[8:], sbidxCRCTable)
	binary.BigEndian.PutUint32(v1[4:8], crc)

	decV1, err := UnmarshalSegmentIndex(v1)
	if err != nil {
		t.Fatalf("UnmarshalSegmentIndex(v1): %v", err)
	}
	if !decV1.MayContain("trace_id", "trace-abc") {
		t.Fatalf("v1 bloom expected trace-abc")
	}
	if rgs := decV1.MatchingRowGroups([]string{"kernel"}); !reflect.DeepEqual(rgs, []int{0}) {
		t.Fatalf("v1 postings mismatch: got %v", rgs)
	}
}

func TestAttrsBinaryAndLegacyJSONCompat(t *testing.T) {
	in := map[string]string{
		"src_ip":    "198.51.100.42",
		"user.name": "alice",
		"empty_val": "",
		"unicode":   "café-🚀",
	}
	var keys []string
	var scratch []byte
	encoded := encodeAttrsBinary(in, &keys, &scratch)
	if len(encoded) == 0 || encoded[0] != attrsBinMagic {
		t.Fatalf("expected binary magic prefix, got %q", encoded)
	}
	gotBin, err := decodeAttrs(encoded)
	if err != nil {
		t.Fatalf("decodeAttrs(binary): %v", err)
	}
	if !reflect.DeepEqual(gotBin, in) {
		t.Fatalf("binary attrs roundtrip mismatch: got=%+v want=%+v", gotBin, in)
	}

	// Legacy JSON format must still decode cleanly.
	legacyJSON := `{"src_ip":"198.51.100.42","user.name":"alice","empty_val":"","unicode":"café-🚀"}`
	gotJSON, err := decodeAttrs(legacyJSON)
	if err != nil {
		t.Fatalf("decodeAttrs(legacyJSON): %v", err)
	}
	if !reflect.DeepEqual(gotJSON, in) {
		t.Fatalf("legacy JSON attrs mismatch: got=%+v want=%+v", gotJSON, in)
	}

	if empty, err := decodeAttrs(""); err != nil || empty != nil {
		t.Fatalf("empty decodeAttrs got (%v, %v)", empty, err)
	}
}
