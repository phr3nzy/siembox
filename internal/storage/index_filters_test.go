package storage

import (
	"fmt"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/zeebo/xxh3"
)

func TestIndexFiltersCorrectness(t *testing.T) {
	keys := make([]string, 4096)
	hashes := make([]uint64, 4096)
	sbf := newSplitBlockBloom(len(keys))
	for i := range keys {
		keys[i] = fmt.Sprintf("trace-%08x-%08x", i, i*2654435761)
		h := xxh3.HashStringSeed(keys[i], sbfSeed1)
		hashes[i] = h
		sbf.addHash(h)
	}
	fuse := buildBinaryFuse8(hashes)
	if fuse == nil {
		t.Fatal("buildBinaryFuse8 returned nil")
	}

	// Round-trip binary serialization.
	sbfEnc := sbf.appendBinary(nil)
	sbfDec, n1, ok := decodeSplitBlockBloom(sbfEnc)
	if !ok || n1 != len(sbfEnc) {
		t.Fatalf("decodeSplitBlockBloom failed: ok=%v n=%d/%d", ok, n1, len(sbfEnc))
	}
	fuseEnc := fuse.appendBinary(nil)
	fuseDec, n2, ok := decodeBinaryFuse8(fuseEnc)
	if !ok || n2 != len(fuseEnc) {
		t.Fatalf("decodeBinaryFuse8 failed: ok=%v n=%d/%d", ok, n2, len(fuseEnc))
	}

	for i, k := range keys {
		if !sbfDec.mayContainString(k) {
			t.Fatalf("sbf false negative at %d", i)
		}
		if !fuseDec.mayContainString(k) {
			t.Fatalf("fuse8 false negative at %d", i)
		}
	}

	var sbfFP, fuseFP int
	for i := 0; i < 10000; i++ {
		q := fmt.Sprintf("missing-trace-%d", i)
		if sbfDec.mayContainString(q) {
			sbfFP++
		}
		if fuseDec.mayContainString(q) {
			fuseFP++
		}
	}
	t.Logf("4096 keys: SBF raw=%dB FP=%.2f%% | Fuse8 raw=%dB FP=%.2f%%",
		len(sbfEnc), float64(sbfFP)/100, len(fuseEnc), float64(fuseFP)/100)
}

func BenchmarkIndexFilters4096(b *testing.B) {
	keys := make([]string, 4096)
	hashes := make([]uint64, 4096)
	for i := range keys {
		keys[i] = fmt.Sprintf("trace-%08x-%08x", i, i*2654435761)
		hashes[i] = xxh3.HashStringSeed(keys[i], sbfSeed1)
	}
	enc, _ := zstd.NewWriter(nil)

	b.Run("SplitBlockBloom/Build", func(b *testing.B) {
		var rawLen, zLen int
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			sbf := newSplitBlockBloom(len(hashes))
			for _, h := range hashes {
				sbf.addHash(h)
			}
			if i == b.N-1 {
				raw := sbf.appendBinary(nil)
				rawLen = len(raw)
				zLen = len(enc.EncodeAll(raw, nil))
			}
		}
		b.ReportMetric(float64(rawLen), "raw_B")
		b.ReportMetric(float64(zLen), "zstd_B")
	})

	b.Run("BinaryFuse8/Build", func(b *testing.B) {
		var rawLen, zLen int
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			f := buildBinaryFuse8(hashes)
			if i == b.N-1 {
				raw := f.appendBinary(nil)
				rawLen = len(raw)
				zLen = len(enc.EncodeAll(raw, nil))
			}
		}
		b.ReportMetric(float64(rawLen), "raw_B")
		b.ReportMetric(float64(zLen), "zstd_B")
	})

	sbf := newSplitBlockBloom(len(hashes))
	for _, h := range hashes {
		sbf.addHash(h)
	}
	fuse := buildBinaryFuse8(hashes)

	b.Run("SplitBlockBloom/Lookup", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = sbf.mayContainHash(hashes[i&4095])
		}
	})
	b.Run("BinaryFuse8/Lookup", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = fuse.mayContainHash(hashes[i&4095])
		}
	})
}
