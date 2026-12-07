package storage

import (
	"encoding/binary"
	"math/bits"

	"github.com/zeebo/xxh3"
)

const (
	sbfSeed1 = uint64(0x9e3779b97f4a7c15)
	sbfSeed2 = uint64(0xc2b2ae3d27d4eb4f)

	// Split-block Bloom filter constants (256-bit / 8x uint32 blocks, 8 probes per key).
	// Salt table from Apache Parquet / Impala split-block Bloom filter specification.
	sbfBitsPerKey = 12
)

var sbfSalt = [8]uint32{
	0x47b6137b, 0x44974d91, 0x8824ad5b, 0xa2b7289d,
	0x705495c7, 0x2df1424b, 0x9efc4947, 0x5c6bfb31,
}

// splitBlockBloom is a cache-line-aligned 256-bit split-block Bloom filter.
// Each block is 8 consecutive uint32 words (32 bytes); every key probes 1 block.
type splitBlockBloom struct {
	words []uint32 // len is a multiple of 8
}

func newSplitBlockBloom(expectedItems int) *splitBlockBloom {
	if expectedItems < 1 {
		expectedItems = 1
	}
	minBits := expectedItems * sbfBitsPerKey
	numBlocks := (minBits + 255) / 256
	if numBlocks < 1 {
		numBlocks = 1
	}
	return &splitBlockBloom{
		words: make([]uint32, numBlocks*8),
	}
}

func (f *splitBlockBloom) numBlocks() uint64 {
	return uint64(len(f.words) / 8)
}

func (f *splitBlockBloom) addHash(h uint64) {
	nb := f.numBlocks()
	if nb == 0 {
		return
	}
	// fastrange32 on upper 32 bits for block index.
	blk := ((uint64(uint32(h>>32)) * nb) >> 32) * 8
	lo := uint32(h)
	w := f.words[blk : blk+8]
	w[0] |= 1 << ((lo * sbfSalt[0]) >> 27)
	w[1] |= 1 << ((lo * sbfSalt[1]) >> 27)
	w[2] |= 1 << ((lo * sbfSalt[2]) >> 27)
	w[3] |= 1 << ((lo * sbfSalt[3]) >> 27)
	w[4] |= 1 << ((lo * sbfSalt[4]) >> 27)
	w[5] |= 1 << ((lo * sbfSalt[5]) >> 27)
	w[6] |= 1 << ((lo * sbfSalt[6]) >> 27)
	w[7] |= 1 << ((lo * sbfSalt[7]) >> 27)
}

func (f *splitBlockBloom) mayContainHash(h uint64) bool {
	nb := f.numBlocks()
	if nb == 0 {
		return false
	}
	blk := ((uint64(uint32(h>>32)) * nb) >> 32) * 8
	lo := uint32(h)
	w := f.words[blk : blk+8]
	return (w[0]&(1<<((lo*sbfSalt[0])>>27)) != 0) &&
		(w[1]&(1<<((lo*sbfSalt[1])>>27)) != 0) &&
		(w[2]&(1<<((lo*sbfSalt[2])>>27)) != 0) &&
		(w[3]&(1<<((lo*sbfSalt[3])>>27)) != 0) &&
		(w[4]&(1<<((lo*sbfSalt[4])>>27)) != 0) &&
		(w[5]&(1<<((lo*sbfSalt[5])>>27)) != 0) &&
		(w[6]&(1<<((lo*sbfSalt[6])>>27)) != 0) &&
		(w[7]&(1<<((lo*sbfSalt[7])>>27)) != 0)
}

func (f *splitBlockBloom) addBytes(b []byte) {
	f.addHash(xxh3.HashSeed(b, sbfSeed1))
}

func (f *splitBlockBloom) addString(s string) {
	f.addHash(xxh3.HashStringSeed(s, sbfSeed1))
}

func (f *splitBlockBloom) mayContainString(s string) bool {
	return f.mayContainHash(xxh3.HashStringSeed(s, sbfSeed1))
}

func (f *splitBlockBloom) appendBinary(dst []byte) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(f.words)/8))
	for _, w := range f.words {
		dst = binary.LittleEndian.AppendUint32(dst, w)
	}
	return dst
}

func decodeSplitBlockBloom(b []byte) (*splitBlockBloom, int, bool) {
	numBlocks, n := binary.Uvarint(b)
	if n <= 0 || numBlocks == 0 || numBlocks > (1<<24) {
		return nil, 0, false
	}
	need := int(numBlocks) * 32
	if len(b)-n < need {
		return nil, 0, false
	}
	words := make([]uint32, int(numBlocks)*8)
	off := n
	for i := range words {
		words[i] = binary.LittleEndian.Uint32(b[off : off+4])
		off += 4
	}
	return &splitBlockBloom{words: words}, off, true
}

// binaryFuse8 is a static 8-bit Binary Fuse filter (~9 bits/key, ~0.39% FPR).
// Reference: Graf & Lemire, "Binary Fuse Filters: Fast and Smaller Than Xor Filters" (ACM JEA 2022).
type binaryFuse8 struct {
	seed               uint64
	segmentLength      uint32
	segmentLengthMask  uint32
	segmentCount       uint32
	segmentCountLength uint32
	fingerprints       []uint8
}

func fuseMix64(k, seed uint64) uint64 {
	h := k + seed
	h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9
	h = (h ^ (h >> 27)) * 0x94d049bb133111eb
	return h ^ (h >> 31)
}

func fuseSegmentLength(arity uint32, size uint32) uint32 {
	if size == 0 {
		return 4
	}
	if arity == 3 {
		// 2^floor(log3.33(size) + 2.25)
		ln := float64(size)
		// Approximate with integer log2 for determinism and speed.
		_ = ln
		b := uint32(bits.Len32(size))
		// Match standard binary fuse3 segment length scaling.
		shift := uint32(2)
		if b > 4 {
			shift = (b*10)/17 + 1
		}
		if shift > 18 {
			shift = 18
		}
		return uint32(1) << shift
	}
	return 64
}

func buildBinaryFuse8(hashes []uint64) *binaryFuse8 {
	size := uint32(len(hashes))
	if size == 0 {
		return &binaryFuse8{}
	}
	segLen := fuseSegmentLength(3, size)
	if segLen > 262144 {
		segLen = 262144
	}
	segLenMask := segLen - 1

	// Capacity factor ~1.125 + small slack for tiny sets.
	capacity := uint32(float64(size)*1.125) + 32
	if capacity < 3*segLen {
		capacity = 3 * segLen
	}
	segCount := (capacity + segLen - 1) / segLen
	if segCount < 3 {
		segCount = 3
	}
	segCount = ((segCount + 2) / 3) * 3
	arrayLength := segCount * segLen
	segCountLength := (segCount - 2) * segLen

	f := &binaryFuse8{
		segmentLength:      segLen,
		segmentLengthMask:  segLenMask,
		segmentCount:       segCount,
		segmentCountLength: segCountLength,
		fingerprints:       make([]uint8, arrayLength),
	}

	t2count := make([]uint8, arrayLength)
	t2hash := make([]uint64, arrayLength)
	alone := make([]uint32, arrayLength)
	reverseOrder := make([]uint64, size+1)
	reverseH := make([]uint8, size)
	startPos := make([]int, 1<<4)
	_ = startPos

	for seedIter := uint64(0); seedIter < 64; seedIter++ {
		seed := 0x9e3779b97f4a7c15 + seedIter*0xbf58476d1ce4e5b9
		clear(t2count)
		clear(t2hash)

		for _, k := range hashes {
			h := fuseMix64(k, seed)
			h0, h1, h2 := f.fuseHashBatch(h)
			t2count[h0] += 4
			t2count[h0] ^= 0
			t2hash[h0] ^= h
			t2count[h1] += 4
			t2count[h1] ^= 1
			t2hash[h1] ^= h
			t2count[h2] += 4
			t2count[h2] ^= 2
			t2hash[h2] ^= h
		}

		alonePos := 0
		for i := uint32(0); i < arrayLength; i++ {
			if (t2count[i] >> 2) == 1 {
				alone[alonePos] = i
				alonePos++
			}
		}

		reverseOrderPos := 0
		for alonePos > 0 {
			alonePos--
			index := alone[alonePos]
			if (t2count[index] >> 2) != 1 {
				continue
			}
			hash := t2hash[index]
			found := t2count[index] & 3
			reverseOrder[reverseOrderPos] = hash
			reverseH[reverseOrderPos] = found
			reverseOrderPos++

			h0, h1, h2 := f.fuseHashBatch(hash)
			t2count[h0] -= 4
			t2count[h0] ^= 0
			t2hash[h0] ^= hash
			if (t2count[h0] >> 2) == 1 {
				alone[alonePos] = h0
				alonePos++
			}
			t2count[h1] -= 4
			t2count[h1] ^= 1
			t2hash[h1] ^= hash
			if (t2count[h1] >> 2) == 1 {
				alone[alonePos] = h1
				alonePos++
			}
			t2count[h2] -= 4
			t2count[h2] ^= 2
			t2hash[h2] ^= hash
			if (t2count[h2] >> 2) == 1 {
				alone[alonePos] = h2
				alonePos++
			}
		}

		if uint32(reverseOrderPos) == size {
			f.seed = seed
			for i := int(size) - 1; i >= 0; i-- {
				hash := reverseOrder[i]
				xor2 := uint8(hash ^ (hash >> 32))
				h0, h1, h2 := f.fuseHashBatch(hash)
				switch reverseH[i] {
				case 0:
					f.fingerprints[h0] = xor2 ^ f.fingerprints[h1] ^ f.fingerprints[h2]
				case 1:
					f.fingerprints[h1] = xor2 ^ f.fingerprints[h0] ^ f.fingerprints[h2]
				case 2:
					f.fingerprints[h2] = xor2 ^ f.fingerprints[h0] ^ f.fingerprints[h1]
				}
			}
			return f
		}
	}
	return nil
}

func (f *binaryFuse8) fuseHashBatch(hash uint64) (uint32, uint32, uint32) {
	hi := ((uint64(uint32(hash>>32)) * uint64(f.segmentCountLength)) >> 32)
	h0 := uint32(hi)
	h1 := h0 + f.segmentLength
	h2 := h1 + f.segmentLength
	h1 ^= uint32(hash>>18) & f.segmentLengthMask
	h2 ^= uint32(hash) & f.segmentLengthMask
	return h0, h1, h2
}

func (f *binaryFuse8) mayContainHash(k uint64) bool {
	if len(f.fingerprints) == 0 {
		return false
	}
	hash := fuseMix64(k, f.seed)
	xor2 := uint8(hash ^ (hash >> 32))
	h0, h1, h2 := f.fuseHashBatch(hash)
	return xor2 == (f.fingerprints[h0] ^ f.fingerprints[h1] ^ f.fingerprints[h2])
}

func (f *binaryFuse8) mayContainString(s string) bool {
	return f.mayContainHash(xxh3.HashStringSeed(s, sbfSeed1))
}

func (f *binaryFuse8) appendBinary(dst []byte) []byte {
	dst = binary.LittleEndian.AppendUint64(dst, f.seed)
	dst = binary.AppendUvarint(dst, uint64(f.segmentLength))
	dst = binary.AppendUvarint(dst, uint64(f.segmentCount))
	dst = binary.AppendUvarint(dst, uint64(f.segmentCountLength))
	dst = binary.AppendUvarint(dst, uint64(len(f.fingerprints)))
	return append(dst, f.fingerprints...)
}

func decodeBinaryFuse8(b []byte) (*binaryFuse8, int, bool) {
	if len(b) < 8 {
		return nil, 0, false
	}
	seed := binary.LittleEndian.Uint64(b[0:8])
	off := 8
	segLen, n := binary.Uvarint(b[off:])
	if n <= 0 || segLen == 0 || (segLen&(segLen-1)) != 0 {
		return nil, 0, false
	}
	off += n
	segCnt, n := binary.Uvarint(b[off:])
	if n <= 0 || segCnt < 3 {
		return nil, 0, false
	}
	off += n
	segCntLen, n := binary.Uvarint(b[off:])
	if n <= 0 {
		return nil, 0, false
	}
	off += n
	fpLen, n := binary.Uvarint(b[off:])
	if n <= 0 || fpLen > (64<<20) || len(b)-off-n < int(fpLen) {
		return nil, 0, false
	}
	off += n
	if uint64(segCnt)*uint64(segLen) != fpLen || segCntLen >= fpLen {
		return nil, 0, false
	}
	fp := make([]uint8, int(fpLen))
	copy(fp, b[off:off+int(fpLen)])
	off += int(fpLen)
	return &binaryFuse8{
		seed:               seed,
		segmentLength:      uint32(segLen),
		segmentLengthMask:  uint32(segLen) - 1,
		segmentCount:       uint32(segCnt),
		segmentCountLength: uint32(segCntLen),
		fingerprints:       fp,
	}, off, true
}
