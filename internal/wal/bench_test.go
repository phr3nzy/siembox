package wal_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/wal"
)

func BenchmarkWALAppend(b *testing.B) {
	w, err := wal.OpenWithMaxSegmentBytes(b.TempDir(), 500*time.Millisecond, 256<<20)
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	defer func() { _ = w.Close() }()

	payload := bytes.Repeat([]byte("a"), 8192)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.Append("bench-tenant", model.SignalLogs, payload, false); err != nil {
			b.Fatalf("Append: %v", err)
		}
	}
}

func BenchmarkWALAppendParallel(b *testing.B) {
	w, err := wal.OpenWithMaxSegmentBytes(b.TempDir(), 500*time.Millisecond, 256<<20)
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	defer func() { _ = w.Close() }()

	payload := bytes.Repeat([]byte("a"), 8192)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := w.Append("bench-tenant", model.SignalLogs, payload, false); err != nil {
				b.Fatalf("Append: %v", err)
			}
		}
	})
}
