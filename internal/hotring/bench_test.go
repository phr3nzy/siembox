package hotring_test

import (
	"fmt"
	"testing"

	"github.com/phr3nzy/siembox/internal/hotring"
	"github.com/phr3nzy/siembox/internal/model"
)

func BenchmarkHotRingPushLogs(b *testing.B) {
	ring := hotring.New(64<<20, 16<<20)
	rows := make([]model.LogRecord, 100)
	for i := range rows {
		rows[i] = model.LogRecord{
			Seq:       uint64(i + 1),
			Timestamp: int64(1_700_000_000_000_000_000 + i),
			Service:   "api-gateway",
			Host:      "node-01",
			Severity:  "INFO",
			Body:      fmt.Sprintf("request #%d ok", i),
			Attrs:     map[string]string{"http.status_code": "200", "src_ip": "198.51.100.10"},
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ring.PushLogs("bench-tenant", rows)
	}
}

func BenchmarkHotRingPushLogsOwned(b *testing.B) {
	ring := hotring.New(64<<20, 16<<20)
	rows := make([]model.LogRecord, 100)
	for i := range rows {
		rows[i] = model.LogRecord{
			Seq:       uint64(i + 1),
			Timestamp: int64(1_700_000_000_000_000_000 + i),
			Service:   "api-gateway",
			Host:      "node-01",
			Severity:  "INFO",
			Body:      fmt.Sprintf("request #%d ok", i),
			Attrs:     map[string]string{"http.status_code": "200", "src_ip": "198.51.100.10"},
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ring.PushLogsOwned("bench-tenant", rows)
	}
}
