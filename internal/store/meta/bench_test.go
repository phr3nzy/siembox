package meta_test

import (
	"context"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

func BenchmarkMetaConcurrentReadWrite(b *testing.B) {
	ctx := context.Background()
	st, err := meta.Open(filepath.Join(b.TempDir(), "meta.db"))
	if err != nil {
		b.Fatalf("meta.Open: %v", err)
	}
	b.Cleanup(func() { _ = st.Close() })

	const tenantID = "bench-tenant"
	nowNS := time.Now().UTC().UnixNano()
	assets := make([]model.RuntimeAsset, 0, 40)
	for i := 0; i < 20; i++ {
		svc := fmt.Sprintf("svc-%02d", i)
		digest := fmt.Sprintf("sha256:%064x", i+1)
		assets = append(assets,
			model.RuntimeAsset{
				TenantID:    tenantID,
				AssetType:   model.AssetTypeService,
				AssetID:     svc,
				Service:     svc,
				Environment: "prod",
				FirstSeenTS: nowNS,
				LastSeenTS:  nowNS,
			},
			model.RuntimeAsset{
				TenantID:    tenantID,
				AssetType:   model.AssetTypeContainer,
				AssetID:     fmt.Sprintf("ctr-%02d", i),
				Service:     svc,
				Environment: "prod",
				ImageName:   "ecr/" + svc,
				ImageDigest: digest,
				FirstSeenTS: nowNS,
				LastSeenTS:  nowNS,
			},
		)
		run := model.ScanRun{
			ID:          fmt.Sprintf("run-%02d", i),
			TenantID:    tenantID,
			Timestamp:   nowNS,
			Scanner:     "trivy",
			Repo:        "acme/commerce-mono",
			Branch:      "main",
			Service:     svc,
			Environment: "prod",
			ImageDigest: digest,
		}
		findings := []model.ScanFinding{
			{
				ID:          fmt.Sprintf("fnd-%02d-a", i),
				TenantID:    tenantID,
				Fingerprint: fmt.Sprintf("fp-%02d-a", i),
				Scanner:     "trivy",
				Category:    model.FindingCategorySCA,
				RuleID:      fmt.Sprintf("CVE-2025-%04d", i),
				Title:       "High severity package vulnerability",
				Severity:    "high",
				Status:      model.FindingStatusOpen,
				Service:     svc,
				FirstSeenTS: nowNS,
				LastSeenTS:  nowNS,
			},
			{
				ID:          fmt.Sprintf("fnd-%02d-b", i),
				TenantID:    tenantID,
				Fingerprint: fmt.Sprintf("fp-%02d-b", i),
				Scanner:     "semgrep",
				Category:    model.FindingCategorySAST,
				RuleID:      "sql-injection",
				Title:       "Unsafe raw query",
				Severity:    "critical",
				Status:      model.FindingStatusOpen,
				Service:     svc,
				FirstSeenTS: nowNS,
				LastSeenTS:  nowNS,
			},
		}
		if _, err := st.RecordScanRun(ctx, tenantID, run, findings, false); err != nil {
			b.Fatalf("RecordScanRun: %v", err)
		}
	}
	if err := st.UpsertRuntimeAssetsBatch(ctx, assets); err != nil {
		b.Fatalf("UpsertRuntimeAssetsBatch: %v", err)
	}

	hourBucket := (nowNS / int64(time.Hour)) * int64(time.Hour)
	var ops atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			n := ops.Add(1)
			switch n % 10 {
			case 0:
				_ = st.RecordWAFHourlyDeltas(ctx, []model.WAFHourlyStat{{
					TenantID:     tenantID,
					HourTS:       hourBucket,
					WAFID:        "prod-waf",
					Service:      fmt.Sprintf("svc-%02d", n%20),
					BlockedCount: 1,
					AllowedCount: 5,
				}})
			case 1, 2, 3:
				if _, err := st.GetScanSummary(ctx, tenantID); err != nil {
					b.Fatalf("GetScanSummary: %v", err)
				}
			case 4, 5, 6:
				if _, err := st.ComputeServiceDrift(ctx, tenantID, fmt.Sprintf("svc-%02d", n%20), nowNS); err != nil {
					b.Fatalf("ComputeServiceDrift: %v", err)
				}
			default:
				if _, err := st.ListActiveRuntimeAssets(ctx, tenantID, nowNS); err != nil {
					b.Fatalf("ListActiveRuntimeAssets: %v", err)
				}
			}
		}
	})
}
