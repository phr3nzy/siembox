package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/api"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/tenant"
)

func setupFleet20ServicesBench(b *testing.B) (*engine.Coordinator, *api.Server, string, string) {
	b.Helper()
	ctx := context.Background()
	cfg := config.Default()
	cfg.DataDir = b.TempDir()
	cfg.SingleOrg = false
	cfg.DemoWorkspace = false
	cfg.FlushInterval = time.Hour
	cfg.FlushMaxBytes = 512 << 20

	coord, err := engine.NewCoordinator(cfg)
	if err != nil {
		b.Fatalf("NewCoordinator: %v", err)
	}
	if err := coord.Start(ctx); err != nil {
		b.Fatalf("Start: %v", err)
	}
	b.Cleanup(func() { _ = coord.Close() })

	ten, err := coord.Tenants().CreateTenant(ctx, "bench-fleet", "Bench Fleet")
	if err != nil {
		b.Fatalf("CreateTenant: %v", err)
	}
	adminKey, _, err := coord.Tenants().CreateAPIKey(ctx, ten.ID, "bench-admin", tenant.ScopeAdmin)
	if err != nil {
		b.Fatalf("CreateAPIKey: %v", err)
	}

	nowNS := time.Now().UTC().UnixNano()
	ms := int64(time.Millisecond)
	spans := make([]model.SpanRecord, 0, 2000)
	for i := 0; i < 20; i++ {
		svc := fmt.Sprintf("svc-%02d", i)
		digest := fmt.Sprintf("sha256:%064x", i+1)
		gatePass := false
		_, _ = coord.IngestScan(ctx, ten.ID, model.ScanIngestMetadata{
			Format:      "trivy",
			Repo:        "acme/commerce-mono",
			Branch:      "main",
			CommitSHA:   fmt.Sprintf("deadbeef%04d", i),
			Service:     svc,
			Environment: "prod",
			ImageDigest: digest,
			GateFailed:  &gatePass,
		}, []byte(fmt.Sprintf(`{"SchemaVersion":2,"ArtifactID":"%s","ArtifactName":"ecr/%s@%s","ArtifactType":"container_image","Results":[{"Target":"pkg","Class":"lang-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2025-%04d","PkgName":"libx","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH","Title":"Sample vuln %d"}]}]}`, digest, svc, digest, i, i)))

		// Emit 100 spans per service (2000 spans total across 20 services + orders-db)
		for j := 0; j < 50; j++ {
			tid := fmt.Sprintf("%016x%016x", i+1, j+1)
			parentID := fmt.Sprintf("%016x", (i+1)*1000+j*2+1)
			childID := fmt.Sprintf("%016x", (i+1)*1000+j*2+2)
			ts := nowNS - int64(j*100)*ms
			spans = append(spans,
				model.SpanRecord{
					TenantID:     ten.ID,
					Timestamp:    ts,
					EndTimestamp: ts + 18*ms,
					DurationNS:   18 * ms,
					TraceID:      tid,
					SpanID:       parentID,
					Service:      svc,
					Operation:    "GET /api/v1/work",
					Kind:         "SERVER",
					StatusCode:   "OK",
					Host:         fmt.Sprintf("ecs-%02d", i),
					Attrs: map[string]string{
						"deployment.environment": "prod",
						"container.id":           fmt.Sprintf("ctr-%02d-%d", i, j%3),
						"container.image.name":   fmt.Sprintf("ecr/%s", svc),
						"container.image.digest": digest,
					},
				},
				model.SpanRecord{
					TenantID:     ten.ID,
					Timestamp:    ts + 2*ms,
					EndTimestamp: ts + 8*ms,
					DurationNS:   6 * ms,
					TraceID:      tid,
					SpanID:       childID,
					ParentSpanID: parentID,
					Service:      "orders-db",
					Operation:    "SELECT orders",
					Kind:         "CLIENT",
					StatusCode:   "OK",
					Host:         "orders-prod.eu-west-1.rds.amazonaws.com",
					Attrs: map[string]string{
						"db.system": "postgresql",
						"db.name":   "orders-db",
					},
				},
			)
		}
	}
	if err := coord.IngestSpans(ctx, ten.ID, spans); err != nil {
		b.Fatalf("IngestSpans: %v", err)
	}
	if err := coord.FlushCommandBuffers(ctx); err != nil {
		b.Fatalf("FlushCommandBuffers: %v", err)
	}
	if err := coord.FlushAll(ctx); err != nil {
		b.Fatalf("FlushAll: %v", err)
	}

	srv := api.NewServer(coord, cfg)
	return coord, srv, ten.ID, adminKey
}

func BenchmarkCommandFleet20Services(b *testing.B) {
	_, srv, _, adminKey := setupFleet20ServicesBench(b)
	h := srv.Handler()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/command/sitrep?range=24h", nil)
		req.Header.Set("Authorization", "Bearer "+adminKey)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("GET /api/v1/command/sitrep status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}
