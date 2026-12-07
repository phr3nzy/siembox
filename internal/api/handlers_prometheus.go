package api

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/tenant"
)

// PrometheusHandler returns a dedicated HTTP handler serving Prometheus metrics at /metrics
// for the isolated --metrics-addr listener (never colliding with the Console SPA /metrics route).
func (s *Server) PrometheusHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		s.writePrometheusMetrics(w, r, true, "")
	})
	return mux
}

// handlePrometheusMetrics serves GET /api/v1/prometheus/metrics guarded by SIEMBOX_METRICS_TOKEN or admin/owner credentials.
func (s *Server) handlePrometheusMetrics(w http.ResponseWriter, r *http.Request) {
	metricsToken := strings.TrimSpace(s.cfg.MetricsToken)
	rawTok := extractToken(r)
	if metricsToken != "" && rawTok != "" && subtle.ConstantTimeCompare([]byte(rawTok), []byte(metricsToken)) == 1 {
		s.writePrometheusMetrics(w, r, true, "")
		return
	}

	p, err := s.resolvePrincipal(r, false)
	if err != nil {
		if errors.Is(err, tenant.ErrUnauthorized) {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "authentication error")
		return
	}
	if p == nil {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if p.Scope == model.ScopeAgent {
		writeJSONError(w, http.StatusForbidden, "agent keys are restricted to /mcp")
		return
	}
	if !p.CanAdmin() {
		writeJSONError(w, http.StatusForbidden, "admin scope or metrics token required")
		return
	}
	isPlatform := p.TenantID == "default"
	s.writePrometheusMetrics(w, r, isPlatform, p.TenantID)
}

func (s *Server) writePrometheusMetrics(w http.ResponseWriter, r *http.Request, isPlatform bool, scopedTenantID string) {
	ctx := r.Context()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	var sb strings.Builder
	sb.Grow(4096)

	uptimeSec := 0.0
	if s.coord != nil && !s.coord.StartedAt().IsZero() {
		uptimeSec = time.Since(s.coord.StartedAt()).Seconds()
	}

	fmt.Fprintln(&sb, "# HELP siembox_up Whether the Siembox daemon is up.")
	fmt.Fprintln(&sb, "# TYPE siembox_up gauge")
	fmt.Fprintln(&sb, "siembox_up 1")

	fmt.Fprintln(&sb, "# HELP siembox_uptime_seconds Seconds since Siembox coordinator initialization.")
	fmt.Fprintln(&sb, "# TYPE siembox_uptime_seconds gauge")
	fmt.Fprintf(&sb, "siembox_uptime_seconds %.3f\n", uptimeSec)

	fmt.Fprintln(&sb, "# HELP siembox_go_goroutines Current number of goroutines.")
	fmt.Fprintln(&sb, "# TYPE siembox_go_goroutines gauge")
	fmt.Fprintf(&sb, "siembox_go_goroutines %d\n", runtime.NumGoroutine())

	fmt.Fprintln(&sb, "# HELP siembox_go_memstats_alloc_bytes Number of bytes allocated and still in use.")
	fmt.Fprintln(&sb, "# TYPE siembox_go_memstats_alloc_bytes gauge")
	fmt.Fprintf(&sb, "siembox_go_memstats_alloc_bytes %d\n", ms.Alloc)

	fmt.Fprintln(&sb, "# HELP siembox_go_memstats_sys_bytes Total bytes of memory obtained from the OS.")
	fmt.Fprintln(&sb, "# TYPE siembox_go_memstats_sys_bytes gauge")
	fmt.Fprintf(&sb, "siembox_go_memstats_sys_bytes %d\n", ms.Sys)

	fmt.Fprintln(&sb, "# HELP siembox_http_requests_total Total HTTP requests handled by the Siembox API server.")
	fmt.Fprintln(&sb, "# TYPE siembox_http_requests_total counter")
	fmt.Fprintf(&sb, "siembox_http_requests_total %d\n", s.httpRequests.Load())

	if s.coord != nil {
		if isPlatform {
			fmt.Fprintln(&sb, "# HELP siembox_webhook_dropped_total Total alert webhook jobs dropped due to full queue.")
			fmt.Fprintln(&sb, "# TYPE siembox_webhook_dropped_total counter")
			fmt.Fprintf(&sb, "siembox_webhook_dropped_total %d\n", s.coord.WebhookDrops())
		}

		if s.coord.Meta() != nil {
			if isPlatform {
				fmt.Fprintln(&sb, "# HELP siembox_sqlite_write_epoch Monotonic SQLite metadata write commit counter.")
				fmt.Fprintln(&sb, "# TYPE siembox_sqlite_write_epoch counter")
				fmt.Fprintf(&sb, "siembox_sqlite_write_epoch %d\n", s.coord.Meta().WriteEpoch())
			}

			var tenants []model.Tenant
			if isPlatform {
				if listed, err := s.coord.Meta().ListTenants(ctx); err == nil {
					tenants = listed
					fmt.Fprintln(&sb, "# HELP siembox_tenants_total Total registered tenant workspaces.")
					fmt.Fprintln(&sb, "# TYPE siembox_tenants_total gauge")
					fmt.Fprintf(&sb, "siembox_tenants_total %d\n", len(tenants))
				}
			} else if scopedTenantID != "" {
				if ten, err := s.coord.Meta().GetTenant(ctx, scopedTenantID); err == nil && ten != nil {
					tenants = []model.Tenant{*ten}
				}
			}

			if len(tenants) > 0 {

				fmt.Fprintln(&sb, "# HELP siembox_tenant_storage_bytes Cold segment storage bytes per tenant.")
				fmt.Fprintln(&sb, "# TYPE siembox_tenant_storage_bytes gauge")
				for _, t := range tenants {
					bytesUsed, _ := s.coord.Meta().TenantStorageBytes(ctx, t.ID)
					fmt.Fprintf(&sb, "siembox_tenant_storage_bytes{tenant=\"%s\"} %d\n", escapePromLabel(t.Slug), bytesUsed)
				}

				fmt.Fprintln(&sb, "# HELP siembox_tenant_segments_total Cold segment count per tenant.")
				fmt.Fprintln(&sb, "# TYPE siembox_tenant_segments_total gauge")
				for _, t := range tenants {
					segCnt, _ := s.coord.Meta().CountTenantSegments(ctx, t.ID)
					fmt.Fprintf(&sb, "siembox_tenant_segments_total{tenant=\"%s\"} %d\n", escapePromLabel(t.Slug), segCnt)
				}

				fmt.Fprintln(&sb, "# HELP siembox_tenant_hot_ring_bytes HotRing memory bytes per tenant.")
				fmt.Fprintln(&sb, "# TYPE siembox_tenant_hot_ring_bytes gauge")
				for _, t := range tenants {
					_, _, _, _, rs := s.coord.TenantActiveInventory(t.ID)
					fmt.Fprintf(&sb, "siembox_tenant_hot_ring_bytes{tenant=\"%s\"} %d\n", escapePromLabel(t.Slug), rs.Bytes)
				}

				fmt.Fprintln(&sb, "# HELP siembox_tenant_ingest_eps Trailing 10s ingestion events per second per tenant.")
				fmt.Fprintln(&sb, "# TYPE siembox_tenant_ingest_eps gauge")
				for _, t := range tenants {
					rates := s.coord.IngestRateBreakdown(t.ID)
					lbl := escapePromLabel(t.Slug)
					fmt.Fprintf(&sb, "siembox_tenant_ingest_eps{tenant=\"%s\",signal=\"total\"} %.3f\n", lbl, rates.EPS)
					fmt.Fprintf(&sb, "siembox_tenant_ingest_eps{tenant=\"%s\",signal=\"logs\"} %.3f\n", lbl, rates.LogsEPS)
					fmt.Fprintf(&sb, "siembox_tenant_ingest_eps{tenant=\"%s\",signal=\"spans\"} %.3f\n", lbl, rates.SpansEPS)
					fmt.Fprintf(&sb, "siembox_tenant_ingest_eps{tenant=\"%s\",signal=\"metrics\"} %.3f\n", lbl, rates.MetricsEPS)
				}

				fmt.Fprintln(&sb, "# HELP siembox_tenant_ingest_bytes_per_sec Trailing 10s ingestion bytes per second per tenant.")
				fmt.Fprintln(&sb, "# TYPE siembox_tenant_ingest_bytes_per_sec gauge")
				for _, t := range tenants {
					rates := s.coord.IngestRateBreakdown(t.ID)
					fmt.Fprintf(&sb, "siembox_tenant_ingest_bytes_per_sec{tenant=\"%s\"} %.3f\n", escapePromLabel(t.Slug), rates.BytesPerSec)
				}
			}
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(sb.String()))
}

func escapePromLabel(v string) string {
	v = strings.ReplaceAll(v, "\\", "\\\\")
	v = strings.ReplaceAll(v, "\n", "\\n")
	v = strings.ReplaceAll(v, "\"", "\\\"")
	return v
}
