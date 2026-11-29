package ingest

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
)

// ScanSink persists and correlates parsed CI/CD security scan reports.
type ScanSink interface {
	IngestScan(ctx context.Context, tenantID string, meta model.ScanIngestMetadata, rawPayload []byte) (*model.ScanIngestResult, error)
}

// ScanHandler serves HTTP security scan ingestion (SARIF 2.1.0, Trivy, Semgrep, Gitleaks).
type ScanHandler struct {
	base     *OTLPHTTPHandler
	scanSink ScanSink
}

// NewScanHandler constructs an authenticated, 16 MiB bounded HTTP scan ingest handler.
func NewScanHandler(sink Sink, scanSink ScanSink, tenants *tenant.Service, metaStore *meta.Store) *ScanHandler {
	return &ScanHandler{
		base:     NewOTLPHTTPHandler(sink, tenants, metaStore),
		scanSink: scanSink,
	}
}

// HandleScanHTTP ingests raw scanner JSON/SARIF or a JSON upload envelope via POST /api/v1/ingest/scan.
func (h *ScanHandler) HandleScanHTTP(w http.ResponseWriter, r *http.Request) {
	tenantID, payload, ok := h.base.authenticateAndReadBody(w, r)
	if !ok {
		return
	}
	if h.scanSink == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "scan sink unavailable")
		return
	}

	q := r.URL.Query()
	hdr := r.Header
	meta := model.ScanIngestMetadata{
		Format:      firstHeaderOrQuery(q.Get("format"), hdr.Get("X-Siembox-Format")),
		Scanner:     firstHeaderOrQuery(q.Get("scanner"), hdr.Get("X-Siembox-Scanner")),
		Repo:        firstHeaderOrQuery(q.Get("repo"), hdr.Get("X-Siembox-Repo")),
		Branch:      firstHeaderOrQuery(q.Get("branch"), hdr.Get("X-Siembox-Branch")),
		CommitSHA:   firstHeaderOrQuery(q.Get("commit"), q.Get("commit_sha"), hdr.Get("X-Siembox-Commit")),
		PipelineID:  firstHeaderOrQuery(q.Get("pipeline_id"), hdr.Get("X-Siembox-Pipeline")),
		Service:     firstHeaderOrQuery(q.Get("service"), hdr.Get("X-Siembox-Service")),
		Environment: firstHeaderOrQuery(q.Get("env"), q.Get("environment"), hdr.Get("X-Siembox-Env")),
		Target:      firstHeaderOrQuery(q.Get("target"), hdr.Get("X-Siembox-Target")),
		ImageDigest: firstHeaderOrQuery(q.Get("image_digest"), hdr.Get("X-Siembox-Image-Digest")),
	}
	if recStr := firstHeaderOrQuery(q.Get("reconcile"), hdr.Get("X-Siembox-Reconcile")); recStr != "" {
		if b, err := strconv.ParseBool(recStr); err == nil {
			meta.Reconcile = &b
		}
	}
	if gfStr := firstHeaderOrQuery(q.Get("gate_failed"), hdr.Get("X-Siembox-Gate-Failed")); gfStr != "" {
		if b, err := strconv.ParseBool(gfStr); err == nil {
			meta.GateFailed = &b
		}
	}

	res, err := h.scanSink.IngestScan(r.Context(), tenantID, meta, payload)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"run":               res.Run,
		"ingested_findings": len(res.Findings),
		"new_findings":      res.Run.NewFindings,
		"resolved_findings": res.Run.ResolvedFindings,
		"critical_count":    res.Run.CriticalCount,
		"high_count":        res.Run.HighCount,
		"medium_count":      res.Run.MediumCount,
		"low_count":         res.Run.LowCount,
		"secret_count":      res.Run.SecretCount,
		"gate_failed":       res.Run.GateFailed,
	})
}

func firstHeaderOrQuery(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
