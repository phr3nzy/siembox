package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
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

// ScanHandler serves HTTP security scan ingestion (SARIF 2.1.0, Trivy, Semgrep, Gitleaks, Nuclei, ZAP, Checkov, Prowler, ASFF).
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

// HandleScanHTTP ingests raw scanner JSON/SARIF, multipart/form-data file uploads,
// or a JSON upload envelope via POST /api/v1/ingest/scan.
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
	formFields := make(map[string]string)

	if ct := strings.TrimSpace(hdr.Get("Content-Type")); ct != "" {
		if mediaType, params, mErr := mime.ParseMediaType(ct); mErr == nil && strings.EqualFold(mediaType, "multipart/form-data") {
			boundary := params["boundary"]
			if boundary == "" {
				writeJSONError(w, http.StatusBadRequest, "multipart/form-data missing boundary")
				return
			}
			extracted, fields, pErr := extractMultipartScanPayload(payload, boundary)
			if pErr != nil {
				writeJSONError(w, http.StatusBadRequest, pErr.Error())
				return
			}
			payload = extracted
			formFields = fields
		}
	}

	meta := model.ScanIngestMetadata{
		Format:      firstHeaderOrQuery(q.Get("format"), hdr.Get("X-Siembox-Format"), formFields["format"]),
		Scanner:     firstHeaderOrQuery(q.Get("scanner"), hdr.Get("X-Siembox-Scanner"), formFields["scanner"]),
		Repo:        firstHeaderOrQuery(q.Get("repo"), hdr.Get("X-Siembox-Repo"), formFields["repo"]),
		Branch:      firstHeaderOrQuery(q.Get("branch"), hdr.Get("X-Siembox-Branch"), formFields["branch"]),
		CommitSHA:   firstHeaderOrQuery(q.Get("commit"), q.Get("commit_sha"), hdr.Get("X-Siembox-Commit"), formFields["commit"], formFields["commit_sha"]),
		PipelineID:  firstHeaderOrQuery(q.Get("pipeline_id"), hdr.Get("X-Siembox-Pipeline"), formFields["pipeline_id"]),
		Service:     firstHeaderOrQuery(q.Get("service"), hdr.Get("X-Siembox-Service"), formFields["service"]),
		Environment: firstHeaderOrQuery(q.Get("env"), q.Get("environment"), hdr.Get("X-Siembox-Env"), formFields["env"], formFields["environment"]),
		Target:      firstHeaderOrQuery(q.Get("target"), hdr.Get("X-Siembox-Target"), formFields["target"]),
		ImageDigest: firstHeaderOrQuery(q.Get("image_digest"), hdr.Get("X-Siembox-Image-Digest"), formFields["image_digest"]),
	}
	if recStr := firstHeaderOrQuery(q.Get("reconcile"), hdr.Get("X-Siembox-Reconcile"), formFields["reconcile"]); recStr != "" {
		if b, err := strconv.ParseBool(recStr); err == nil {
			meta.Reconcile = &b
		}
	}
	if gfStr := firstHeaderOrQuery(q.Get("gate_failed"), hdr.Get("X-Siembox-Gate-Failed"), formFields["gate_failed"]); gfStr != "" {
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

func extractMultipartScanPayload(body []byte, boundary string) ([]byte, map[string]string, error) {
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	fields := make(map[string]string)
	var reportPayload []byte

	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		data, err := readBoundedStream(part, 0, MaxIngestBodyBytes)
		_ = part.Close()
		if err != nil {
			return nil, nil, err
		}
		formName := strings.ToLower(strings.TrimSpace(part.FormName()))
		if part.FileName() != "" || formName == "file" || formName == "report" {
			if len(reportPayload) == 0 {
				reportPayload = data
			}
			continue
		}
		if formName != "" {
			fields[formName] = strings.TrimSpace(string(data))
		}
	}
	return reportPayload, fields, nil
}

func firstHeaderOrQuery(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
