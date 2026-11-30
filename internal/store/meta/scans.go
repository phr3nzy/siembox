package meta

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/phr3nzy/siembox/internal/model"
)

func severityRankVal(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

// RecordScanRun atomically persists a CI scan run, deduplicates incoming findings by fingerprint,
// reopens regressed findings, preserves operator risk acceptances, and optionally auto-resolves
// findings absent from the scoped (repo, branch, scanner, target) scan.
func (s *Store) RecordScanRun(
	ctx context.Context,
	tenantID string,
	run model.ScanRun,
	incoming []model.ScanFinding,
	reconcile bool,
) (*model.ScanIngestResult, error) {
	return s.RecordScanRunWithGate(ctx, tenantID, run, incoming, reconcile, nil)
}

// RecordScanRunWithGate behaves like RecordScanRun and computes GateFailed from post-reconciliation
// active critical/secret counts unless gateFailedOverride explicitly forces true or false.
func (s *Store) RecordScanRunWithGate(
	ctx context.Context,
	tenantID string,
	run model.ScanRun,
	incoming []model.ScanFinding,
	reconcile bool,
	gateFailedOverride *bool,
) (*model.ScanIngestResult, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	if strings.TrimSpace(run.Scanner) == "" {
		return nil, errors.New("meta: scanner is required")
	}
	nowNS := run.Timestamp
	if nowNS <= 0 {
		nowNS = time.Now().UTC().UnixNano()
	}
	if run.ID == "" {
		run.ID = uuid.NewString()
	}
	run.TenantID = tenantID
	run.Timestamp = nowNS

	// Deduplicate incoming findings within the single report batch by Fingerprint.
	byFP := make(map[string]model.ScanFinding, len(incoming))
	var order []string
	for _, f := range incoming {
		fp := strings.TrimSpace(f.Fingerprint)
		if fp == "" {
			continue
		}
		f.TenantID = tenantID
		f.Fingerprint = fp
		if prev, dup := byFP[fp]; dup {
			if severityRankVal(f.Severity) > severityRankVal(prev.Severity) {
				prev.Severity = f.Severity
			}
			prev.Occurrences++
			byFP[fp] = prev
			continue
		}
		if f.Occurrences <= 0 {
			f.Occurrences = 1
		}
		byFP[fp] = f
		order = append(order, fp)
	}

	var result model.ScanIngestResult

	err := s.withWriteTxPost(ctx, func(tx *sql.Tx) error {
		stmtSelect, err := tx.PrepareContext(ctx, `
			SELECT id, status, occurrences, first_seen_ts, service, fixed_version,
			       code_snippet, snippet_start_line, endpoint_url, resource_id, remediation
			FROM scan_findings
			WHERE tenant_id = ? AND fingerprint = ?
		`)
		if err != nil {
			return err
		}
		defer stmtSelect.Close()

		stmtInsert, err := tx.PrepareContext(ctx, `
			INSERT INTO scan_findings (
				id, tenant_id, fingerprint, last_scan_id, scanner, category, rule_id,
				title, description, severity, status, cve, cwe, owasp, cvss_score,
				package, installed_version, fixed_version, purl, file_path, start_line, end_line,
				code_snippet, snippet_start_line, endpoint_url, resource_id, remediation,
				repo, branch, commit_sha, service, environment, target, image_digest,
				occurrences, first_seen_ts, last_seen_ts, resolved_at, attrs
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`)
		if err != nil {
			return err
		}
		defer stmtInsert.Close()

		stmtUpdate, err := tx.PrepareContext(ctx, `
			UPDATE scan_findings SET
				last_scan_id = ?, title = ?, description = ?, severity = ?, status = ?,
				cve = ?, cwe = ?, owasp = ?, cvss_score = ?,
				package = ?, installed_version = ?, fixed_version = ?, purl = ?,
				file_path = ?, start_line = ?, end_line = ?,
				code_snippet = ?, snippet_start_line = ?, endpoint_url = ?, resource_id = ?, remediation = ?,
				repo = ?, branch = ?, commit_sha = ?, service = ?, environment = ?,
				target = ?, image_digest = ?, occurrences = ?, last_seen_ts = ?, resolved_at = ?, attrs = ?
			WHERE tenant_id = ? AND id = ?
		`)
		if err != nil {
			return err
		}
		defer stmtUpdate.Close()

		var (
			newCount      int
			resolvedCount int
			critCount     int
			highCount     int
			medCount      int
			lowCount      int
			secretCount   int
			persisted     = make([]model.ScanFinding, 0, len(order))
		)

		for _, fp := range order {
			inc := byFP[fp]
			inc.LastScanID = run.ID
			inc.LastSeenTS = nowNS
			if inc.Repo == "" {
				inc.Repo = run.Repo
			}
			if inc.Branch == "" {
				inc.Branch = run.Branch
			}
			if inc.CommitSHA == "" {
				inc.CommitSHA = run.CommitSHA
			}
			if inc.Service == "" {
				inc.Service = run.Service
			}
			if inc.Environment == "" {
				inc.Environment = run.Environment
			}
			if inc.Target == "" {
				inc.Target = run.Target
			}
			if inc.ImageDigest == "" {
				inc.ImageDigest = run.ImageDigest
			}
			inc.Severity = normalizeScanSeverity(inc.Severity)
			incStatus := strings.ToLower(strings.TrimSpace(inc.IncomingStatus))

			var (
				existingID           string
				existingStatus       string
				existingOcc          int64
				firstSeen            int64
				existingSvc          string
				existingFixed        string
				existingSnippet      string
				existingSnippetStart int
				existingEndpoint     string
				existingResource     string
				existingRemediation  string
			)
			rowErr := stmtSelect.QueryRowContext(ctx, tenantID, fp).Scan(
				&existingID, &existingStatus, &existingOcc, &firstSeen, &existingSvc, &existingFixed,
				&existingSnippet, &existingSnippetStart, &existingEndpoint, &existingResource, &existingRemediation,
			)

			attrsJSON := "{}"
			if len(inc.Attrs) > 0 {
				if b, mErr := json.Marshal(inc.Attrs); mErr == nil {
					attrsJSON = string(b)
				}
			}

			if errors.Is(rowErr, sql.ErrNoRows) {
				if inc.ID == "" {
					inc.ID = uuid.NewString()
				}
				inc.FirstSeenTS = nowNS
				switch incStatus {
				case model.FindingStatusResolved:
					inc.Status = model.FindingStatusResolved
					inc.ResolvedAt = nowNS
				case model.FindingStatusFalsePositive:
					inc.Status = model.FindingStatusFalsePositive
					inc.ResolvedAt = 0
				default:
					inc.Status = model.FindingStatusOpen
					inc.ResolvedAt = 0
					newCount++
				}

				if _, execErr := stmtInsert.ExecContext(
					ctx,
					inc.ID, tenantID, inc.Fingerprint, inc.LastScanID, inc.Scanner, inc.Category, inc.RuleID,
					inc.Title, inc.Description, inc.Severity, inc.Status, inc.CVE, inc.CWE, inc.OWASP, inc.CVSSScore,
					inc.Package, inc.InstalledVersion, inc.FixedVersion, inc.PURL, inc.FilePath, inc.StartLine, inc.EndLine,
					inc.CodeSnippet, inc.SnippetStartLine, inc.EndpointURL, inc.ResourceID, inc.Remediation,
					inc.Repo, inc.Branch, inc.CommitSHA, inc.Service, inc.Environment, inc.Target, inc.ImageDigest,
					inc.Occurrences, inc.FirstSeenTS, inc.LastSeenTS, inc.ResolvedAt, attrsJSON,
				); execErr != nil {
					return execErr
				}
			} else if rowErr != nil {
				return rowErr
			} else {
				inc.ID = existingID
				inc.FirstSeenTS = firstSeen
				inc.Occurrences = existingOcc + inc.Occurrences
				if inc.Service == "" && existingSvc != "" {
					inc.Service = existingSvc
				}
				if inc.FixedVersion == "" && existingFixed != "" {
					inc.FixedVersion = existingFixed
				}
				if inc.CodeSnippet == "" && existingSnippet != "" {
					inc.CodeSnippet = existingSnippet
					inc.SnippetStartLine = existingSnippetStart
				}
				if inc.EndpointURL == "" && existingEndpoint != "" {
					inc.EndpointURL = existingEndpoint
				}
				if inc.ResourceID == "" && existingResource != "" {
					inc.ResourceID = existingResource
				}
				if inc.Remediation == "" && existingRemediation != "" {
					inc.Remediation = existingRemediation
				}

				switch incStatus {
				case model.FindingStatusResolved:
					inc.Status = model.FindingStatusResolved
					inc.ResolvedAt = nowNS
					if existingStatus == model.FindingStatusOpen || existingStatus == model.FindingStatusTriaging {
						resolvedCount++
					}
				case model.FindingStatusFalsePositive:
					if existingStatus == model.FindingStatusAcceptedRisk {
						inc.Status = existingStatus
					} else {
						inc.Status = model.FindingStatusFalsePositive
					}
					inc.ResolvedAt = 0
				default:
					switch existingStatus {
					case model.FindingStatusResolved:
						// Regression: finding reappeared on a later scan -> reopen
						inc.Status = model.FindingStatusOpen
						inc.ResolvedAt = 0
						newCount++
					case model.FindingStatusAcceptedRisk, model.FindingStatusFalsePositive:
						inc.Status = existingStatus
					case model.FindingStatusTriaging:
						inc.Status = model.FindingStatusTriaging
					default:
						inc.Status = model.FindingStatusOpen
					}
				}

				if _, execErr := stmtUpdate.ExecContext(
					ctx,
					inc.LastScanID, inc.Title, inc.Description, inc.Severity, inc.Status,
					inc.CVE, inc.CWE, inc.OWASP, inc.CVSSScore,
					inc.Package, inc.InstalledVersion, inc.FixedVersion, inc.PURL,
					inc.FilePath, inc.StartLine, inc.EndLine,
					inc.CodeSnippet, inc.SnippetStartLine, inc.EndpointURL, inc.ResourceID, inc.Remediation,
					inc.Repo, inc.Branch, inc.CommitSHA, inc.Service, inc.Environment,
					inc.Target, inc.ImageDigest, inc.Occurrences, inc.LastSeenTS, inc.ResolvedAt, attrsJSON,
					tenantID, inc.ID,
				); execErr != nil {
					return execErr
				}
			}

			// Suppressed or resolved findings do not trip active severity counts.
			if inc.Status == model.FindingStatusOpen || inc.Status == model.FindingStatusTriaging {
				switch inc.Severity {
				case "critical":
					critCount++
				case "high":
					highCount++
				case "medium":
					medCount++
				default:
					lowCount++
				}
				if inc.Category == model.FindingCategorySecret {
					secretCount++
				}
			}
			persisted = append(persisted, inc)
		}

		// Reconcile absent findings for the exact repo scope OR scoped non-repo (scanner, target, environment) scope.
		if reconcile && run.Scanner != "" && (run.Repo != "" || run.Target != "") {
			var (
				rows *sql.Rows
				qErr error
			)
			if run.Repo != "" {
				rows, qErr = tx.QueryContext(ctx, `
					SELECT id, fingerprint FROM scan_findings
					WHERE tenant_id = ? AND repo = ? AND branch = ? AND scanner = ? AND target = ?
					  AND status IN ('open', 'triaging')
				`, tenantID, run.Repo, run.Branch, run.Scanner, run.Target)
			} else {
				rows, qErr = tx.QueryContext(ctx, `
					SELECT id, fingerprint FROM scan_findings
					WHERE tenant_id = ? AND repo = '' AND scanner = ? AND target = ? AND environment = ?
					  AND status IN ('open', 'triaging')
				`, tenantID, run.Scanner, run.Target, run.Environment)
			}
			if qErr != nil {
				return qErr
			}
			var toResolveIDs []string
			for rows.Next() {
				var fid, ffp string
				if sErr := rows.Scan(&fid, &ffp); sErr != nil {
					_ = rows.Close()
					return sErr
				}
				if _, seenInBatch := byFP[ffp]; !seenInBatch {
					toResolveIDs = append(toResolveIDs, fid)
				}
			}
			_ = rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}

			for _, fid := range toResolveIDs {
				if _, uErr := tx.ExecContext(ctx, `
					UPDATE scan_findings
					SET status = ?, resolved_at = ?, last_scan_id = ?
					WHERE tenant_id = ? AND id = ?
				`, model.FindingStatusResolved, nowNS, run.ID, tenantID, fid); uErr != nil {
					return uErr
				}
				resolvedCount++
			}
		}

		run.TotalFindings = len(persisted)
		run.NewFindings = newCount
		run.ResolvedFindings = resolvedCount
		run.CriticalCount = critCount
		run.HighCount = highCount
		run.MediumCount = medCount
		run.LowCount = lowCount
		run.SecretCount = secretCount
		if gateFailedOverride != nil {
			run.GateFailed = *gateFailedOverride
		} else {
			run.GateFailed = critCount > 0 || secretCount > 0
		}

		runAttrsJSON := "{}"
		if len(run.Attrs) > 0 {
			if b, mErr := json.Marshal(run.Attrs); mErr == nil {
				runAttrsJSON = string(b)
			}
		}

		if _, insErr := tx.ExecContext(ctx, `
			INSERT INTO scan_runs (
				id, tenant_id, timestamp, scanner, format, repo, branch, commit_sha,
				pipeline_id, service, environment, target, image_digest, artifact_type,
				total_findings, new_findings, resolved_findings,
				critical_count, high_count, medium_count, low_count, secret_count,
				gate_failed, attrs
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			run.ID, tenantID, run.Timestamp, run.Scanner, run.Format, run.Repo, run.Branch, run.CommitSHA,
			run.PipelineID, run.Service, run.Environment, run.Target, run.ImageDigest, run.ArtifactType,
			run.TotalFindings, run.NewFindings, run.ResolvedFindings,
			run.CriticalCount, run.HighCount, run.MediumCount, run.LowCount, run.SecretCount,
			boolToInt(run.GateFailed), runAttrsJSON,
		); insErr != nil {
			return insErr
		}

		result = model.ScanIngestResult{
			Run:      run,
			Findings: persisted,
		}
		return nil
	}, func() {
		s.cache.invalidateScans(tenantID)
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func normalizeScanSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "crit", "fatal":
		return "critical"
	case "high", "error", "err":
		return "high"
	case "medium", "med", "warning", "warn":
		return "medium"
	default:
		return "low"
	}
}

// ListScanRuns lists recent scan executions for tenantID ordered newest-first.
func (s *Store) ListScanRuns(ctx context.Context, tenantID, repo, scanner string, limit int) ([]model.ScanRun, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 1000 {
		limit = 1000
	}
	var (
		clauses = []string{"tenant_id = ?"}
		args    = []any{tenantID}
	)
	if r := strings.TrimSpace(repo); r != "" && r != "all" {
		clauses = append(clauses, "repo = ?")
		args = append(args, r)
	}
	if sc := strings.TrimSpace(scanner); sc != "" && sc != "all" {
		clauses = append(clauses, "scanner = ?")
		args = append(args, strings.ToLower(sc))
	}
	args = append(args, limit)

	q := `
		SELECT id, tenant_id, timestamp, scanner, format, repo, branch, commit_sha,
		       pipeline_id, service, environment, target, image_digest, artifact_type,
		       total_findings, new_findings, resolved_findings,
		       critical_count, high_count, medium_count, low_count, secret_count,
		       gate_failed, attrs
		FROM scan_runs
		WHERE ` + strings.Join(clauses, " AND ") + `
		ORDER BY timestamp DESC
		LIMIT ?
	`
	rows, err := s.queryRead(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.ScanRun
	for rows.Next() {
		var (
			r         model.ScanRun
			gateInt   int
			attrsJSON string
		)
		if err := rows.Scan(
			&r.ID, &r.TenantID, &r.Timestamp, &r.Scanner, &r.Format, &r.Repo, &r.Branch, &r.CommitSHA,
			&r.PipelineID, &r.Service, &r.Environment, &r.Target, &r.ImageDigest, &r.ArtifactType,
			&r.TotalFindings, &r.NewFindings, &r.ResolvedFindings,
			&r.CriticalCount, &r.HighCount, &r.MediumCount, &r.LowCount, &r.SecretCount,
			&gateInt, &attrsJSON,
		); err != nil {
			return nil, err
		}
		r.GateFailed = gateInt != 0
		if attrsJSON != "" && attrsJSON != "{}" {
			_ = json.Unmarshal([]byte(attrsJSON), &r.Attrs)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func isAuthoritativeContainerBranch(branch string) bool {
	b := strings.ToLower(strings.TrimSpace(branch))
	if b == "" {
		return true
	}
	switch b {
	case "main", "master", "prod", "production":
		return true
	}
	if strings.HasPrefix(b, "release/") || strings.HasPrefix(b, "refs/tags/") {
		return true
	}
	if len(b) >= 2 && b[0] == 'v' && b[1] >= '0' && b[1] <= '9' {
		return true
	}
	return false
}

// LatestAuthoritativeContainerScan returns the newest container scan run matching (tenantID, service, env)
// from an authoritative branch (ignoring feature/PR branch scans).
func (s *Store) LatestAuthoritativeContainerScan(ctx context.Context, tenantID, service, env string) (*model.ScanRun, error) {
	service = strings.TrimSpace(service)
	if tenantID == "" || service == "" {
		return nil, ErrNotFound
	}
	env = strings.TrimSpace(env)

	clauses := []string{
		"tenant_id = ?",
		"service = ? COLLATE NOCASE",
		"(image_digest != '' OR artifact_type = 'container')",
	}
	args := []any{tenantID, service}
	if env != "" {
		clauses = append(clauses, "environment = ? COLLATE NOCASE")
		args = append(args, env)
	}

	q := `
		SELECT id, tenant_id, timestamp, scanner, format, repo, branch, commit_sha,
		       pipeline_id, service, environment, target, image_digest, artifact_type,
		       total_findings, new_findings, resolved_findings,
		       critical_count, high_count, medium_count, low_count, secret_count,
		       gate_failed, attrs
		FROM scan_runs
		WHERE ` + strings.Join(clauses, " AND ") + `
		ORDER BY timestamp DESC, id DESC
		LIMIT 64
	`
	rows, err := s.queryRead(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			r         model.ScanRun
			gateInt   int
			attrsJSON string
		)
		if err := rows.Scan(
			&r.ID, &r.TenantID, &r.Timestamp, &r.Scanner, &r.Format, &r.Repo, &r.Branch, &r.CommitSHA,
			&r.PipelineID, &r.Service, &r.Environment, &r.Target, &r.ImageDigest, &r.ArtifactType,
			&r.TotalFindings, &r.NewFindings, &r.ResolvedFindings,
			&r.CriticalCount, &r.HighCount, &r.MediumCount, &r.LowCount, &r.SecretCount,
			&gateInt, &attrsJSON,
		); err != nil {
			return nil, err
		}
		if !isAuthoritativeContainerBranch(r.Branch) {
			continue
		}
		r.GateFailed = gateInt != 0
		if attrsJSON != "" && attrsJSON != "{}" {
			_ = json.Unmarshal([]byte(attrsJSON), &r.Attrs)
		}
		return &r, nil
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return nil, ErrNotFound
}

// HasContainerScanForDigest finds the newest authoritative container scan for (tenantID, service, env, digest).
func (s *Store) HasContainerScanForDigest(ctx context.Context, tenantID, service, env, digest string) (*model.ScanRun, error) {
	service = strings.TrimSpace(service)
	digest = strings.TrimSpace(digest)
	if tenantID == "" || service == "" || digest == "" {
		return nil, ErrNotFound
	}
	env = strings.TrimSpace(env)

	clauses := []string{
		"tenant_id = ?",
		"service = ? COLLATE NOCASE",
		"(image_digest != '' OR artifact_type = 'container')",
		"image_digest = ? COLLATE NOCASE",
	}
	args := []any{tenantID, service, digest}
	if env != "" {
		clauses = append(clauses, "environment = ? COLLATE NOCASE")
		args = append(args, env)
	}

	q := `
		SELECT id, tenant_id, timestamp, scanner, format, repo, branch, commit_sha,
		       pipeline_id, service, environment, target, image_digest, artifact_type,
		       total_findings, new_findings, resolved_findings,
		       critical_count, high_count, medium_count, low_count, secret_count,
		       gate_failed, attrs
		FROM scan_runs
		WHERE ` + strings.Join(clauses, " AND ") + `
		ORDER BY timestamp DESC, id DESC
		LIMIT 32
	`
	rows, err := s.queryRead(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			r         model.ScanRun
			gateInt   int
			attrsJSON string
		)
		if err := rows.Scan(
			&r.ID, &r.TenantID, &r.Timestamp, &r.Scanner, &r.Format, &r.Repo, &r.Branch, &r.CommitSHA,
			&r.PipelineID, &r.Service, &r.Environment, &r.Target, &r.ImageDigest, &r.ArtifactType,
			&r.TotalFindings, &r.NewFindings, &r.ResolvedFindings,
			&r.CriticalCount, &r.HighCount, &r.MediumCount, &r.LowCount, &r.SecretCount,
			&gateInt, &attrsJSON,
		); err != nil {
			return nil, err
		}
		if !isAuthoritativeContainerBranch(r.Branch) {
			continue
		}
		r.GateFailed = gateInt != 0
		if attrsJSON != "" && attrsJSON != "{}" {
			_ = json.Unmarshal([]byte(attrsJSON), &r.Attrs)
		}
		return &r, nil
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return nil, ErrNotFound
}

// ListScanFindings queries deduplicated ScanFindings matching filter.
func (s *Store) ListScanFindings(ctx context.Context, tenantID string, f model.FindingFilter) ([]model.ScanFinding, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 50000 {
		limit = 50000
	}
	var (
		clauses = []string{"tenant_id = ?"}
		args    = []any{tenantID}
	)
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" && st != "all" {
		if st == "active" {
			clauses = append(clauses, "status IN ('open', 'triaging')")
		} else {
			clauses = append(clauses, "status = ?")
			args = append(args, st)
		}
	}
	if sev := strings.TrimSpace(f.Severity); sev != "" && sev != "all" {
		clauses = append(clauses, "severity = ?")
		args = append(args, strings.ToLower(sev))
	}
	if sc := strings.TrimSpace(f.Scanner); sc != "" && sc != "all" {
		clauses = append(clauses, "scanner = ?")
		args = append(args, strings.ToLower(sc))
	}
	if cat := strings.TrimSpace(f.Category); cat != "" && cat != "all" {
		clauses = append(clauses, "category = ?")
		args = append(args, strings.ToLower(cat))
	}
	if rp := strings.TrimSpace(f.Repo); rp != "" && rp != "all" {
		clauses = append(clauses, "repo = ?")
		args = append(args, rp)
	}
	if br := strings.TrimSpace(f.Branch); br != "" && br != "all" {
		clauses = append(clauses, "branch = ?")
		args = append(args, br)
	}
	if svc := strings.TrimSpace(f.Service); svc != "" && svc != "all" {
		clauses = append(clauses, "service = ?")
		args = append(args, svc)
	}
	if f.ActiveOverlap {
		if f.MaxTS > 0 {
			clauses = append(clauses, "first_seen_ts <= ?")
			args = append(args, f.MaxTS)
		}
		if f.MinTS > 0 {
			clauses = append(clauses, "(status IN ('open', 'triaging') OR last_seen_ts >= ? OR resolved_at >= ?)")
			args = append(args, f.MinTS, f.MinTS)
		}
	} else {
		if f.MinTS > 0 {
			clauses = append(clauses, "last_seen_ts >= ?")
			args = append(args, f.MinTS)
		}
		if f.MaxTS > 0 {
			clauses = append(clauses, "last_seen_ts <= ?")
			args = append(args, f.MaxTS)
		}
	}
	if srch := strings.TrimSpace(f.Search); srch != "" {
		like := "%" + strings.ToLower(srch) + "%"
		clauses = append(clauses, "(LOWER(title) LIKE ? OR LOWER(rule_id) LIKE ? OR LOWER(cve) LIKE ? OR LOWER(package) LIKE ? OR LOWER(file_path) LIKE ? OR LOWER(endpoint_url) LIKE ? OR LOWER(resource_id) LIKE ?)")
		args = append(args, like, like, like, like, like, like, like)
	}
	args = append(args, limit)

	q := `
		SELECT id, tenant_id, fingerprint, last_scan_id, scanner, category, rule_id,
		       title, description, severity, status, cve, cwe, owasp, cvss_score,
		       package, installed_version, fixed_version, purl, file_path, start_line, end_line,
		       code_snippet, snippet_start_line, endpoint_url, resource_id, remediation,
		       repo, branch, commit_sha, service, environment, target, image_digest,
		       occurrences, first_seen_ts, last_seen_ts, resolved_at, attrs
		FROM scan_findings
		WHERE ` + strings.Join(clauses, " AND ") + `
		ORDER BY
			CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
			last_seen_ts DESC
		LIMIT ?
	`
	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.ScanFinding
	for rows.Next() {
		var (
			rec       model.ScanFinding
			attrsJSON string
		)
		if err := rows.Scan(
			&rec.ID, &rec.TenantID, &rec.Fingerprint, &rec.LastScanID, &rec.Scanner, &rec.Category, &rec.RuleID,
			&rec.Title, &rec.Description, &rec.Severity, &rec.Status, &rec.CVE, &rec.CWE, &rec.OWASP, &rec.CVSSScore,
			&rec.Package, &rec.InstalledVersion, &rec.FixedVersion, &rec.PURL, &rec.FilePath, &rec.StartLine, &rec.EndLine,
			&rec.CodeSnippet, &rec.SnippetStartLine, &rec.EndpointURL, &rec.ResourceID, &rec.Remediation,
			&rec.Repo, &rec.Branch, &rec.CommitSHA, &rec.Service, &rec.Environment, &rec.Target, &rec.ImageDigest,
			&rec.Occurrences, &rec.FirstSeenTS, &rec.LastSeenTS, &rec.ResolvedAt, &attrsJSON,
		); err != nil {
			return nil, err
		}
		if attrsJSON != "" && attrsJSON != "{}" {
			_ = json.Unmarshal([]byte(attrsJSON), &rec.Attrs)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetScanFinding fetches a single ScanFinding by (tenantID, id).
func (s *Store) GetScanFinding(ctx context.Context, tenantID, id string) (*model.ScanFinding, error) {
	var (
		rec       model.ScanFinding
		attrsJSON string
	)
	err := s.queryRowRead(ctx, `
		SELECT id, tenant_id, fingerprint, last_scan_id, scanner, category, rule_id,
		       title, description, severity, status, cve, cwe, owasp, cvss_score,
		       package, installed_version, fixed_version, purl, file_path, start_line, end_line,
		       code_snippet, snippet_start_line, endpoint_url, resource_id, remediation,
		       repo, branch, commit_sha, service, environment, target, image_digest,
		       occurrences, first_seen_ts, last_seen_ts, resolved_at, attrs
		FROM scan_findings
		WHERE tenant_id = ? AND id = ?
	`, tenantID, id).Scan(
		&rec.ID, &rec.TenantID, &rec.Fingerprint, &rec.LastScanID, &rec.Scanner, &rec.Category, &rec.RuleID,
		&rec.Title, &rec.Description, &rec.Severity, &rec.Status, &rec.CVE, &rec.CWE, &rec.OWASP, &rec.CVSSScore,
		&rec.Package, &rec.InstalledVersion, &rec.FixedVersion, &rec.PURL, &rec.FilePath, &rec.StartLine, &rec.EndLine,
		&rec.CodeSnippet, &rec.SnippetStartLine, &rec.EndpointURL, &rec.ResourceID, &rec.Remediation,
		&rec.Repo, &rec.Branch, &rec.CommitSHA, &rec.Service, &rec.Environment, &rec.Target, &rec.ImageDigest,
		&rec.Occurrences, &rec.FirstSeenTS, &rec.LastSeenTS, &rec.ResolvedAt, &attrsJSON,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if attrsJSON != "" && attrsJSON != "{}" {
		_ = json.Unmarshal([]byte(attrsJSON), &rec.Attrs)
	}
	return &rec, nil
}

// UpdateFindingStatus transitions a finding's triage status (open, triaging, resolved, accepted_risk, false_positive).
func (s *Store) UpdateFindingStatus(ctx context.Context, tenantID, id, status string) error {
	status = strings.ToLower(strings.TrimSpace(status))
	if !model.ValidFindingStatus(status) {
		return errors.New("meta: invalid finding status")
	}
	resolvedAt := int64(0)
	if status == model.FindingStatusResolved {
		resolvedAt = time.Now().UTC().UnixNano()
	}
	res, err := s.execWrite(ctx, `
		UPDATE scan_findings SET status = ?, resolved_at = ?
		WHERE tenant_id = ? AND id = ?
	`, status, resolvedAt, tenantID, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	s.cache.invalidateScans(tenantID)
	return nil
}

// GetScanSummary computes aggregated posture KPIs and recent scan runs for tenantID
// using a generation-guarded read-through cache backed by cached SQL aggregate queries.
func (s *Store) GetScanSummary(ctx context.Context, tenantID string) (*model.ScanSummary, error) {
	gen := s.cache.scanGen.Load()
	s.cache.scanMu.RLock()
	if ent, ok := s.cache.summaries[tenantID]; ok && ent.gen == gen {
		s.cache.scanMu.RUnlock()
		return cloneScanSummary(ent.val), nil
	}
	s.cache.scanMu.RUnlock()

	sum := &model.ScanSummary{
		TenantID:      tenantID,
		ByScanner:     make(map[string]int),
		ByCategory:    make(map[string]int),
		OpenByService: make(map[string]int),
	}

	err := s.queryRowRead(ctx, `
		SELECT
			COUNT(DISTINCT CASE WHEN repo != '' THEN repo END),
			COALESCE(SUM(CASE WHEN status = 'resolved' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status NOT IN ('resolved', 'accepted_risk', 'false_positive') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status NOT IN ('resolved', 'accepted_risk', 'false_positive') AND category = 'secret' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status NOT IN ('resolved', 'accepted_risk', 'false_positive') AND fixed_version != '' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status NOT IN ('resolved', 'accepted_risk', 'false_positive') AND severity = 'critical' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status NOT IN ('resolved', 'accepted_risk', 'false_positive') AND severity = 'high' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status NOT IN ('resolved', 'accepted_risk', 'false_positive') AND severity = 'medium' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status NOT IN ('resolved', 'accepted_risk', 'false_positive') AND severity NOT IN ('critical', 'high', 'medium') THEN 1 ELSE 0 END), 0)
		FROM scan_findings
		WHERE tenant_id = ?
	`, tenantID).Scan(
		&sum.ReposMonitored,
		&sum.ResolvedTotal,
		&sum.OpenFindings,
		&sum.SecretsOpen,
		&sum.FixableOpen,
		&sum.CriticalOpen,
		&sum.HighOpen,
		&sum.MediumOpen,
		&sum.LowOpen,
	)
	if err != nil {
		return nil, err
	}

	rows, err := s.queryRead(ctx, `
		SELECT scanner, category, service, COUNT(*)
		FROM scan_findings
		WHERE tenant_id = ? AND status NOT IN ('resolved', 'accepted_risk', 'false_positive')
		GROUP BY scanner, category, service
	`, tenantID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var (
			scanner, cat, svc string
			cnt               int
		)
		if err := rows.Scan(&scanner, &cat, &svc, &cnt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		sum.ByScanner[scanner] += cnt
		sum.ByCategory[cat] += cnt
		if cleanSvc := strings.ToLower(strings.TrimSpace(svc)); cleanSvc != "" {
			sum.OpenByService[cleanSvc] += cnt
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	runs, err := s.ListScanRuns(ctx, tenantID, "", "", 10)
	if err != nil {
		return nil, err
	}
	if runs == nil {
		runs = []model.ScanRun{}
	}
	sum.RecentRuns = runs

	s.cache.scanMu.Lock()
	if s.cache.scanGen.Load() == gen {
		s.cache.summaries[tenantID] = cachedScanSummary{
			gen: gen,
			val: cloneScanSummary(sum),
		}
	}
	s.cache.scanMu.Unlock()
	return sum, nil
}
