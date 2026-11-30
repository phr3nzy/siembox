package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/scans"
	"github.com/phr3nzy/siembox/pkg/sdk"
	"github.com/spf13/cobra"
)

func newScanCmd(opts *cliOpts) *cobra.Command {
	scanCmd := &cobra.Command{
		Use:   "scan",
		Short: "Upload and inspect CI/CD security scan reports (SARIF, Trivy, Semgrep, Gitleaks, Nuclei, ZAP, Checkov, Prowler, ASFF)",
	}

	var (
		format       string
		scanner      string
		repo         string
		branch       string
		commit       string
		pipelineID   string
		service      string
		environment  string
		target       string
		imageDigest  string
		reconcile    bool
		attachSource bool
		failOn       string
	)

	uploadCmd := &cobra.Command{
		Use:     "upload <report-file|-> [more-files...]",
		Aliases: []string{"push", "ingest"},
		Short:   "Upload SARIF 2.1.0, Trivy, Semgrep, Gitleaks, Nuclei, ZAP, Checkov, Prowler, or ASFF reports to Siembox",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateFailOnThreshold(failOn); err != nil {
				return err
			}

			cli := sdk.New(opts.url, opts.token, sdk.WithGzip(true))

			var reconcilePtr *bool
			if cmd.Flags().Changed("reconcile") {
				reconcilePtr = &reconcile
			}

			baseMeta := autoPopulateCIMetadata(model.ScanIngestMetadata{
				Format:      format,
				Scanner:     scanner,
				Repo:        repo,
				Branch:      branch,
				CommitSHA:   commit,
				PipelineID:  pipelineID,
				Service:     service,
				Environment: environment,
				Target:      target,
				ImageDigest: imageDigest,
				Reconcile:   reconcilePtr,
			})

			var results []*sdk.ScanUploadResponse
			gateBreached := false

			for _, pathArg := range args {
				var (
					raw []byte
					err error
				)
				if pathArg == "-" {
					raw, err = io.ReadAll(cmd.InOrStdin())
				} else {
					raw, err = os.ReadFile(pathArg)
				}
				if err != nil {
					return fmt.Errorf("read %s: %w", pathArg, err)
				}

				uploadBody := raw
				if attachSource {
					baseDir := "."
					if pathArg != "-" {
						baseDir = filepath.Dir(pathArg)
					}
					if wrapped, wErr := wrapWithLocalSnippets(baseMeta, raw, baseDir); wErr == nil && len(wrapped) > 0 {
						uploadBody = wrapped
					}
				}

				res, err := cli.UploadScan(cmd.Context(), baseMeta, uploadBody)
				if err != nil {
					return fmt.Errorf("upload %s: %w", pathArg, err)
				}
				results = append(results, res)
				if exceedsFailOnThreshold(failOn, res) {
					gateBreached = true
				}
			}

			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			if len(results) == 1 {
				if err := enc.Encode(results[0]); err != nil {
					return err
				}
			} else {
				if err := enc.Encode(map[string]any{"uploads": results}); err != nil {
					return err
				}
			}

			if gateBreached {
				return fmt.Errorf("scan gate failed (--fail-on=%s)", failOn)
			}
			return nil
		},
	}

	uploadCmd.Flags().StringVar(&format, "format", "auto", "Report format: auto|sarif|trivy|semgrep|gitleaks|nuclei|zap|checkov|prowler|asff")
	uploadCmd.Flags().StringVar(&scanner, "scanner", "", "Override scanner name (e.g. trivy, semgrep, gitleaks, nuclei, prowler)")
	uploadCmd.Flags().StringVar(&repo, "repo", "", "Repository slug (auto-detected from GITHUB_REPOSITORY / CI_PROJECT_PATH)")
	uploadCmd.Flags().StringVar(&branch, "branch", "", "Git branch or ref (auto-detected from GITHUB_REF_NAME / CI_COMMIT_REF_NAME)")
	uploadCmd.Flags().StringVar(&commit, "commit", "", "Git commit SHA (auto-detected from GITHUB_SHA / CI_COMMIT_SHA)")
	uploadCmd.Flags().StringVar(&pipelineID, "pipeline-id", "", "CI pipeline/run ID (auto-detected from GITHUB_RUN_ID / CI_PIPELINE_ID)")
	uploadCmd.Flags().StringVar(&service, "service", "", "Runtime service name for active telemetry correlation")
	uploadCmd.Flags().StringVar(&environment, "env", "", "Deployment environment (e.g. prod, staging, ci)")
	uploadCmd.Flags().StringVar(&target, "target", "", "Scanned target identifier (defaults to repo or artifact)")
	uploadCmd.Flags().StringVar(&imageDigest, "image-digest", "", "Container image sha256 digest")
	uploadCmd.Flags().BoolVar(&reconcile, "reconcile", true, "Auto-resolve prior open findings absent from this target scan (defaults false for nuclei/zap/prowler/asff)")
	uploadCmd.Flags().BoolVar(&attachSource, "attach-source", false, "Attach redacted ±3-line local source excerpts when scanner omits code snippets")
	uploadCmd.Flags().StringVar(&failOn, "fail-on", "none", "Exit non-zero when active findings >= threshold: critical|high|medium|low|none")

	var (
		listStatus   string
		listSeverity string
		listScanner  string
		listRepo     string
		listFormat   string
		listLimit    int
	)
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List deduplicated security scan findings",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cli := sdk.New(opts.url, opts.token)
			findings, err := cli.ListFindings(cmd.Context(), model.FindingFilter{
				Status:   listStatus,
				Severity: listSeverity,
				Scanner:  listScanner,
				Repo:     listRepo,
				Limit:    listLimit,
			})
			if err != nil {
				return err
			}
			if strings.EqualFold(listFormat, "table") {
				tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
				fmt.Fprintln(tw, "SEVERITY\tSTATUS\tSCANNER\tCATEGORY\tRULE / CVE\tREPO\tSERVICE\tRUNTIME")
				for _, f := range findings {
					rt := "-"
					if f.RuntimeExposed {
						rt = "LIVE"
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
						f.Severity, f.Status, f.Scanner, f.Category, f.RuleID, f.Repo, f.Service, rt)
				}
				return tw.Flush()
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"findings": findings})
		},
	}
	listCmd.Flags().StringVar(&listStatus, "status", "open", "Filter status: open|triaging|resolved|accepted_risk|false_positive|all")
	listCmd.Flags().StringVar(&listSeverity, "severity", "all", "Filter severity: critical|high|medium|low|all")
	listCmd.Flags().StringVar(&listScanner, "scanner", "all", "Filter scanner: trivy|semgrep|gitleaks|sarif|all")
	listCmd.Flags().StringVar(&listRepo, "repo", "", "Filter repository slug")
	listCmd.Flags().IntVar(&listLimit, "limit", 100, "Max findings to return")
	listCmd.Flags().StringVar(&listFormat, "format", "json", "Output format: json|table")

	scanCmd.AddCommand(uploadCmd, listCmd)
	return scanCmd
}

func autoPopulateCIMetadata(m model.ScanIngestMetadata) model.ScanIngestMetadata {
	if m.Repo == "" {
		m.Repo = firstEnv("SIEMBOX_REPO", "GITHUB_REPOSITORY", "CI_PROJECT_PATH")
	}
	if m.Branch == "" {
		m.Branch = firstEnv("SIEMBOX_BRANCH", "GITHUB_HEAD_REF", "GITHUB_REF_NAME", "CI_COMMIT_REF_NAME", "CI_COMMIT_BRANCH")
	}
	if m.CommitSHA == "" {
		m.CommitSHA = firstEnv("SIEMBOX_COMMIT", "GITHUB_SHA", "CI_COMMIT_SHA")
	}
	if m.PipelineID == "" {
		m.PipelineID = firstEnv("SIEMBOX_PIPELINE_ID", "GITHUB_RUN_ID", "CI_PIPELINE_ID")
	}
	if m.Service == "" {
		m.Service = firstEnv("SIEMBOX_SERVICE", "OTEL_SERVICE_NAME")
	}
	if m.Environment == "" {
		m.Environment = firstEnv("SIEMBOX_ENV", "CI_ENVIRONMENT_NAME")
	}
	return m
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func validateFailOnThreshold(failOn string) error {
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "", "none", "off", "false", "critical", "high", "medium", "low", "any":
		return nil
	default:
		return fmt.Errorf("invalid --fail-on value %q (expected critical, high, medium, low, or none)", failOn)
	}
}

func exceedsFailOnThreshold(failOn string, res *sdk.ScanUploadResponse) bool {
	if res == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "", "none", "off", "false":
		return false
	case "critical":
		return res.CriticalCount > 0 || res.SecretCount > 0
	case "high":
		return res.CriticalCount > 0 || res.HighCount > 0 || res.SecretCount > 0
	case "medium":
		return res.CriticalCount > 0 || res.HighCount > 0 || res.MediumCount > 0 || res.SecretCount > 0
	case "low", "any":
		return (res.CriticalCount + res.HighCount + res.MediumCount + res.LowCount + res.SecretCount) > 0
	default:
		return false
	}
}

func wrapWithLocalSnippets(meta model.ScanIngestMetadata, raw []byte, baseDir string) ([]byte, error) {
	parsed, err := scans.Parse(meta, raw, time.Now().UTC())
	if err != nil || parsed == nil {
		return nil, err
	}
	snippets := make(map[string]scans.SnippetAttachment)
	fileLinesCache := make(map[string][]string)

	for _, f := range parsed.Findings {
		if f.CodeSnippet != "" || f.FilePath == "" || f.StartLine <= 0 {
			continue
		}
		lines, ok := fileLinesCache[f.FilePath]
		if !ok {
			loaded := readLocalSourceLines(f.FilePath, baseDir)
			fileLinesCache[f.FilePath] = loaded
			lines = loaded
		}
		if len(lines) == 0 {
			continue
		}
		start := f.StartLine - 3
		if start < 1 {
			start = 1
		}
		end := f.StartLine + 3
		if end > len(lines) {
			end = len(lines)
		}
		if start > len(lines) {
			continue
		}
		rawExcerpt := strings.Join(lines[start-1:end], "\n")
		redacted := scans.RedactCodeSnippet(rawExcerpt, 1024)
		if redacted == "" {
			continue
		}
		att := scans.SnippetAttachment{
			CodeSnippet:      redacted,
			SnippetStartLine: start,
		}
		if f.Fingerprint != "" {
			snippets[f.Fingerprint] = att
		}
		locKey := strings.TrimPrefix(strings.ReplaceAll(f.FilePath, "\\", "/"), "./") + ":" + strconv.Itoa(f.StartLine)
		snippets[locKey] = att
	}

	if len(snippets) == 0 {
		return nil, nil
	}

	trimmed := bytes.TrimSpace(raw)
	var reportVal any
	if json.Valid(trimmed) {
		reportVal = json.RawMessage(trimmed)
	} else {
		reportVal = string(trimmed)
	}

	env := map[string]any{
		"report":   reportVal,
		"snippets": snippets,
	}
	return json.Marshal(env)
}

func readLocalSourceLines(relPath, baseDir string) []string {
	rawPath := strings.TrimSpace(relPath)
	if rawPath == "" {
		return nil
	}
	normSlash := strings.ReplaceAll(rawPath, "\\", "/")
	// Reject absolute paths and parent traversal segments from untrusted scanner reports.
	if filepath.IsAbs(rawPath) || strings.HasPrefix(normSlash, "/") || strings.Contains(normSlash, "..") {
		return nil
	}
	cleanRel := filepath.Clean(filepath.FromSlash(strings.TrimPrefix(normSlash, "./")))
	if cleanRel == "." || cleanRel == "" || filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, "..") {
		return nil
	}

	var roots []string
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		roots = append(roots, cwd)
	}
	if baseDir != "" && baseDir != "." {
		if absBase, err := filepath.Abs(baseDir); err == nil {
			roots = append(roots, absBase)
		}
	}

	for _, root := range roots {
		absRoot, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		realRoot, err := filepath.EvalSymlinks(absRoot)
		if err != nil {
			realRoot = absRoot
		}
		cand := filepath.Join(realRoot, cleanRel)
		realCand, err := filepath.EvalSymlinks(cand)
		if err != nil {
			continue
		}
		relCheck, err := filepath.Rel(realRoot, realCand)
		if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
			continue
		}
		info, err := os.Stat(realCand)
		if err != nil || info.IsDir() || info.Size() > 2<<20 {
			continue
		}
		b, err := os.ReadFile(realCand)
		if err != nil {
			continue
		}
		text := strings.ReplaceAll(string(b), "\r\n", "\n")
		return strings.Split(text, "\n")
	}
	return nil
}
