package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanCLIUploadMultiFileStdinFailOnAndList(t *testing.T) {
	var receivedHeaders []http.Header
	var receivedQueries []string
	var receivedBodies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/ingest/scan":
			receivedHeaders = append(receivedHeaders, r.Header.Clone())
			receivedQueries = append(receivedQueries, r.URL.RawQuery)
			var reader io.Reader = r.Body
			if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
				gr, err := gzip.NewReader(r.Body)
				if err != nil {
					t.Fatalf("gzip reader: %v", err)
				}
				defer gr.Close()
				reader = gr
			}
			raw, err := io.ReadAll(reader)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			receivedBodies = append(receivedBodies, string(raw))

			crit := 0
			if bytes.Contains(raw, []byte("CVE-2025-29927")) {
				crit = 1
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accepted":          1,
				"new_findings":      1,
				"resolved_findings": 0,
				"critical_count":    crit,
				"high_count":        0,
				"medium_count":      0,
				"low_count":         0,
				"secret_count":      0,
				"gate_failed":       crit > 0,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/scans/findings":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"findings": []map[string]any{
					{
						"id":              "fnd-1",
						"severity":        "critical",
						"status":          "open",
						"scanner":         "trivy",
						"category":        "sca",
						"rule_id":         "CVE-2025-29927",
						"repo":            "acme/commerce-mono",
						"service":         "checkout-api",
						"runtime_exposed": true,
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("SIEMBOX_REPO", "")
	t.Setenv("SIEMBOX_BRANCH", "")
	t.Setenv("SIEMBOX_COMMIT", "")
	t.Setenv("SIEMBOX_PIPELINE_ID", "")
	t.Setenv("GITHUB_REPOSITORY", "")
	t.Setenv("GITHUB_HEAD_REF", "")
	t.Setenv("GITHUB_REF_NAME", "")
	t.Setenv("GITHUB_SHA", "")
	t.Setenv("GITHUB_RUN_ID", "")
	t.Setenv("CI_PROJECT_PATH", "acme/commerce-mono")
	t.Setenv("CI_COMMIT_REF_NAME", "main")
	t.Setenv("CI_COMMIT_SHA", "deadbeef99")
	t.Setenv("CI_PIPELINE_ID", "4242")
	t.Setenv("SIEMBOX_TOKEN", "")
	t.Setenv("SIEMBOX_API_KEY", "sbx_ing_test_token")

	tmpDir := t.TempDir()
	trivyPath := filepath.Join(tmpDir, "trivy.json")
	semgrepPath := filepath.Join(tmpDir, "semgrep.json")
	if err := os.WriteFile(trivyPath, []byte(`{"SchemaVersion":2,"Results":[{"Target":"pnpm-lock.yaml","Vulnerabilities":[{"VulnerabilityID":"CVE-2025-29927","PkgName":"next","Severity":"CRITICAL"}]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(semgrepPath, []byte(`{"version":"1.104.0","results":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Multi-file upload with --fail-on=critical breaches gate on CVE-2025-29927
	var outBuf bytes.Buffer
	root := newRootCmd()
	root.SetOut(&outBuf)
	root.SetErr(&outBuf)
	root.SetArgs([]string{
		"--endpoint", srv.URL,
		"scan", "upload",
		"--service", "checkout-api",
		"--fail-on", "critical",
		trivyPath, semgrepPath,
	})
	err := root.Execute()
	if err == nil || !strings.Contains(err.Error(), "scan gate failed") {
		t.Fatalf("expected --fail-on=critical error, got: %v", err)
	}
	if len(receivedHeaders) != 2 {
		t.Fatalf("expected 2 uploaded reports, got %d", len(receivedHeaders))
	}
	if !strings.Contains(receivedQueries[0], "repo=acme%2Fcommerce-mono") || !strings.Contains(receivedQueries[0], "commit=deadbeef99") {
		t.Fatalf("expected auto-detected GitLab CI query params, got %q", receivedQueries[0])
	}
	if got := receivedHeaders[0].Get("Authorization"); got != "Bearer sbx_ing_test_token" {
		t.Fatalf("expected SIEMBOX_API_KEY bearer auth, got %q", got)
	}
	if strings.Contains(receivedQueries[1], "target=") {
		t.Fatalf("expected target not to be overwritten by filename on multi-file upload, got %q", receivedQueries[1])
	}

	// 2. Stdin upload via '-' with --fail-on=none succeeds
	outBuf.Reset()
	rootStdin := newRootCmd()
	rootStdin.SetIn(strings.NewReader(`[]`))
	rootStdin.SetOut(&outBuf)
	rootStdin.SetArgs([]string{"--url", srv.URL, "scan", "push", "-"})
	if err := rootStdin.Execute(); err != nil {
		t.Fatalf("stdin scan push failed: %v", err)
	}

	// 3. Invalid --fail-on threshold fails fast
	rootBad := newRootCmd()
	rootBad.SetOut(&outBuf)
	rootBad.SetErr(&outBuf)
	rootBad.SetArgs([]string{"--url", srv.URL, "scan", "upload", "--fail-on", "typo", semgrepPath})
	if err := rootBad.Execute(); err == nil || !strings.Contains(err.Error(), "invalid --fail-on") {
		t.Fatalf("expected invalid --fail-on error, got %v", err)
	}

	// 4. `siembox scan list --format table` renders runtime LIVE column
	outBuf.Reset()
	rootList := newRootCmd()
	rootList.SetOut(&outBuf)
	rootList.SetArgs([]string{"--url", srv.URL, "scan", "list", "--format", "table"})
	if err := rootList.Execute(); err != nil {
		t.Fatalf("scan list failed: %v", err)
	}
	if !strings.Contains(outBuf.String(), "CVE-2025-29927") || !strings.Contains(outBuf.String(), "LIVE") {
		t.Fatalf("unexpected scan list table output:\n%s", outBuf.String())
	}
}

func TestCLIScanUploadAttachSourceRedactsAndSendsSnippets(t *testing.T) {
	var receivedBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reader io.Reader = r.Body
		if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
			gr, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Fatalf("gzip reader: %v", err)
			}
			defer gr.Close()
			reader = gr
		}
		var err error
		receivedBody, err = io.ReadAll(reader)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ingested_findings": 1,
			"new_findings":      1,
			"critical_count":    1,
			"gate_failed":       true,
		})
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	srcRel := filepath.Join("apps", "checkout-api", "src", "orders.ts")
	srcAbs := filepath.Join(tmpDir, srcRel)
	if err := os.MkdirAll(filepath.Dir(srcAbs), 0o755); err != nil {
		t.Fatal(err)
	}
	rawSecret := "sk_" + "live_" + "99887766554433221100AABBCCDD"
	srcContent := strings.Join([]string{
		"export async function listOrders(req: Request) {",
		"  const tenant = req.headers['x-tenant'];",
		`  const stripeKey = "` + rawSecret + `";`,
		"  const id = req.query.id;",
		"  const rows = await db.raw(`SELECT * FROM orders WHERE id = ${id}`);",
		"  return { rows, tenant, ok: Boolean(stripeKey) };",
		"}",
	}, "\n")
	if err := os.WriteFile(srcAbs, []byte(srcContent), 0o600); err != nil {
		t.Fatal(err)
	}

	semgrepPath := filepath.Join(tmpDir, "semgrep.json")
	semgrepJSON := `{
		"version": "1.104.0",
		"results": [{
			"check_id": "ts.security.raw-sql",
			"path": "apps/checkout-api/src/orders.ts",
			"start": {"line": 5},
			"end": {"line": 5},
			"extra": {
				"message": "Raw SQL query",
				"severity": "ERROR",
				"lines": "requires login",
				"fingerprint": "requires login",
				"metadata": {"impact": "HIGH", "likelihood": "HIGH"}
			}
		}]
	}`
	if err := os.WriteFile(semgrepPath, []byte(semgrepJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var outBuf bytes.Buffer
	root := newRootCmd()
	root.SetOut(&outBuf)
	root.SetErr(&outBuf)
	root.SetArgs([]string{
		"--url", srv.URL,
		"scan", "upload",
		"--repo", "acme/commerce-mono",
		"--branch", "main",
		"--attach-source",
		semgrepPath,
	})
	if err := root.Execute(); err != nil {
		t.Fatalf("scan upload --attach-source failed: %v\n%s", err, outBuf.String())
	}

	bodyStr := string(receivedBody)
	if !strings.Contains(bodyStr, `"snippets"`) || !strings.Contains(bodyStr, "SELECT * FROM orders") {
		t.Fatalf("expected attached source snippet in upload envelope, got:\n%s", bodyStr)
	}
	if strings.Contains(bodyStr, rawSecret) {
		t.Fatalf("SECURITY BUG: raw secret leaked in --attach-source upload envelope:\n%s", bodyStr)
	}
}

func TestCLIScanUploadAttachSourceRejectsPathTraversal(t *testing.T) {
	outsideDir := t.TempDir()
	outsideSecretFile := filepath.Join(outsideDir, "outside.txt")
	const outsideMarker = "SENSITIVE_OUTSIDE_WORKSPACE_CONTENT_9911"
	if err := os.WriteFile(outsideSecretFile, []byte("line1\n"+outsideMarker+"\nline3\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	workDir := filepath.Join(outsideDir, "repo")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if lines := readLocalSourceLines("../outside.txt", workDir); len(lines) != 0 {
		t.Fatalf("SECURITY BUG: readLocalSourceLines read parent traversal path: %v", lines)
	}
	if lines := readLocalSourceLines(outsideSecretFile, workDir); len(lines) != 0 {
		t.Fatalf("SECURITY BUG: readLocalSourceLines read absolute path outside workspace: %v", lines)
	}
}
