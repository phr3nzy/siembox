package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/coder/websocket"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siem"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
	"github.com/phr3nzy/siembox/pkg/sdk"
	"github.com/spf13/cobra"
)

var version = "v2.0.0"

type cliOpts struct {
	url     string
	token   string
	dataDir string
}

func main() {
	root := newRootCmd()
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	defaultURL := envOrDefault("SIEMBOX_URL", envOrDefault("SIEMBOX_ENDPOINT", "http://127.0.0.1:8080"))
	defaultToken := envOrDefault("SIEMBOX_TOKEN", os.Getenv("SIEMBOX_API_KEY"))
	opts := &cliOpts{
		url:     defaultURL,
		token:   defaultToken,
		dataDir: envOrDefault("SIEMBOX_DATA_DIR", "./data"),
	}

	root := &cobra.Command{
		Use:     "siembox",
		Version: version,
		Short:   "Siembox operator CLI for SiQL queries, live tail, CI scans, SIEM rules, orgs, and benchmarking",
	}
	root.PersistentFlags().StringVar(&opts.url, "url", opts.url, "Siembox HTTP base URL (env: SIEMBOX_URL)")
	root.PersistentFlags().StringVar(&opts.url, "endpoint", opts.url, "Alias for --url")
	_ = root.PersistentFlags().MarkHidden("endpoint")
	root.PersistentFlags().StringVar(&opts.token, "token", opts.token, "Siembox Bearer API key or session token (env: SIEMBOX_TOKEN / SIEMBOX_API_KEY)")
	root.PersistentFlags().StringVar(&opts.dataDir, "data-dir", opts.dataDir, "Local data directory for offline admin commands")

	root.AddCommand(
		newQueryCmd(opts),
		newTailCmd(opts),
		newRulesCmd(),
		newScanCmd(opts),
		newOrgsCmd(opts),
		newUsersCmd(opts),
		newTokensCmd(opts),
		newMCPCmd(opts),
		newBenchCmd(opts),
	)
	return root
}

func newQueryCmd(opts *cliOpts) *cobra.Command {
	var (
		limit  int
		format string
	)
	cmd := &cobra.Command{
		Use:   "query <siql>",
		Short: "Execute a SiQL query against Siembox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cli := sdk.New(opts.url, opts.token)
			res, err := cli.Query(cmd.Context(), args[0], sdk.WithLimit(limit))
			if err != nil {
				return err
			}
			if strings.EqualFold(format, "table") {
				return printQueryTable(os.Stdout, res)
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 100, "Max rows to return")
	cmd.Flags().StringVar(&format, "format", "json", "Output format: json|table")
	return cmd
}

func newTailCmd(opts *cliOpts) *cobra.Command {
	var (
		sig    string
		filter string
	)
	cmd := &cobra.Command{
		Use:   "tail",
		Short: "Stream live telemetry frames over WebSocket",
		RunE: func(cmd *cobra.Command, _ []string) error {
			base, err := url.Parse(strings.TrimRight(opts.url, "/"))
			if err != nil {
				return err
			}
			switch base.Scheme {
			case "https":
				base.Scheme = "wss"
			default:
				base.Scheme = "ws"
			}
			base.Path = strings.TrimRight(base.Path, "/") + "/api/v1/tail"
			q := base.Query()
			q.Set("signal", sig)
			if strings.TrimSpace(filter) != "" {
				q.Set("filter", filter)
			}
			if opts.token != "" {
				q.Set("token", opts.token)
			}
			base.RawQuery = q.Encode()

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			conn, _, err := websocket.Dial(ctx, base.String(), nil)
			if err != nil {
				return err
			}
			defer conn.Close(websocket.StatusNormalClosure, "")

			for {
				_, msg, err := conn.Read(ctx)
				if err != nil {
					if errors.Is(err, context.Canceled) || websocket.CloseStatus(err) == websocket.StatusNormalClosure {
						return nil
					}
					return err
				}
				fmt.Println(string(msg))
			}
		},
	}
	cmd.Flags().StringVar(&sig, "signal", "logs", "Signal stream: logs|spans|metrics|signals|findings")
	cmd.Flags().StringVar(&filter, "filter", "", "Optional SiQL filter expression")
	return cmd
}

func newRulesCmd() *cobra.Command {
	rulesCmd := &cobra.Command{
		Use:   "rules",
		Short: "Lint and replay Sigma + correlation SIEM rules",
	}

	lintCmd := &cobra.Command{
		Use:   "lint <file.yml>",
		Short: "Validate and compile a SIEM rule YAML file",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			raw, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			compiled, err := siem.CompileRule(raw)
			if err != nil {
				return err
			}
			out := map[string]any{
				"valid":            true,
				"id":               compiled.ID,
				"title":            compiled.Title,
				"level":            compiled.Level,
				"type":             compiled.Correlation.Type,
				"mitre_tactics":    compiled.MITRETactics,
				"mitre_techniques": compiled.MITRETechniques,
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(out)
		},
	}

	var (
		rulePath   string
		eventsPath string
	)
	replayCmd := &cobra.Command{
		Use:   "replay",
		Short: "Replay a YAML rule against a JSON/NDJSON events fixture",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ruleBytes, err := os.ReadFile(rulePath)
			if err != nil {
				return err
			}
			evBytes, err := os.ReadFile(eventsPath)
			if err != nil {
				return err
			}
			logs, spans, err := parseReplayEvents(evBytes)
			if err != nil {
				return err
			}
			var eng *siem.Engine
			res, err := eng.Replay(cmd.Context(), ruleBytes, logs, spans)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(res); err != nil {
				return err
			}
			if !res.Valid {
				return errors.New("rule replay failed validation")
			}
			return nil
		},
	}
	replayCmd.Flags().StringVar(&rulePath, "rule", "", "Path to SIEM YAML rule")
	replayCmd.Flags().StringVar(&eventsPath, "events", "", "Path to JSON fixture ({logs,spans} or log array or NDJSON)")
	_ = replayCmd.MarkFlagRequired("rule")
	_ = replayCmd.MarkFlagRequired("events")

	rulesCmd.AddCommand(lintCmd, replayCmd)
	return rulesCmd
}

func newOrgsCmd(opts *cliOpts) *cobra.Command {
	orgsCmd := &cobra.Command{
		Use:   "orgs",
		Short: "Manage multi-tenant organizations",
	}

	var name string
	createCmd := &cobra.Command{
		Use:   "create <slug>",
		Short: "Create an isolated tenant organization",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			slug := strings.TrimSpace(args[0])
			if name == "" {
				name = slug
			}
			if opts.token != "" {
				respBody, err := doAPIRequest(cmd.Context(), http.MethodPost, opts.url+"/api/v1/admin/tenants", opts.token, map[string]string{
					"slug": slug,
					"name": name,
				})
				if err != nil {
					return err
				}
				fmt.Println(string(respBody))
				return nil
			}

			store, svc, err := openLocalTenantService(opts.dataDir)
			if err != nil {
				return err
			}
			defer store.Close()

			ten, err := svc.CreateTenant(cmd.Context(), slug, name)
			if err != nil {
				return err
			}
			adminKey, _, err := svc.CreateAPIKey(cmd.Context(), ten.ID, slug+"-admin", tenant.ScopeAdmin)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{
				"tenant":    ten,
				"admin_key": adminKey,
			})
		},
	}
	createCmd.Flags().StringVar(&name, "name", "", "Human-readable organization name")
	orgsCmd.AddCommand(createCmd)
	return orgsCmd
}

func newUsersCmd(opts *cliOpts) *cobra.Command {
	usersCmd := &cobra.Command{
		Use:   "users",
		Short: "Manage multi-user RBAC accounts",
	}

	var (
		tenantRef string
		email     string
		password  string
		role      string
	)
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "Create an RBAC user account (online via --token or offline via --data-dir)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			email = strings.ToLower(strings.TrimSpace(email))
			role = model.NormalizeRole(role)
			if email == "" || password == "" {
				return errors.New("--email and --password are required")
			}
			if !model.ValidRole(role) {
				return fmt.Errorf("invalid --role %q (expected owner, admin, operator, analyst, or viewer)", role)
			}

			if opts.token != "" {
				respBody, err := doAPIRequest(cmd.Context(), http.MethodPost, strings.TrimRight(opts.url, "/")+"/api/v1/admin/users", opts.token, map[string]string{
					"email":    email,
					"password": password,
					"role":     role,
				})
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(respBody))
				return nil
			}

			store, svc, err := openLocalTenantService(opts.dataDir)
			if err != nil {
				return err
			}
			defer store.Close()

			ten, err := store.GetTenantBySlug(cmd.Context(), tenantRef)
			if err != nil {
				ten, err = store.GetTenant(cmd.Context(), tenantRef)
				if err != nil {
					return fmt.Errorf("resolve tenant %q: %w", tenantRef, err)
				}
			}
			u, err := svc.CreateUser(cmd.Context(), ten.ID, email, password, role)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"user": u})
		},
	}
	createCmd.Flags().StringVar(&tenantRef, "tenant", "default", "Tenant slug or ID (offline mode)")
	createCmd.Flags().StringVar(&email, "email", "", "User email address")
	createCmd.Flags().StringVar(&password, "password", "", "User password")
	createCmd.Flags().StringVar(&role, "role", model.RoleOwner, "RBAC role: owner|admin|operator|analyst|viewer")
	_ = createCmd.MarkFlagRequired("email")
	_ = createCmd.MarkFlagRequired("password")

	usersCmd.AddCommand(createCmd)
	return usersCmd
}

func newTokensCmd(opts *cliOpts) *cobra.Command {
	tokensCmd := &cobra.Command{
		Use:   "tokens",
		Short: "Mint scoped API keys for ingest, query, or admin",
	}

	var (
		tenantRef string
		keyName   string
		scopeStr  string
	)
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "Create a scoped API key",
		RunE: func(cmd *cobra.Command, _ []string) error {
			scope := model.KeyScope(strings.ToLower(strings.TrimSpace(scopeStr)))
			if opts.token != "" {
				respBody, err := doAPIRequest(cmd.Context(), http.MethodPost, opts.url+"/api/v1/admin/keys", opts.token, map[string]any{
					"name":  keyName,
					"scope": scope,
				})
				if err != nil {
					return err
				}
				fmt.Println(string(respBody))
				return nil
			}

			store, svc, err := openLocalTenantService(opts.dataDir)
			if err != nil {
				return err
			}
			defer store.Close()

			ten, err := store.GetTenantBySlug(cmd.Context(), tenantRef)
			if err != nil {
				ten, err = store.GetTenant(cmd.Context(), tenantRef)
				if err != nil {
					return fmt.Errorf("resolve tenant %q: %w", tenantRef, err)
				}
			}
			plainKey, rec, err := svc.CreateAPIKey(cmd.Context(), ten.ID, keyName, scope)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{
				"plain_key": plainKey,
				"record":    rec,
			})
		},
	}
	createCmd.Flags().StringVar(&tenantRef, "tenant", "default", "Tenant slug or ID (offline mode)")
	createCmd.Flags().StringVar(&keyName, "name", "cli-token", "API key label")
	createCmd.Flags().StringVar(&scopeStr, "scope", "ingest", "Scope: ingest|query|admin")

	tokensCmd.AddCommand(createCmd)
	return tokensCmd
}

func newBenchCmd(opts *cliOpts) *cobra.Command {
	var (
		workers   int
		batches   int
		batchSize int
		useGzip   bool
	)
	cmd := &cobra.Command{
		Use:   "bench",
		Short: "Benchmark OTLP log ingestion throughput (EPS) and p95 latency",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if workers <= 0 {
				workers = 1
			}
			if batches <= 0 {
				batches = 10
			}
			if batchSize <= 0 {
				batchSize = 100
			}

			cli := sdk.New(opts.url, opts.token, sdk.WithGzip(useGzip))
			var (
				latMu     sync.Mutex
				latencies = make([]float64, 0, batches)
				totalEv   atomic.Int64
				nextBatch atomic.Int64
				firstErr  error
				errOnce   sync.Once
			)

			start := time.Now()
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func(workerID int) {
					defer wg.Done()
					for {
						idx := int(nextBatch.Add(1)) - 1
						if idx >= batches {
							return
						}
						rows := make([]model.LogRecord, batchSize)
						nowNS := time.Now().UTC().UnixNano()
						for j := 0; j < batchSize; j++ {
							rows[j] = model.LogRecord{
								Timestamp: nowNS + int64(j),
								Severity:  "INFO",
								Service:   "bench-svc",
								Host:      fmt.Sprintf("bench-%02d", workerID),
								Body:      fmt.Sprintf("benchmark event batch=%d item=%d", idx, j),
								Attrs:     map[string]string{"src_ip": "192.0.2.10"},
							}
						}
						bStart := time.Now()
						if err := cli.SendLogs(cmd.Context(), rows); err != nil {
							errOnce.Do(func() { firstErr = err })
							return
						}
						durMS := float64(time.Since(bStart).Microseconds()) / 1000.0
						latMu.Lock()
						latencies = append(latencies, durMS)
						latMu.Unlock()
						totalEv.Add(int64(batchSize))
					}
				}(w)
			}
			wg.Wait()
			if firstErr != nil {
				return firstErr
			}

			elapsed := time.Since(start)
			eps := float64(totalEv.Load()) / elapsed.Seconds()
			slices.Sort(latencies)
			p50 := percentileFloat(latencies, 0.50)
			p95 := percentileFloat(latencies, 0.95)

			summary := map[string]any{
				"events":     totalEv.Load(),
				"batches":    len(latencies),
				"elapsed_ms": float64(elapsed.Microseconds()) / 1000.0,
				"eps":        eps,
				"p50_ms":     p50,
				"p95_ms":     p95,
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(summary)
		},
	}
	cmd.Flags().IntVar(&workers, "workers", 4, "Concurrent ingest workers")
	cmd.Flags().IntVar(&batches, "batches", 40, "Total OTLP batches to send")
	cmd.Flags().IntVar(&batchSize, "batch-size", 250, "Events per OTLP batch")
	cmd.Flags().BoolVar(&useGzip, "gzip", true, "Compress OTLP requests with gzip")
	return cmd
}

func openLocalTenantService(dataDir string) (*meta.Store, *tenant.Service, error) {
	cfg := config.Default()
	cfg.DataDir = dataDir
	store, err := meta.Open(filepath.Join(dataDir, "meta.db"))
	if err != nil {
		return nil, nil, err
	}
	return store, tenant.NewService(store, cfg), nil
}

func doAPIRequest(ctx context.Context, method, fullURL, token string, body any) ([]byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func parseReplayEvents(raw []byte) ([]model.LogRecord, []model.SpanRecord, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, nil
	}
	if trimmed[0] == '[' {
		var logs []model.LogRecord
		if err := json.Unmarshal(trimmed, &logs); err != nil {
			return nil, nil, err
		}
		return logs, nil, nil
	}
	if trimmed[0] == '{' {
		var bundle struct {
			Logs  []model.LogRecord  `json:"logs"`
			Spans []model.SpanRecord `json:"spans"`
		}
		if err := json.Unmarshal(trimmed, &bundle); err == nil && (len(bundle.Logs) > 0 || len(bundle.Spans) > 0) {
			return bundle.Logs, bundle.Spans, nil
		}
	}
	// Fallback: NDJSON of log records
	lines := bytes.Split(trimmed, []byte("\n"))
	logs := make([]model.LogRecord, 0, len(lines))
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var rec model.LogRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, nil, err
		}
		logs = append(logs, rec)
	}
	return logs, nil, nil
}

func printQueryTable(w io.Writer, res *model.QueryResult) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if len(res.Columns) > 0 {
		fmt.Fprintln(tw, strings.Join(res.Columns, "\t"))
	}
	for _, row := range res.Rows {
		vals := make([]string, len(res.Columns))
		for i, col := range res.Columns {
			vals[i] = fmt.Sprint(row[col])
		}
		fmt.Fprintln(tw, strings.Join(vals, "\t"))
	}
	return tw.Flush()
}

func percentileFloat(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	pos := int(q * float64(len(sorted)-1))
	if pos < 0 {
		pos = 0
	}
	if pos >= len(sorted) {
		pos = len(sorted) - 1
	}
	return sorted[pos]
}

func envOrDefault(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}
