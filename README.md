<p align="left">
  <img src="assets/siembox-logo.svg" alt="Siembox" width="44" height="44" />
</p>

# Siembox

**[Documentation](https://docs.siembox.com)** · **[Website](https://siembox.com)** · **[Live Demo](https://app.siembox.com)**

Single-binary Go (`CGO_ENABLED=0`) observability, security posture, streaming SIEM, and auditable AI-agent platform. Unifies OTLP logs, distributed traces, metrics with exemplars, 7-pillar security scans, tiered AWS S3 / Cloudflare R2 / K2 Streams storage, 40 built-in Sigma rules, native cloud/repo integrations, 5-role RBAC, an immutable SHA-256 audit log, and a native MCP server inside one ~26 MiB binary with an embedded React console.

## What's New in v2.0.0

- **Posture, Service & Threat Map & Asset Inspector**: Pan/pinch/`Ctrl+scroll`-zoom/fullscreen topology canvas, equal-height expandable dossiers with redacted offending source lines, runtime container image digest drift, 2-hop Toxic Combinations, and 7-pillar scan correlation (SARIF, Trivy, Semgrep, Gitleaks, Checkov, Nuclei, OWASP ZAP, Prowler, AWS Security Hub ASFF, Docker Scout).
- **Tiered Storage (Local, AWS S3, Cloudflare R2 & Cloudflare K2 Streams)**: CRC32C WAL + HotRing on local disk backed by Zstd Parquet + `.sbidx` Bloom sidecars on AWS S3 or Cloudflare R2 (`$0` egress) with a `256 KiB` aligned LRU Range Cache, zero-downtime `Local -> S3/R2` switchover, and native Cloudflare K2 Streams durable consumption and signal mirroring.
- **Native Integrations**: Connect GitHub, GitLab, AWS (zero-SDK SigV4), and Cloudflare (Zones/WAF/R2/K2) with live resource discovery and repo-to-service linking (`MappingKindRepo`).
- **Auditable AI-Agent Platform (MCP)**: Streamable HTTP (`POST /mcp`) + stdio bridge (`siembox mcp`) for Claude Code, Cursor, Codex, and Gemini, backed by strictly `/mcp`-confined `sbx_agt_` keys (`read`/`triage`/`ops_admin`), 13 tools, two-phase dry-run `confirm_token` cleanup, and a forever append-only SHA-256 hash-chained `audit_logs` table (`GET /api/v1/admin/audit/verify` + SiQL `audit`).
- **Enterprise Hardening**: 5-role RBAC (`owner`, `admin`, `operator`, `analyst`, `viewer`), AES-256-GCM secret vault (`SIEMBOX_ENCRYPTION_KEY` or auto-generated `0600` `<DataDir>/master.key`), First-Run Guided Setup Wizard, centered global Settings modal (`Ctrl+,`), and isolated Prometheus self-metrics (`--metrics-addr 127.0.0.1:9090`).

## Verified v2.0.0 Benchmarks (`v1.6.1 -> v2.0.0`)

Measured with `go test -bench` across all five hot paths:

| Subsystem | v1.6.1 | v2.0.0 | Speedup | Allocation Delta |
|---|---:|---:|---:|---:|
| Posture Fleet (`20 services`) | `11.15 ms` | `6.74 µs` | **1,654x** | `-99.9%` allocs |
| HotRing Trace Lookup | `2.22 ms` | `14.1 µs` | **158x** | `-99.1%` allocs |
| SIEM Rule Engine (benign hot path) | `6.83 ms` | `125 µs` | **55x** | `1 alloc` |
| SQLite Concurrent R/W Metadata | `108.6 µs` | `4.22 µs` | **26x** | `-99.4%` allocs |
| SiQL Aggregation (`50k` rows) | `96.9 ms` | `3.86 ms` | **25x** | `-99.2%` allocs |
| Token-Pruned Parquet Scan | `8.53 ms` | `813 µs` | **10.5x** | `-99.6%` allocs |
| End-to-End Coordinator Ingest | `2.33 ms` | `389 µs` | **6.0x** | `-65%` allocs |

## Quickstart

Build `siemboxd` and `siembox`:

```bash
make build
```

Run with a single-org workspace, isolated Prometheus listener, and live read-only demo workspace:

```bash
./bin/siemboxd \
  --data-dir ./data \
  --listen-addr 127.0.0.1:8080 \
  --grpc-addr 127.0.0.1:4317 \
  --metrics-addr 127.0.0.1:9090 \
  --single-org \
  --demo-workspace
```

- Operator Console SPA: `http://127.0.0.1:8080/`
- OTLP HTTP Ingest: `http://127.0.0.1:8080/v1/{logs,traces,metrics}`
- OTLP gRPC Ingest: `127.0.0.1:4317`
- NDJSON / AWS WAFv2 / CloudTrail / Cloudflare Logpush: `http://127.0.0.1:8080/api/v1/ingest/ndjson`
- CI Security Scans (SARIF 2.1.0, Trivy, Semgrep, Gitleaks, Checkov, Nuclei, ZAP, Prowler, ASFF): `http://127.0.0.1:8080/api/v1/ingest/scan`
- Syslog / CEF: `http://127.0.0.1:8080/api/v1/ingest/syslog`
- MCP Streamable HTTP Server: `http://127.0.0.1:8080/mcp`
- Prometheus Self-Metrics: `http://127.0.0.1:9090/metrics`

## CLI (`siembox`)

```bash
# Query logs, security findings, or immutable audit logs via SiQL
./bin/siembox --token "$SIEMBOX_TOKEN" query 'logs | where severity == "ERROR" | limit 20' --format table
./bin/siembox --token "$SIEMBOX_TOKEN" query 'findings | where status == "open" and severity == "critical"' --format table
./bin/siembox --token "$SIEMBOX_TOKEN" query 'audit | where actor_type == "agent" | sort by seq desc | limit 20' --format table

# Upload CI scan reports with redacted ±3-line source excerpts
./bin/siembox --token "$SIEMBOX_TOKEN" scan upload --service checkout-api --attach-source --fail-on critical trivy.json semgrep.json gitleaks.json
./bin/siembox --token "$SIEMBOX_TOKEN" scan list --status open --format table

# Run MCP stdio bridge for Claude Code, Cursor, Codex, or Gemini
./bin/siembox mcp --url https://app.siembox.com --token "$SIEMBOX_AGENT_KEY"

# Live WebSocket tail with SiQL filter
./bin/siembox --token "$SIEMBOX_TOKEN" tail --signal logs --filter 'severity == "ERROR"'

# Lint and replay Sigma / correlation rules offline
./bin/siembox rules lint rules/builtin/07_http500_sqli_to_shell_egress_sequence.yml
./bin/siembox rules replay --rule rules/builtin/01_ssh_bruteforce_threshold.yml --events events.json

# Provision organizations, RBAC users, and scoped API keys
./bin/siembox orgs create acme --name "Acme Corp"
./bin/siembox users create --tenant acme --email sre@acme-shop.com --password "$OWNER_PASSWORD" --role owner
./bin/siembox tokens create --tenant acme --name collector --scope ingest

# Benchmark OTLP ingest throughput
./bin/siembox --token "$SIEMBOX_TOKEN" bench --workers 4 --batches 40 --batch-size 250
```

## Go SDK (`pkg/sdk`)

```go
cli := sdk.New("https://ingest.siembox.com", os.Getenv("SIEMBOX_INGEST_KEY"), sdk.WithGzip(true))
err := cli.SendLogs(ctx, []model.LogRecord{{
    Timestamp: time.Now().UnixNano(),
    Severity:  "INFO",
    Service:   "checkout-api",
    Body:      "order processed",
}})
res, err := cli.Query(ctx, `logs | where service == "checkout-api" | limit 50`)
```

## Architecture

- **Durability & Hot Path:** CRC32C-framed segmented WAL (`internal/wal`) + byte-bounded multi-tenant `hotring` (`internal/hotring`) with secondary `traceID -> slots` index for `<50ms` tail and trace lookups.
- **Tiered Columnar Storage:** Zstd-compressed Apache Parquet segments with `.sbidx` XXH3 Bloom + row-group posting sidecars on local disk, AWS S3, or Cloudflare R2 wrapped in a `256 KiB` aligned LRU Range Cache (`internal/storage`), plus optional Cloudflare K2 Streams ingestion/mirroring (`internal/ingest/k2.go`) and split RO/RW SQLite WAL metadata (`internal/store/meta`).
- **Query Engine:** `SiQL` (`internal/siql`) merges parallel cold Parquet scans, HotRing records deduplicated by monotonic `seq`, CI security findings (`findings`), Attack Stories (`stories`), and authorization-gated audit records (`audit`).
- **SIEM, Posture & MCP:** 40 built-in rules (`rules/builtin/*.yml`) with compile-time literal prefilters, stateful cross-signal sequences, behavioral baselines, 7-pillar scan reconciliation, and native JSON-RPC 2.0 MCP tooling (`internal/mcp`).

## Documentation & Deployment

Read the full 8-guide engineering manual at **[docs.siembox.com](https://docs.siembox.com)**:

- **Docker Compose (`siemboxd` + `cloudflared` sidecar):** `deploy/docker/docker-compose.yml`
- **Systemd unit:** `deploy/systemd/siemboxd.service`
- **Cloudflare Tunnel ingress (`<YOUR_TUNNEL_ID>`):** `deploy/cloudflare/tunnel-ingress.json` and `deploy/cloudflare/configure-tunnel.sh`
- **Marketing Site (`siembox.com`):** `site/wrangler.jsonc`
- **Documentation Site (`docs.siembox.com`):** `docs-site/wrangler.jsonc`

## License

Apache License 2.0 — see [LICENSE](LICENSE).
