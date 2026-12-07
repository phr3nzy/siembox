<p align="left">
  <img src="assets/siembox-logo.svg" alt="Siembox" width="44" height="44" />
</p>

# Siembox

**[Documentation](https://docs.siembox.com)** · **[Website](https://siembox.com)** · **[Live Demo](https://app.siembox.com)**

Single-binary Go observability, security posture, streaming SIEM, and auditable AI-agent platform. Unifies OTLP logs, distributed traces, metrics with exemplars, Splunk HEC ingest, 26 security scan formats across 7 categories, tiered Local / AWS S3 / Cloudflare R2 storage, 40 built-in Sigma rules, native cloud/repo integrations, 5-role RBAC, an immutable SHA-256 audit log, and a native MCP server inside one ~30 MiB binary with an embedded React console and an optional Cloudflare Edge Worker (`app.siembox.com`).

## What's New in v3.x

- **Breaking Change — Cloudflare K2 Streams Removed**: Cold and durable pipelines now standardize on Local Disk (default), AWS S3, or Cloudflare R2. Removed `internal/ingest/k2.go`, `internal/engine/k2_supervisor.go`, 9 YAML keys (`k2_*`), 9 `SIEMBOX_K2_*` environment variables, and K2 API/MCP fields on `TenantSettings` and `SelectedResource` (existing SQLite `tenant_settings` databases with legacy `k2_*` columns still migrate and open cleanly).
- **Parquet V2 + CLP Shredding Storage**: Lossless CLP template/variable shredding with binary-packed IPv4, UUID, and hex encodings, promoted `attr.*`/`attr_ip.*` columns, L0/L1/L2 background compaction, `.sbidx` v3 sidecars, local Parquet handle caching, and remote footer-only range caching (`11.15x` to `46.78x` measured compression).
- **Ingest, WAL, HotRing & SiQL Speedups**: Zero-allocation `protowire` OTLP decoding (`83.6 µs` protobuf+zstd batch), 0-alloc coalesced WAL appends (`9.52 µs`, `0 B/op`), sharded typed `hotring` with zero-copy `Visit*` scanners (`10.9 µs` trace lookup), vectorized dictionary stats aggregation (`622 µs` WAF segment stats), and newest-first limit pruning (`640 µs` on 50k rows, `6.0x` faster than `v2.0.0`).
- **Code-Split Console SPA & Shared UI SDK**: `@siembox/ui` shared design tokens and `@ui-sdk/react` Top Layer primitives power the Vite 8 / Rolldown code-split console SPA (`web/`), Cloudflare Edge Worker (`edge-worker/`), marketing site (`site/`), and engineering docs (`docs-site/`).
- **Posture, Service Map, Integrations, MCP & Hardening**: 26 security scan formats across 7 categories (SARIF 2.1.0, CycloneDX, GitLab, OCSF, ASFF, Prowler, GCP SCC, Azure Defender, Trivy, Semgrep, Gitleaks, TruffleHog, Grype, OSV, Checkov, KICS, Kubescape, Nuclei, OWASP ZAP, Burp, Snyk, Wiz, SonarQube, Tenable, CrowdStrike, Generic) plus custom YAML mappers, Splunk HEC (`/services/collector/*`), GitHub/GitLab/AWS/Cloudflare discovery, `/mcp` Streamable HTTP & stdio tools with an append-only SHA-256 hash chain, 5-role RBAC, AES-256-GCM secret vault, and isolated Prometheus metrics.

## Verified v3.0.0 Benchmarks (`v1.6.1 -> v3.0.0`)

Measured with `go test -bench` (`Intel i7-14700K`, `linux/amd64`, `CGO_ENABLED=0`) on `3f1789e`:

| Subsystem | v1.6.1 | v3.0.0 | Speedup | Allocation Footprint |
|---|---:|---:|---:|---:|
| Posture Fleet (`20 services`) | `11.15 ms` | `7.79 µs` | **1,431x** | `79 allocs/op` |
| Memory Trace Lookup | `2.22 ms` | `10.9 µs` | **204x** | `108 allocs/op` |
| SiQL Aggregation (`50k` rows) | `96.9 ms` | `640 µs` | **151x** | `2,563 allocs/op` |
| SIEM Rule Engine (benign hot path) | `6.83 ms` | `97.3 µs` | **70x** | `1 alloc` (`24 B/op`) |
| SQLite Concurrent R/W Metadata | `108.6 µs` | `4.03 µs` | **27x** | `5 allocs/op` |
| Token-Pruned Parquet Scan (`4096` rows) | `8.53 ms` | `351 µs` | **24x** | `524 allocs/op` |
| End-to-End Coordinator Ingest | `2.33 ms` | `309 µs` | **7.5x** | `212 allocs/op` |

Additional measured hot paths: WAL append `9.52 µs` (`0 B/op`, `0 allocs/op`), HotRing push `16.7 µs` (`1 alloc/op`), OTLP HTTP Protobuf+Zstd `83.6 µs` (`541 allocs/op`), vectorized WAF segment stats `622 µs`, and 10k-row memory SiQL stats `607 µs`.

| Corpus (`BenchmarkCorpus`) | Compression Ratio | Raw -> Stored | Write Speed | Full Scan Speed |
|---|---:|---:|---:|---:|
| `waf_L0_4096` | **46.78x** | `8.06 MB` -> `172.3 KB` | `274.2 MB/s` | `1,744.7 MB/s` |
| `mixed_acme_L2_65536` | **41.16x** | `74.87 MB` -> `1.82 MB` | `101.5 MB/s` | `791.5 MB/s` |
| `cloudtrail_L0_4096` | **41.06x** | `4.39 MB` -> `106.8 KB` | `184.2 MB/s` | `1,156.8 MB/s` |
| `mixed_acme_L1_65536` | **40.18x** | `74.87 MB` -> `1.86 MB` | `134.6 MB/s` | `967.3 MB/s` |
| `hostmetrics_L0_4096` | **36.78x** | `1.16 MB` -> `31.4 KB` | `147.7 MB/s` | `784.1 MB/s` |
| `ecs_L0_4096` | **30.39x** | `2.12 MB` -> `69.8 KB` | `125.4 MB/s` | `712.4 MB/s` |
| `vpcflow_L0_4096` | **23.08x** | `1.73 MB` -> `75.0 KB` | `133.8 MB/s` | `599.9 MB/s` |
| `otlp_random_ids_L0_4096` | **12.78x** | `1.54 MB` -> `120.3 KB` | `109.2 MB/s` | `764.1 MB/s` |
| `spans_L0_4096` | **11.15x** | `1.85 MB` -> `165.7 KB` | `128.6 MB/s` | `981.1 MB/s` |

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
- Splunk HEC (JSON, raw, health): `http://127.0.0.1:8080/services/collector/{event,raw,health}`
- CI Security Scans (26 formats incl. SARIF 2.1.0, CycloneDX, Trivy, Semgrep, Gitleaks, Checkov, Nuclei, ZAP, Prowler, ASFF, OCSF): `http://127.0.0.1:8080/api/v1/ingest/scan`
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
- **Tiered Columnar Storage:** Parquet V2 segments with lossless CLP template/variable shredding, promoted `attr.*`/`attr_ip.*` columns, L0/L1/L2 compaction, and `.sbidx` v3 XXH3 Bloom + posting sidecars on local disk (default), AWS S3, or Cloudflare R2 wrapped in a `256 KiB` aligned LRU Range Cache (`internal/storage`) and split RO/RW SQLite WAL metadata (`internal/store/meta`).
- **Query Engine:** `SiQL` (`internal/siql`) merges parallel cold Parquet scans, HotRing records deduplicated by monotonic `seq`, CI security findings (`findings`), Attack Stories (`stories`), and authorization-gated audit records (`audit`).
- **SIEM, Posture & MCP:** 40 built-in rules (`rules/builtin/*.yml`) with compile-time literal prefilters, stateful cross-signal sequences, behavioral baselines, 26-format / 7-category scan reconciliation, and native JSON-RPC 2.0 MCP tooling (`internal/mcp`).

## Documentation & Deployment

Read the full 8-guide engineering manual at **[docs.siembox.com](https://docs.siembox.com)**:

- **Docker Compose (`siemboxd` + `cloudflared` sidecar):** `deploy/docker/docker-compose.yml`
- **Systemd unit:** `deploy/systemd/siemboxd.service`
- **Cloudflare Edge Worker (`app.siembox.com`, DO SQLite):** `edge-worker/wrangler.jsonc`
- **Cloudflare Tunnel ingress (`<YOUR_TUNNEL_ID>`):** `deploy/cloudflare/tunnel-ingress.json` and `deploy/cloudflare/configure-tunnel.sh`
- **Marketing Site (`siembox.com`):** `site/wrangler.jsonc`
- **Documentation Site (`docs.siembox.com`):** `docs-site/wrangler.jsonc`

## License

Apache License 2.0 — see [LICENSE](LICENSE).
