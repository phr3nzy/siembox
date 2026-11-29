# Siembox

Single-binary Go (`CGO_ENABLED=0`) unified observability + SIEM engine combining OTLP logs, distributed traces, metrics with trace exemplars, SiQL queries, live WebSocket tail, Sigma + stateful cross-signal correlation rules, MITRE ATT&CK coverage, entity risk scoring, case management, and an embedded React operator console.

## Quickstart

Build `siemboxd` and `siembox`:

```bash
make build
```

Run with a single-org workspace and live read-only demo workspace:

```bash
./bin/siemboxd --data-dir ./data --single-org --demo-workspace
```

- Operator Console SPA: `http://127.0.0.1:8080/`
- OTLP HTTP Ingest: `http://127.0.0.1:8080/v1/{logs,traces,metrics}`
- OTLP gRPC Ingest: `127.0.0.1:4317`
- NDJSON / AWS WAFv2 / CloudTrail / Cloudflare Logpush: `http://127.0.0.1:8080/api/v1/ingest/ndjson`
- CI Security Scans (SARIF 2.1.0, Trivy, Semgrep, Gitleaks): `http://127.0.0.1:8080/api/v1/ingest/scan`
- Syslog / CEF: `http://127.0.0.1:8080/api/v1/ingest/syslog`

## CLI (`siembox`)

```bash
# Query logs or CI security findings via SiQL
./bin/siembox --token "$SIEMBOX_TOKEN" query 'logs | where severity == "ERROR" | limit 20' --format table
./bin/siembox --token "$SIEMBOX_TOKEN" query 'findings | where status == "open" and severity == "critical"' --format table

# Upload CI scan reports (auto-detects format & GitHub Actions / GitLab CI provenance)
./bin/siembox --token "$SIEMBOX_TOKEN" scan upload --service checkout-api --fail-on critical trivy.json semgrep.json gitleaks.json
./bin/siembox --token "$SIEMBOX_TOKEN" scan list --status open --format table

# Live WebSocket tail with SiQL filter
./bin/siembox --token "$SIEMBOX_TOKEN" tail --signal logs --filter 'severity == "ERROR"'

# Lint and replay Sigma / correlation rules offline
./bin/siembox rules lint rules/builtin/07_http500_sqli_to_shell_egress_sequence.yml
./bin/siembox rules replay --rule rules/builtin/01_ssh_bruteforce_threshold.yml --events events.json

# Provision organizations and scoped API keys
./bin/siembox orgs create acme --name "Acme Corp"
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

- **Durability & Hot Path:** CRC32C-framed segmented WAL (`internal/wal`) + byte-bounded multi-tenant `hotring` (`internal/hotring`) for <50ms tail and recent queries.
- **Columnar Storage:** Zstandard-compressed Apache Parquet segments with `.sbidx` Bloom + roaring-style row-group posting sidecars (`internal/storage`) and SQLite WAL control-plane metadata (`internal/store/meta`).
- **Query Engine:** `SiQL` (`internal/siql`) merges cold Parquet segments, hot ring records deduplicated by monotonic `seq`, and deduplicated CI security findings (`findings`), paired with real-time syntax highlighting and context-aware autocomplete in the console.
- **SIEM & Posture Engine:** 40 built-in rules (`rules/builtin/*.yml`) supporting stateless, threshold, cross-signal sequence, first-seen, and Welford z-score anomaly detection across web/API, cloud/IAM, container/supply-chain, database/Redis, and Linux runtime telemetry, plus SARIF/Trivy/Semgrep/Gitleaks reconciliation with live runtime exposure correlation.

## Deployment (Docker, Systemd, Cloudflare Free Tier)

- **Docker Compose (`siemboxd` + `cloudflared` sidecar):** `deploy/docker/docker-compose.yml`
- **Systemd unit:** `deploy/systemd/siemboxd.service`
- **Cloudflare Tunnel ingress (`c22fa7d0-890d-44bf-b490-9d907a296834`):** `deploy/cloudflare/tunnel-ingress.json` and `deploy/cloudflare/configure-tunnel.sh` (dry-run by default; pass `--apply` to push)
- **Marketing Static Assets (`siembox.com`):** `site/cloudflare.config.ts`

## License

Apache License 2.0 — see [LICENSE](LICENSE).
