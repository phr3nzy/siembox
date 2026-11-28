# Siembox design specification

## Intent and why

Siembox is an open-source observability and security information and event management platform at `github.com/phr3nzy/siembox` and `siembox.com`. Teams currently face a bad choice between heavy multi-node clusters such as ClickHouse or OpenSearch and expensive hosted platforms such as Datadog. Siembox delivers logs, metrics, spans, distributed traces, and real-time stateful SIEM detections inside one static Go binary compiled with `CGO_ENABLED=0`.

The live `siembox.com` deployment runs at zero monthly infrastructure cost. Static marketing and documentation pages serve from Cloudflare Workers Static Assets on `siembox.com`, while `app.siembox.com` and `ingest.siembox.com` route through Cloudflare Tunnel `c22fa7d0-890d-44bf-b490-9d907a296834` to `siemboxd` running on the host machine.

## Goals, non-goals, and anti-goals

### Goals

1. Ship one static Go binary `siemboxd` that embeds the React operator console via `embed.FS` and requires zero external databases or runtime dependencies.
2. Ingest OpenTelemetry logs, traces, and metrics over OTLP HTTP in Protobuf and JSON formats, OTLP gRPC, RFC5424 and RFC3164 Syslog with CEF, and NDJSON.
3. Make newly ingested events searchable and visible on live WebSocket tail within 50 milliseconds, before columnar blocks flush to disk.
4. Store historical telemetry in Zstandard-compressed Apache Parquet segments with companion Bloom and token-posting index files, backed by a pluggable `BlobStore` interface with local filesystem support today and S3 or Cloudflare R2 compatibility without engine changes.
5. Evaluate streaming SIEM rules inline on the ingest path across both logs and trace spans, supporting Sigma rules, sliding-window thresholds, ordered multi-step temporal sequences, entity baseline anomalies, MITRE ATT&CK mapping, decaying entity risk scores, security signals, and investigation cases.
6. Isolate tenants across every API key, WAL record, hot ring partition, Parquet path, SQLite row, and query planner scope. Orgs and workspaces are provisioned by operators via CLI or admin API (no open public signup on the host), alongside two convenience flags: `--single-org` for zero-ceremony self-hosters and `--demo-workspace` for an anonymous read-only showcase workspace fed by an internal synthetic OTLP and multi-stage attack generator.
7. Include the static `siembox.com` marketing and documentation site inside `site/` in the same repository, plus verified `deploy/cloudflare/` configurations and rollout scripts, gating any live `siembox.com` DNS or Tunnel `c22fa7d0-890d-44bf-b490-9d907a296834` cutover behind explicit operator confirmation.

### Non-goals for v1

1. Distributed multi-node Raft consensus or cross-node query shuffling. One vertical node handles tens of thousands of events per second and scales cold storage through the `BlobStore` interface.
2. Full ANSI SQL joins across arbitrary user tables. Queries run through `SiQL`, a piped analytical query language purpose-built for logs, spans, metrics, and security hunting.
3. Built-in billing, Stripe checkout, or SAML enterprise identity providers. Tenant authentication uses scoped API keys and operator session tokens with Argon2id password hashing.

### Anti-goals

1. Depending on ClickHouse, Elasticsearch, Kafka, Redis, or CGo libraries such as `go-duckdb` that break `CGO_ENABLED=0` static builds or push idle memory above 100 MB.
2. Toy regex-only log alerting dressed up as a SIEM. Detections must compile into typed evaluators with stateful correlation, deduplication, suppression, replay testing, and analyst case workflows.
3. Unbounded memory growth under traffic spikes. Every channel, batch decoder, ring buffer, and window state map must enforce explicit byte and cardinality caps with deterministic backpressure.

## Constraints

- Language and toolchain: Go 1.26, module path `github.com/phr3nzy/siembox`, `CGO_ENABLED=0`, verified by `go vet`, `staticcheck`, `golangci-lint`, and `go test -race ./...`.
- Idle memory footprint: under 100 MB RSS with empty hot ring.
- Binary size: under 40 MB stripped Linux `amd64` binary including embedded UI assets.
- Cloudflare budget: strictly $0 per month on Cloudflare Free plan. `siembox.com` uses Workers Static Assets. `app.siembox.com` and `ingest.siembox.com` use the existing remotely managed Cloudflare Tunnel `siembox` (`c22fa7d0-890d-44bf-b490-9d907a296834`). No paid R2, Basin, Durable Objects, or Containers required.
- Repository layout: standard Go project layout at `/home/phr3nzy/go/src/github.com/phr3nzy/siembox` containing Go backend, `cmd/siembox` CLI, `web/` React operator app, `site/` static `siembox.com` site, and `deploy/` tunnel and container configs.

## Approaches considered

1. **Pure-Go single binary with embedded columnar engine and streaming SIEM, chosen.** `siemboxd` ingests OTLP and Syslog into a CRC-framed WAL and bounded hot memory ring, evaluates streaming SIEM detections inline, flushes Zstandard Parquet segments with companion `.sbidx` Bloom and roaring-posting indexes to `BlobStore`, stores control-plane and SIEM case state in pure-Go `modernc.org/sqlite`, and serves the embedded React UI through Cloudflare Tunnel. This keeps `CGO_ENABLED=0`, sub-second builds, low RAM, and zero external services, at the cost of implementing a focused `SiQL` planner and Parquet segment compactor in Go.
2. **Go ingest and SIEM plane with embedded CGo DuckDB.** Uses `go-duckdb` for ANSI SQL over Parquet. Rejected because `CGO_ENABLED=1` adds a large C++ runtime, bloats the binary past 120 MB, complicates cross-compilation, and spikes per-query memory.
3. **Go router and SIEM layer over ClickHouse or VictoriaLogs containers.** Gives prebuilt petabyte storage, rejected because multi-gigabyte idle RAM and multi-container operations defeat the lightweight single-binary goal.

## Architecture and decided design

### Repository structure

```text
github.com/phr3nzy/siembox/
  cmd/
    siemboxd/          # Single-binary server entrypoint
    siembox/           # Operator and CI CLI (query, tail, rules, replay, bench, tokens)
  internal/
    config/            # Env, flags, and YAML config loader with validation
    tenant/            # Org, workspace, Argon2id users, JWT/cookie sessions, scoped API keys, rate limiter
    model/             # Canonical LogRecord, SpanRecord, MetricPoint, SecuritySignal, Case types
    wal/               # Segmented CRC32C write-ahead log with replay and checkpoint truncation
    hotring/           # Per-tenant bounded ring buffer + WebSocket live-tail pub/sub with filter pushdown
    storage/           # BlobStore (local FS + S3/R2), Parquet segment writer/reader, .sbidx Bloom + postings, compactor
    traces/            # Trace waterfall assembly, RED metrics derivation from spans, service topology graph
    metrics/           # Time-series rollups (10s/1m/1h) and trace exemplar index
    siql/              # Lexer, recursive-descent parser, typed AST, segment-pruning planner, vectorized executor
    siem/              # Sigma YAML compiler, threshold/sequence/anomaly state engine, MITRE registry, entity risk, cases, webhooks
    api/               # Chi HTTP router, OTLP HTTP/gRPC servers, Syslog receiver, REST + WebSocket handlers, embed static server
  pkg/
    sdk/               # Lightweight Go client for sending events and running SiQL queries
  rules/
    builtin/           # Curated Sigma and cross-signal sequence rules mapped to MITRE ATT&CK
  web/                 # React + TypeScript + Vite operator app embedded into siemboxd (app.siembox.com)
  site/                # Static landing + docs site deployed to Cloudflare Workers Static Assets (siembox.com)
  deploy/
    cloudflare/        # Tunnel config, DNS setup script, Workers Static Assets config for site/
    systemd/           # Linux service unit
    docker/            # Scratch Dockerfile + docker-compose.yml (siemboxd + cloudflared)
  docs/
    superpowers/       # Design specs and implementation plans
```

### Data flow and hybrid hot-cold query unification

1. **Ingest:** Clients send OTLP Protobuf or JSON to `/v1/logs`, `/v1/traces`, `/v1/metrics` on `ingest.siembox.com` or `:4318`, OTLP gRPC on `:4317`, or Syslog/CEF/NDJSON. Middleware authenticates `Authorization: Bearer sbx_ing_<key>` in constant time, resolves `tenant_id`, enforces per-tenant bytes-per-second token buckets, and normalizes payloads into canonical `LogRecord`, `SpanRecord`, and `MetricPoint` batches.
2. **Durability and hot path:** Each batch appends to `internal/wal` (`crc32c` header, group-commit `fsync` every 25 ms or immediate on `?sync=1`), then publishes into `internal/hotring` and `internal/siem` concurrently.
3. **Live tail and zero-lag queries:** `hotring` holds up to 64 MB per tenant (configurable global cap, default 256 MB) in time-ordered chunks. WebSocket subscribers on `/api/v1/tail` receive matching events in under 10 ms. Every `SiQL` query merges matching rows from `hotring` (where `seq > last_flushed_seq`) with persisted Parquet segments, deduplicating by `(tenant_id, seq)` so freshly ingested events are immediately queryable with zero flush lag.
4. **Columnar flush and `.sbidx` sidecars:** When a tenant buffer reaches 32 MB or 10 seconds of age, the flusher writes an immutable Zstandard Parquet segment under `data/segments/<tenant_id>/<signal>/<yyyy-mm-dd>/<min_ts>_<max_ts>_<ulid>.parquet` via `BlobStore`, writes a companion `.sbidx` file containing min/max timestamps, XXH3 Bloom filters (`trace_id`, `span_id`, `service`, `host`, `user`, `src_ip`), and lowercase token-to-row-group bitmaps, registers the segment in SQLite, and advances the WAL checkpoint.
5. **Compaction and retention:** A background worker merges small L0 segments from the same tenant and hour into 128 MB sorted L1 segments sorted by `(service, timestamp)` and deletes segments older than the tenant retention policy (builder call: default 30 days logs/traces, 90 days metrics/signals).

### SiQL query engine

`SiQL` provides one consistent piped syntax across `logs`, `spans`, `metrics`, and `signals`:

```text
logs
| where ts >= now() - 1h and service == "payments" and severity in ("ERROR", "FATAL")
| search "connection refused" or "timeout"
| parse body "host=* peer=*"
| stats count() as errs, p95(duration_ms) as p95_ms, dc(peer) as peers by host, bin(ts, 1m)
| where errs > 10
| sort by errs desc
| limit 50
```

Supported pipeline stages for v1:
- Source selector: `logs`, `spans`, `metrics`, `signals`
- `where <expr>`: comparisons (`==`, `!=`, `<`, `<=`, `>`, `>=`), `in`, `contains`, `startswith`, `endswith`, `matches` (RE2 regex), `cidr(field, "10.0.0.0/8")`, boolean `and`/`or`/`not`.
- `search <terms>`: fast token lookup pushed down to `.sbidx` bitmaps before reading Parquet row groups.
- `parse <field> "<pattern>"` and `json <field>`: runtime field extraction over JSON attributes or unstructured messages.
- `stats <agg> [by <fields>, bin(ts, <dur>)]`: `count()`, `sum(f)`, `avg(f)`, `min(f)`, `max(f)`, `dc(f)` (distinct count), `p50(f)`, `p95(f)`, `p99(f)`, `rate(f)`.
- `sort by <field> [asc|desc]`, `limit <n>`, `fields <f1, f2, ...>`.

The planner prunes segments using SQLite `min_ts`/`max_ts` bounds, skips non-matching segments via `.sbidx` Bloom and token bitmaps, and projects only referenced Parquet columns.

### Bespoke SIEM detection, correlation, and case engine

1. **Rule formats:** Standard Sigma YAML (`title`, `id`, `level`, `status`, `logsource`, `detection`, `tags` with `attack.tXXXX` MITRE IDs) plus Siembox correlation blocks (`type: threshold | sequence | first_seen | anomaly`).
2. **Cross-signal correlation (Logs + Traces):** Rules can match across `logs` and `spans` in one ordered `sequence` rule joined by shared correlation keys such as `trace_id`, `host`, `user.name`, or `src_ip`. Example built-in rule: HTTP 500 span with DB error attribute followed within 2 minutes on the same `host` or `trace_id` by outbound connection or shell execution log.
3. **Bounded correlation state:** Sliding windows, distinct-value hyperloglog/sets, sequence state machines, and `first_seen` entity tables enforce hard LRU cardinality caps per rule (builder call: 50,000 active group keys per rule) and checkpoint periodically to SQLite so rule state survives `siemboxd` restarts.
4. **Signals, deduplication, and Entity Risk:** Firing a rule emits a `SecuritySignal` with fingerprinted deduplication key `(tenant_id, rule_id, group_key, suppression_bucket)`. Each signal increments the linked entity (`user`, `ip`, `host`, `service`) risk score using severity weights (`low=10`, `medium=25`, `high=50`, `critical=80`) with a 24-hour exponential half-life decay.
5. **Replay sandbox and built-in rule pack:** Operators can test draft rules in the UI or via `siembox rules replay` against historical segments or pasted JSON/OTLP fixtures without generating live alerts. Repository ships with 20 curated, unit-tested built-in rules covering auth brute-force, impossible travel/new IP, privilege escalation, suspicious child process, web exploit/SQLi/SSRF spans, secret access spikes, Cloudflare WAF/Logpush anomalies, and trace-to-log attack chains.
6. **Cases and alerting:** Analysts group signals, raw logs, and pinned trace waterfalls into `Cases` (`open`, `investigating`, `resolved`, `false_positive`) with immutable audit timeline entries, comments, IOC tags, and outbound signed webhook notifications (HMAC-SHA256). Outbound webhook delivery uses a DNS-pinning dialer that rejects loopback, RFC1918 private, link-local, and cloud metadata IP ranges unless `--allow-private-webhooks` is explicitly set for local testing (builder call). Every tenant also enforces a configurable storage byte quota on disk (builder call: default 10 GB per tenant) before accepting new segments.

### Operator UI (`web/`, `app.siembox.com`) and Public Site (`site/`, `siembox.com`)

- **`web/` (`app.siembox.com`):** Vite + React + TypeScript + Tailwind SPA compiled into `internal/api/ui/dist` and served by `siemboxd`. Views:
  1. **Overview Command Deck:** Ingest EPS/MBps, storage compression ratio, open signals by severity, MITRE ATT&CK mini-heatmap, top risky entities, and service error rates.
  2. **Unified Explorer & Live Tail:** `SiQL` editor with autocomplete, time-range picker, histogram bar brush, facet rail, JSON/table log inspector, and WebSocket live tail.
  3. **Traces & Service Map:** Trace search, span waterfall timeline with critical-path markers, correlated logs tab per trace, and directed service dependency graph with RED metrics.
  4. **Metrics Explorer:** Metric series browser, `SiQL` / rollup charts, and clickable trace exemplar dots on latency histograms.
  5. **SIEM Detections & MITRE Matrix:** Security Signals queue, full MITRE ATT&CK tactic/technique coverage matrix, Entity Risk profiles, Rule Editor with live Replay Sandbox, and Case Management board.
  6. **Settings & Onboarding:** Tenant/workspace switcher, scoped API key generator with copyable OpenTelemetry SDK / `curl` / Vector / FluentBit / Syslog snippets, retention & storage stats.
- **`site/` (`siembox.com`):** Static Vite/HTML/CSS landing page and documentation portal inside `site/` (architecture diagram, live interactive mock/screenshots, 1-command Docker/binary install, OTLP + Sigma + SiQL reference), configured with `cloudflare.config.ts` / static assets output for zero-cost Cloudflare Workers Static Assets deployment.

### Cloudflare Free Tier & Local Host Deployment

- `siembox.com` and `www.siembox.com`: Served by Cloudflare Workers Static Assets from `site/dist` (Free tier, unlimited static asset requests).
- `app.siembox.com` and `ingest.siembox.com`: Proxied `CNAME` records pointing to existing Cloudflare Tunnel `c22fa7d0-890d-44bf-b490-9d907a296834.cfargotunnel.com`, whose remote ingress configuration routes both hostnames to local `http://127.0.0.1:8080` (`siemboxd`).

## Left to the builder

- Exact binary encoding layout of `.sbidx` headers and roaring/bitset chunks, provided corruption is detected via CRC32C and queries fall back safely to Parquet scan if an index file is missing.
- Internal Go package decomposition inside `internal/siql` and `internal/siem` as long as public package interfaces stay small and race-free.
- Exact visual theme tokens in `web/` and `site/`, following a high-density dark operator palette with keyboard navigation (`Cmd+K`) and zero external font/CDN runtime dependencies so air-gapped self-hosters work offline.
