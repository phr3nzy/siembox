# Siembox `v2.0.0` Design Specification — Enterprise Observability, Posture & AI-Agent Platform

**Date:** 2026-11-30
**Target Version:** `v2.0.0` (4 stacked worktree milestones, independently CI-verified and merged to `main`)
**Baseline Commit:** `7026564` (`v1.6.1`)
**Repository:** `phr3nzy/siembox`

---

## 1. Intent & The Why

Siembox `v1.6.1` proved the core architectural moat: unifying logs, OTLP traces, metrics, streaming SIEM, 7-pillar security scans, and Code-to-Runtime attack stories inside a single Go binary. To move from an impressive personal prototype to an **enterprise-ready daily driver** an entire engineering org adopts in place of Datadog, Sentry, and legacy SIEMs — and to make it the premier observability & security plane for the **AI-agent era** — `v2.0.0` closes the decisive last 20%:

1. **Zero-Friction, SRE-Native UX**: Crisp industry naming (`Posture`, `Service & Threat Map`, `Asset Inspector`), fluid pan/zoom/fullscreen map canvas, equal-height expandable inspector cards, centered global Settings modal (`Ctrl+,`), first-run guided onboarding wizard, dedicated SVG brand identity everywhere, and 100% scrub of private work references.
2. **True Enterprise Cloud Storage & Magnitude Performance**: Full tiered storage engine (`Local WAL + HotRing` -> `AWS S3 / Cloudflare R2` with local LRU block cache + `Cloudflare K2 Streams` durable log ingest/streaming) paired with **measured order-of-magnitude (`5x–50x`)** speedups across cold storage scan, streaming SIEM evaluation, SiQL aggregation, Posture fleet builds, and SQLite concurrency.
3. **Enterprise Governance & Integrations**: Multi-user RBAC, native GitHub/GitLab/AWS/Cloudflare integration & service-repo linking, Prometheus `/metrics`, and an immutable SHA-256 hash-chained Audit Log.
4. **Native Auditable AI-Agent Platform**: First-class **Model Context Protocol (MCP)** server (`/mcp` Streamable HTTP + `siembox mcp` stdio) with scoped `sbx_agt_` agent keys, dry-run/confirmation gates for destructive maintenance, and full audit attribution for every agent action.
5. **World-Class Go-To-Market & Docs**: Stripe/Linear-grade marketing website (`https://siembox.com`) and a dedicated, searchable documentation site (`https://docs.siembox.com`).

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Complete Work-Reference Scrub**: Remove all 384 tracked lines across 31 files containing private work identifiers (`twig`, `increo`, `b2b-platform`, `b2b-mono`, `acme-b2b`) plus secondary work strings (`SecurityAuditListener`, `merchant_member_updated`, `RateLimitOtpRequests`, `sdks/shopify/.env.staging`) and hardcoded Cloudflare Tunnel UUID in `deploy/cloudflare/`, replacing demo assets with a realistic generic commerce stack (`storefront-web`, `checkout-api`, `orders-db`, `session-cache`, `billing-worker`, `acme/commerce-mono`).
- **Unified SVG Brand Logo**: Extract the exact cyan-pulse + crimson-alert-dot SVG favicon into `assets/siembox-logo.svg` and wire it across `README.md`, `web/` (favicon, sidebar, login, onboarding), `site/` (favicon, header, footer), and `docs-site/` (favicon, header).
- **Measured Magnitude Performance (`5x–50x`)**: Eliminate the 5 profiled `v1.6.1` bottlenecks with before/after `testing.B` benchmarks proving multi-x improvements (not marginal percentages).
- **Tiered Object & Stream Storage**: Production-hardened `Local` / `AWS S3` / `Cloudflare R2` cold Parquet+`.sbidx` storage with `Range` reads and local LRU cache, plus official `Cloudflare K2 Streams` HTTP produce/consume integration.
- **Multi-User RBAC & Immutable Audit Trail**: 5-tier RBAC (`owner`, `admin`, `analyst`, `operator`, `viewer`), tenant-scoped user management, and append-only SHA-256 hash-chained `audit_logs` queryable via REST & SiQL (`audit`).
- **Native Integrations (GitHub, GitLab, AWS, Cloudflare)**: Connect accounts, discover repos/services/resources, link codebases to running services, and configure monitoring/ingestion cleanly.
- **Auditable AI-Agent MCP Server**: `/mcp` HTTP + `siembox mcp` stdio JSON-RPC 2.0 server backed by scoped `sbx_agt_` keys (`read`, `triage`, `ops_admin`), dry-run/confirm tokens on destructive ops, and mandatory hash-chained audit logging.
- **Guided First-Run Onboarding + Centered Global Settings Modal**: Walkthrough connecting workspace/storage/integrations/users on first run, and a centered Settings modal (`Ctrl+,`) unifying Alerts, Connected Repos, Cloud Integrations, Storage & Retention/Cost Controls, Users/RBAC, AI Agents & Audit, and API Keys.
- **SRE-Native Posture Canvas & Inspector**: Pan/pinch/Ctrl+scroll-zoom/top-right controls/fullscreen on `Service & Threat Map`, and equal-height expandable cards with strict text containment in `Asset Inspector`.
- **Stripe/Linear-Grade `siembox.com` + Dedicated `docs.siembox.com`**: Sharp, low-fluff marketing site with interactive elements + dedicated searchable docs Worker deployed live to `docs.siembox.com`.

### Non-Goals
- Rewriting git commit history (work scrub applies cleanly to `HEAD` and all tracked files/bundles).
- Requiring external databases (PostgreSQL/ClickHouse/Redis) or third-party cloud IAM daemons to run Siembox (zero-dependency single binary remains sacred).
- Implementing live OAuth dance redirect servers that require pre-registered SaaS OAuth client secrets from us (GitHub/GitLab PAT/App tokens, AWS IAM/STS credentials, and Cloudflare API tokens work immediately on self-hosted instances, with clean OIDC/SSO hooks documented for enterprise reverse proxies).

### Anti-Goals
- **Unmeasured "optimization" claims**: Every performance change MUST report exact before (`v1.6.1`) vs. after (`v2.0.0`) `ns/op`, `B/op`, and `allocs/op` from real `go test -bench`.
- **Silent unaudited agent mutations**: Any AI agent tool call that mutates state (triage, integration config, retention change, cleanup) MUST write a hash-chained `audit_logs` record with `actor_type="agent"`, actor identity, arguments, and before/after state.
- **Secret leakage**: Integration tokens, S3/R2/K2 credentials, webhook URLs/secrets, and user passwords MUST NEVER be returned on `GET` responses or written unmasked into `audit_logs`.
- **Visual regressions or layout shift**: Zero horizontal overflow across `1024px`–`1920px`, equal-height cards in `Asset Inspector`, zero-CLS skeletons, `formatCompactCount`, and `unslop-ui` copy discipline across console, site, and docs.

---

## 3. Technical Architecture & Detailed Design

### 3.1 Brand Asset & Complete Work Scrub

1. **Canonical SVG Logo (`assets/siembox-logo.svg`)**:
   ```xml
   <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none">
     <rect width="32" height="32" rx="6" fill="#080A0F" stroke="#38BDF8" stroke-width="2"/>
     <path d="M8 21L13 13L18 18L24 10" stroke="#38BDF8" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
     <circle cx="24" cy="10" r="2.5" fill="#F43F5E"/>
   </svg>
   ```
   - Exported as `assets/siembox-logo.svg`, `web/public/siembox-logo.svg`, `site/public/siembox-logo.svg`, `docs-site/public/siembox-logo.svg`, and reusable `<SiemboxLogo size={...} />` React component in `web/src/components/Icons.tsx`.
   - Referenced in `README.md`, `web/index.html`, `site/index.html`, `docs-site/index.html`, sidebar rail, auth/onboarding modals, marketing hero/nav/footer, and docs header.

2. **Work-Reference Scrub (31 Tracked Files + Secondary Identifiers)**:
   - Replace all demo/test/rule/doc occurrences of `b2b-platform-api` -> `checkout-api`, `b2b-platform-web` -> `storefront-web`, `b2b-platform-sdk` -> `commerce-sdk`, `acme/b2b-mono` -> `acme/commerce-mono`, `twig` / `acme-b2b` / `increo` -> `acme-shop` / `acme-cloud` / `prod-api` (`arn:aws:rds:eu-west-1:123456789012:db:orders-prod` -> `datastore:orders-db`, `ecs-prod-checkout-api`, `prod-api-waf`).
   - Replace secondary app-specific strings (`SecurityAuditListener` -> `AuthAuditHook`, `merchant_member_updated` -> `org_role_updated`, `RateLimitOtpRequests` -> `RateLimitAuthBurst`, `sdks/shopify/.env.staging` -> `packages/payments/.env.staging`).
   - Replace hardcoded Cloudflare Tunnel UUID in `deploy/cloudflare/configure-tunnel.sh` and `deploy/cloudflare/tunnel-ingress.json` with `${CF_TUNNEL_ID}` / `<YOUR_TUNNEL_ID>`, and replace `/home/phr3nzy` default in `deploy/systemd/install.sh` with `${HOME}` (keeping legitimate `github.com/phr3nzy/siembox` and `ghcr.io/phr3nzy/siembox` repository URLs untouched).
   - Update `EnsureDemoCommandBootstrap` marker in `internal/engine/command_stories_webhooks.go` to `arn:aws:rds:eu-west-1:123456789012:db:orders-prod` with a `v2.0.0` idempotent marker, performing a one-time `tenant_id = "demo"` cleanup/reset when upgrading a pre-`v2.0.0` demo DB so legacy work-named rows and segments are purged cleanly.

---

### 3.2 Order-of-Magnitude Performance Architecture (Baseline -> Target)

Before modifying hot paths, add missing steady-state microbenchmarks (`BenchmarkSIQLStats50k`, `BenchmarkCommandFleet20Services`, `BenchmarkMetaConcurrentReadWrite`, `BenchmarkLookupTraceHotRing`) so all 5 areas have exact before/after numbers:

| Subsystem | Verified `v1.6.1` Baseline | Root Cause | `v2.0.0` Architectural Fix | Target Gain |
|---|---|---|---|---|
| **1. Cold Storage Scan & Write** (`internal/storage/`) | `ScanLogsTokenPruned4096`: **12.09 ms / 13.78 MB / 120,648 allocs**; `ScanLogsFull4096`: **5.41 ms / 4.47 MB / 50,866 allocs**; `WriteLogSegment4096`: **19.81 ms / 20.59 MB** | `[128]byte` in `forEachTokenBytes` escapes to heap (65.5k allocs/seg); zero Parquet column projection + premature `decodeAttrs`; uncached `.sbidx` full-map decode; unpooled 10 MB Zstd writer history. | Stack-safe caller-owned scratch `[128]byte` tokenizer (0 heap escapes); column-projected Parquet row-group readers + lazy `Attrs` decode ONLY after scalar/time/service/token predicates match; bounded LRU `.sbidx` cache (default 64 MiB); `sync.Pool` Zstd encoders + `Range`-backed `io.ReaderAt`. | **10x–40x** faster pruned & projected scans; **>5x** fewer allocs |
| **2. Streaming SIEM Engine** (`internal/siem/`) | `SIEMProcessLogsBenign` (200 logs): **9.08 ms (45.4 µs/log)** — **75% of `IngestLogs` CPU** (`3.03 ms / 100 logs`) | Linear scan of 37 log rules per benign event; 62.15% CPU in `regexp.backtrack` across 32 `|re:` clauses. | Compile-time rule index: partition by `signal`, extract required literal/field prefilters + fast multi-pattern Aho-Corasick / byte-substring gate before any regex runs; short-circuit benign logs in `<2 µs`. | **10x–30x** faster benign log SIEM eval; **3x–6x** faster `IngestLogs` |
| **3. SiQL Execution Engine** (`internal/siql/`) | `Execute` (212k rows): **323.5 MB (~1.53 KB/row), 4.98M allocs (~23.5 allocs/row)** | `logToEvalRow` boxes every row into `map[string]any`; `encodeGroupKeyPart` uses `fmt.Sprintf("%T:%v")`; `newGroup` allocates 6 unused slices; serial segment scan + `seenSeq` map. | Direct typed struct field accessors (no `map[string]any` per row); `[]byte` scratch buffer group keys; lazy stats accumulators allocated only for requested aggs; parallel segment scan worker pool (`min(NumCPU, 8)`) + `maxFlushedSeq` boundary dedup + column-projection hints from `BuildPlan`. | **10x–25x** faster & **>10x** fewer allocs |
| **4. Posture Fleet, Topology & Trace Lookups** (`internal/api/`, `internal/engine/`, `internal/hotring/`) | Uncached `buildCommandFleet` runs **~260 SQLite N+1 drift queries** + 10k-span Parquet decode + `ORDER BY min_ts ASC` bug; `LookupTrace` & `inferDownstreamDatastores` clone entire HotRing | Zero fleet snapshot cache; N+1 `ComputeServiceDrift`; full HotRing deep-clones under `r.mu.RLock()`; `FetchTenantSpans` ascending order drops latest spans above 10k. | Fix `FetchTenantSpans` to `ORDER BY max_ts DESC`; incremental streaming RED + topology edge/node rollup ring updated during `IngestSpans`; secondary `traceID -> slots` index in `HotRing` (O(k) trace lookup, zero full-ring clone); single batched drift SQL query for all services; epoch-invalidated `singleflight` fleet cache. | **10x–50x** lower `/sitrep`, `/graph`, `/topology`, & trace lookup latency |
| **5. SQLite Control Plane** (`internal/store/meta/`) | `_sqlite3Prepare` = **26.44% of total CPU (>53% of SQLite lock time)**; single 4-conn shared pool; `LOWER()` defeats indexes | Zero prepared-statement cache in pure-Go SQLite; reader/writer contention on shared pool; `LOWER(service)` non-sargable scans; full-row Go scan in `GetScanSummary`. | Split read-only `*sql.DB` pool (`mode=ro`, `MaxOpenConns(NumCPU)`) + dedicated 1-conn writer (`_txlock=immediate`), `PRAGMA cache_size=-32000; temp_store=MEMORY; mmap_size=134217728`; cached `*sql.Stmt` registry for hot reads/writes; normalized lowercase columns / `COLLATE NOCASE` indexes; SQL `GROUP BY` in `GetScanSummary`; single-JOIN cached `VerifySession`. | **5x–15x** faster control-plane & posture reads |

---

### 3.3 Tiered Pluggable Storage Engine: Local + AWS S3 + Cloudflare R2 + Cloudflare K2 Streams

1. **Extended `BlobStore` Interface (`internal/storage/blob.go`)**:
   - Add `GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error)` and `Stat(ctx context.Context, key string) (int64, error)`.
   - **Hardened `S3Store`** (works natively for **AWS S3**, **Cloudflare R2**, and S3-compatible MinIO):
     - Configurable `UsePathStyle bool` (default `true` for R2/custom endpoints, `false` virtual-hosted-style for standard AWS S3).
     - Dedicated pooled `http.Transport` (`MaxIdleConns: 128`, `MaxIdleConnsPerHost: 64`, `IdleConnTimeout: 90s`).
     - Optional `SessionToken` (`X-Amz-Security-Token` for AWS STS / ECS Task Role / IRSA).
     - Exponential backoff retries (up to 3 attempts with jitter) on HTTP `429`/`500`/`502`/`503`/`504` and transient network resets.
     - True `GetRange` (`Range: bytes=start-end`) + `HEAD` `Stat`, and streaming `Put` without buffering multi-MB blobs twice.
   - **`CachedBlobStore` (`internal/storage/cache.go`)**:
     - Wraps any remote `BlobStore` (`S3Store`) with a bounded local LRU disk cache (`DataDir/cache/blobs`, default `1 GiB`, configurable via `SIEMBOX_OBJECT_CACHE_BYTES`) + coalesced `RangeReaderAt` (256 KiB aligned block cache + Parquet footer tail prefetch so `parquet.OpenFile` issues at most 1–2 HTTP requests per cold segment instead of dozens of tiny round-trips!).
   - **Instance-Wide Storage Tenancy & Seamless Switchover** *(user decision)*:
     - Cold object storage (`local` | `s3` | `r2`) is **instance-wide** (configured via `SIEMBOX_STORAGE_*` env/YAML or updated live by `--single-org` `owner` / platform admin via `instance_settings`). Env vars take precedence on startup unless runtime override is explicitly saved; switching `Local -> S3/R2` swaps the active writer `BlobStore` live for new flushes while preserving read fallback to `LocalFSStore` via a new additive `segments.storage_backend TEXT DEFAULT 'local'` column (`local` | `s3` | `r2`) so older local segments remain 100% readable until naturally expired by retention.
     - S3/R2 is the sole cold store for newly flushed segments (with local disk acting as the bounded `CachedBlobStore` LRU read cache, never duplicating full cold storage indefinitely).
   - **Configuration (`internal/config/config.go` + Settings persistence)**:
     - `SIEMBOX_STORAGE_BACKEND` (`local` | `s3` | `r2`), `SIEMBOX_S3_ENDPOINT`, `SIEMBOX_S3_REGION`, `SIEMBOX_S3_BUCKET`, `SIEMBOX_S3_PREFIX`, `SIEMBOX_S3_ACCESS_KEY`, `SIEMBOX_S3_SECRET_KEY`, `SIEMBOX_S3_SESSION_TOKEN`, `SIEMBOX_S3_PATH_STYLE`, `SIEMBOX_OBJECT_CACHE_BYTES`.
     - Local WAL + HotRing remain on fast local disk for sub-millisecond ingest; retention pruning deletes segments from both SQLite metadata and the segment's recorded `storage_backend`.

2. **Cloudflare K2 Streams Integration (`internal/ingest/k2.go`)**:
   - Implements the verified Cloudflare K2 HTTP protocol (`https://<STREAM_ID>.k2.cloudflarestorage.com`, `Authorization: Bearer <token>`):
     - **`K2Producer`** *(settled engineering call)*: Optional asynchronous bounded in-memory batch mirror (`k2Ch`, mirrors `webhookCh` so `IngestLogs` stays sub-millisecond even during K2 outages; tracks `k2_dropped_total` in Prometheus metrics). Supports selectable mirror filters (`logs` | `signals` | `stories`) and stamps header `X-Siembox-Origin: k2-mirror` so `K2Consumer` skips self-produced records (preventing infinite echo loops).
     - **`K2Consumer`** *(user decision)*: Supports multiple **per-tenant** K2 Stream consumers managed by a dynamic supervisor under `Coordinator.Start(ctx)` (`c.bgWG`-tracked, hot-reloaded on settings updates, cancelled cleanly on `Close()`). Env-configured `SIEMBOX_K2_*` routes to `SIEMBOX_K2_TENANT_SLUG` (defaulting to the `--single-org` tenant):
       1. Idempotently ensures subscription (`POST /subscriptions` with `{"name": "siembox-<tenant>-<stream>", "start_at": {"type": "earliest"|"latest"}}`).
       2. Polls batches (`POST /subscriptions/<id>/consume` with `worker_id`, `max_records <= 1000`), backing off (`250ms` -> `5s`) on empty batches (`batch_id == null`).
       3. Checks `tenants.AllowIngest(ctx, tenantID, batchBytes)` before committing; on `ErrQuotaExceeded` pauses/backs off (30s) rather than tight-loop `nack`ing.
       4. Skips records stamped `X-Siembox-Origin: k2-mirror`, decodes base64 records, routes via `ParseNDJSONLine` / `ParseSyslog` / OTLP JSON into `Coordinator.IngestLogs` / `IngestSpans` / `IngestMetrics`.
       5. Extends leases (`POST .../extend`) if processing exceeds 2 minutes, acknowledges (`POST .../ack`) only after durable WAL/HotRing commit, or `nack`s (`POST .../nack`) on transient failure.
     - Configurable via env/YAML (`SIEMBOX_K2_*`) AND runtime **Settings -> Storage & Integrations** UI (with live `Test K2 Stream` probe).

3. **Application-Layer Secret Encryption at Rest (`internal/crypto/vault.go`)** *(user decision)*:
   - All stored secrets in SQLite (`integrations.secret_enc`, S3/R2/K2 credentials in `instance_settings`/`tenant_settings`, and `alert_webhooks.secret_enc` + token-bearing `alert_webhooks.url`) are encrypted using **AES-256-GCM** with versioned envelope prefix `enc:v1:<base64(nonce||ciphertext)>`.
   - Master key resolution: uses `SIEMBOX_ENCRYPTION_KEY` (32-byte hex/base64 env var) when provided; otherwise auto-generates and atomically writes a `0600` keyfile at `<DataDir>/master.key` on first startup (preserving zero-config single-binary startup). Legacy pre-`v2.0.0` plaintext webhook rows remain backward-readable and upgrade transparently on next write. Operations docs explicitly note backing up `<DataDir>/master.key` (or supplying `SIEMBOX_ENCRYPTION_KEY`) alongside `meta.db`.

---

### 3.4 Enterprise Multi-User RBAC, Immutable Audit Log & Self-Observability

1. **Multi-User RBAC (`internal/model/siem.go`, `internal/tenant/service.go`, `internal/store/meta/sqlite.go`)** *(settled engineering call)*:
   - **Roles & Non-Overlapping Capability Matrix**:
     - `owner`: Full tenant control — manage all users (including `admin`/`owner`), delete users, configure instance storage (in `--single-org`), retention/quota, mint any key scope (`ingest`/`query`/`admin`/`agent`).
     - `admin`: Manage non-admin/non-owner users (`operator`/`analyst`/`viewer`), integrations, webhooks, SIEM rules, retention/cost guardrails (`<=` platform ceiling), and `ingest`/`query`/`agent` keys (cannot delete `owner`, promote to `owner`/`admin`, or mint `ScopeAdmin` keys — eliminating `admin -> owner` escalation).
     - `operator`: SRE/DevOps role — query telemetry, view Posture/Traces/Metrics/Scans, read/sync integrations (`GET /integrations`, `POST .../discover`), manage `asset_mappings`, and trigger manual compaction/cleanup.
     - `analyst`: SecOps role — query telemetry, triage signals/findings/stories, manage cases, trust behavioral baselines, and read tenant `audit` logs.
     - `viewer`: Strictly read-only telemetry & posture access (`GET` only, no mutations, no `audit` access).
   - **First `owner` Bootstrap & `ScopeAdmin` Equivalence**:
     - Migration auto-upgrades existing `v1.6.1` `role="admin"` users to `owner`.
     - New CLI `siembox users create --tenant <slug> --email ... --password ... --role owner` + optional `SIEMBOX_ADMIN_EMAIL`/`SIEMBOX_ADMIN_PASSWORD` env vars + first-run Onboarding Step 1 (when tenant has 0 users, authenticated with the bootstrap `sbx_adm_` key) provision the first human `owner`.
     - `ScopeAdmin` (`sbx_adm_`) maps to `admin` once an `owner` exists, and holds initial-bootstrap `owner` privilege ONLY while the tenant has `0` active `owner` users (preventing both bootstrap deadlock and post-setup escalation).
   - **Tenant-Scoped User Emails & Multi-Tenant Login Disambiguation**:
     - Additive migration rebuilds `users` unique constraint to `UNIQUE(tenant_id, email)` plus `disabled_at INTEGER DEFAULT 0` and `last_login_at INTEGER DEFAULT 0`.
     - `POST /api/v1/auth/login` auto-resolves the single tenant when `--single-org` is true, and requires explicit `tenant_slug` when `!single_org` (displayed in `AuthModal` via `/api/v1/auth/status`'s `single_org` flag — preventing cross-tenant email enumeration and multi-row Argon2id DoS).
   - **Consolidated Cached `VerifySession`**: Single `JOIN` query across `sessions + users + tenants` with 10s epoch-invalidated cache (bumped immediately on user disable, role change, password reset, or logout/revoke-all-sessions).
   - **User Management API** (`/api/v1/admin/users`, `GET/POST/PATCH/DELETE`): enforces role-tier checks (`owner` for admin/owner edits & deletes; `admin` for lower roles; never allowing the last active `owner` to demote or delete themselves).
   - **Quota Ceiling Governance**: Tenant `quota_bytes` edits (Settings or `siembox_update_retention`) are strictly clamped to `<=` the platform-assigned ceiling (`SIEMBOX_TENANT_DISK_QUOTA_BYTES` / platform `tenants.quota_bytes`), and `tenants.AllowIngest` is updated to enforce the effective per-tenant quota!
   - **Prometheus Self-Metrics** *(settled engineering call)*: Dedicated optional listener `--metrics-addr` (default `127.0.0.1:9090`, serving `/metrics`, disabled if `""`) PLUS `GET /api/v1/prometheus/metrics` (guarded by `requireAdmin` or `SIEMBOX_METRICS_TOKEN`) — avoiding any collision with the Console SPA `/metrics` route, preserving `server_test.go:1120`, and preventing accidental public exposure through `cloudflared`.

2. **Immutable Tamper-Evident Audit Log (`internal/store/meta/audit.go`, `audit_logs` table)** *(settled engineering call)*:
   - Schema `audit_logs(id PK, tenant_id, seq INTEGER, timestamp INTEGER, actor_type TEXT, actor_id TEXT, actor_name TEXT, role TEXT, action TEXT, resource_type TEXT, resource_id TEXT, status TEXT, ip TEXT, before_json TEXT, after_json TEXT, prev_hash TEXT, entry_hash TEXT)` with `UNIQUE(tenant_id, seq)`.
   - `entry_hash = sha256(prev_hash || seq || timestamp || actor_type || actor_id || action || resource_type || resource_id || status || before_json || after_json)`.
   - **Forever Append-Only**: `audit_logs` is NEVER pruned by retention or `siembox_run_cleanup`, so `GET /api/v1/admin/audit/verify` always validates the complete chain starting from genesis `seq=1`.
   - Automatically recorded on: login/logout, user RBAC changes, API & Agent key create/revoke, integration create/discover/delete, storage/retention updates, webhook create/delete/test, SIEM rule saves, signal/finding/story triage, baseline trust, case creation, manual cleanup/compaction, AND **every AI Agent MCP tool call** (scrubbing `?token=` and secret fields before hashing).
   - Endpoints:
     - `GET /api/v1/admin/audit` (`?actor_type=&actor_id=&action=&resource_type=&limit=200`, accessible to `owner`/`admin`/`analyst`, plus read-only demo showcase on `--demo-workspace`).
     - `GET /api/v1/admin/audit/verify` — recomputes the tenant's entire SHA-256 chain from `seq=1` and returns `{valid: true, checked_entries: N, broken_at_seq: 0}`.
   - **SiQL `audit` Source (Authorization-Gated)**: Queryable in Explorer & `<SiqlEditor />` (`audit | where actor_type == "agent" | sort by timestamp desc | limit 100`), with `POST /api/v1/query` enforcing `owner | admin | analyst` (or `p.IsDemo` showcase) for `audit` queries — returning `403` for `viewer`, `operator`, and `ScopeQuery`.

---

### 3.5 Native Integrations Hub (GitHub, GitLab, AWS, Cloudflare)

SQLite table `integrations(id PK, tenant_id, provider TEXT, name TEXT, config_json TEXT, secret_enc TEXT, status TEXT, last_sync_ts INTEGER, last_error TEXT, discovered_json TEXT, selected_json TEXT, created_at INTEGER, updated_at INTEGER)`:
- Add `MappingKindRepo = "repo"` to `asset_mappings` (`internal/model/command.go`) so repo-to-service bindings wire cleanly into `buildCommandFleet` and `Asset Inspector`.
- **Providers (`github`, `gitlab`, `aws`, `cloudflare`)**:
  - **GitHub**: Connect via Personal Access Token / Fine-Grained Token (optional GitHub Enterprise base URL, SSRF-checked). `discover` calls `GET /user/repos` (or org repos) to list repositories, default branches, and languages; lets users select repos to monitor, bind repos -> running services (`MappingKindRepo`), and generates GitHub Actions workflow YAML for Trivy + Semgrep + Gitleaks + `siembox scan upload --attach-source`.
  - **GitLab**: Connect via Project/Group Access Token + base URL (`https://gitlab.com` or self-hosted, SSRF-checked). `discover` calls `GET /api/v4/projects?membership=true`, binds projects -> services, and generates `.gitlab-ci.yml` scan & OTLP snippets.
  - **AWS**: Connect via Access Key + Secret Key (+ optional Session Token, Region, Account ID) using Siembox's zero-SDK SigV4 client. `discover` enumerates ECS Clusters/Services, RDS DB Instances, ElastiCache clusters, and WAFv2 WebACLs; auto-creates `asset_mappings` (`cloud_arn_prefix`, `waf_webacl`, `db_host`).
  - **Cloudflare** *(settled engineering call)*: Connect via Cloudflare API Token + Account ID (for Zones/WAF/R2/K2 discovery & K2 Streams) PLUS optional R2 S3 `Access Key ID` + `Secret Access Key` (since R2's S3 API requires AWS4-HMAC-SHA256 keys, not Bearer tokens). Selecting a discovered R2 bucket pre-fills `https://<ACCOUNT_ID>.r2.cloudflarestorage.com`, region `auto`, and bucket name (prompting for R2 S3 keys if not already stored); attaching a discovered K2 Stream starts a per-tenant `K2Consumer` immediately using the Cloudflare API Token.
- **API Routes & Demo Showcase Contract** *(user decision)*:
  - `GET /api/v1/integrations`: accessible to `owner | admin | operator` AND `p.IsDemo` (returning seeded demo integrations with zero real secrets).
  - `POST /api/v1/integrations`, `PATCH /api/v1/integrations/{id}`, `DELETE /api/v1/integrations/{id}`: `requireAdmin` + audit-logged; strictly `403` for `p.IsDemo`.
  - `POST /api/v1/integrations/{id}/discover`: accessible to `owner | admin | operator` for live discovery, AND returns a strictly non-persisting, zero-outbound-network synthetic discovery preview when `p.IsDemo` (never writing to SQLite or making external HTTP calls in demo mode).

---

### 3.6 Auditable AI-Agent Platform (Native MCP Server + Scoped Agent Keys)

1. **Scoped Agent Identities (`api_keys` additive columns)** *(settled engineering call)*:
   - New `KeyScope`: `ScopeAgent = "agent"` (token prefix `sbx_agt_`).
   - **Strict `/mcp`-Only Confinement**: `ScopeAgent` returns `false` for `CanIngest`/`CanQuery`/`CanMutate`, receives `403` on `/api/v1/*`, `/v1/*`, `/api/v1/tail`, and is explicitly rejected by `POST /api/v1/auth/login` — ensuring an agent can NEVER bypass MCP rate limits, dry-run confirmation tokens, secret-write restrictions, or mandatory audit logging.
   - Additive columns on `api_keys`: `agent_name TEXT DEFAULT ''`, `agent_permissions TEXT DEFAULT 'read'` (`read` | `triage` | `ops_admin`), `expires_at INTEGER DEFAULT 0`, `rate_limit_rpm INTEGER DEFAULT 120`, `created_by_user_id TEXT DEFAULT ''`.
   - Async batched `last_used_at` updates (flushed every 30s — zero SQLite write overhead on hot reads).

2. **Native MCP Server (`internal/mcp/server.go`, HTTP `/mcp` + CLI `siembox mcp`)**:
   - Implements **Model Context Protocol (JSON-RPC 2.0)** (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`) over:
     - **Streamable HTTP (`POST /mcp`)** on `siemboxd`, authenticated via `Authorization: Bearer sbx_agt_...` (or `owner`/`admin` key), with CORS `Mcp-Session-Id` / `MCP-Protocol-Version` headers and strict `Origin` validation against DNS rebinding on loopback.
     - **Stdio bridge (`siembox mcp --url ... --token ...`)** in `cmd/siembox/mcp.go` so Antigravity, Claude Desktop, Cursor, Codex, and CI agents connect natively with 5 lines of JSON config.
   - **MCP Tools (permission-gated & 100% audit-logged)**:
     - *Read (`read`, `triage`, `ops_admin`)*:
       - `siembox_query_siql(query, range)` — execute SiQL across `logs`, `spans`, `metrics`, `signals`, `findings`, `stories` (and `audit` scoped to own `actor_id` for `read`, full tenant for `triage`/`ops_admin`).
       - `siembox_get_posture_sitrep(range)` — live attack stories, toxic combinations, 7-pillar posture, drift/anomaly counts.
       - `siembox_inspect_asset(asset_type, asset_id, range)` — full Asset Inspector dossier (containers, drift, LoC findings, egress/TLS, traces, stories).
       - `siembox_get_trace(trace_id)` — full waterfall spans + correlated logs.
       - `siembox_query_audit_log(actor_type, action, limit)` — inspect agent & human audit trail (own `actor_id` for `read`, full tenant for `triage`/`ops_admin`).
     - *Triage (`triage`, `ops_admin`)*:
       - `siembox_triage_story(story_id, status, note)` — update Attack Story status (`investigating` / `contained` / `false_positive`).
       - `siembox_promote_story_to_case(story_id, assignee)` — promote story into a tracked incident Case.
       - `siembox_triage_finding(finding_id, status)` — update vulnerability/secret status (`triaging` / `accepted_risk` / `false_positive` / `resolved`).
       - `siembox_trust_baseline(scope_key, kind, value)` — approve a legitimate egress destination or TLS CA.
     - *Platform Ops & Setup (`ops_admin`)*:
       - `siembox_link_repo_to_service(match_kind, pattern, target_asset_type, target_asset_id)` — bind repos/WAF/ARNs to running services.
       - `siembox_configure_integration(provider, name, selected_resources)` — configure monitored GitHub/GitLab/AWS/Cloudflare resources (metadata/selections only; secret tokens stay write-only via admin API/env).
       - `siembox_update_retention(logs_days, spans_days, metrics_days, quota_bytes)` — tune retention & cost guardrails (`quota_bytes` clamped to `<=` platform ceiling).
       - `siembox_run_cleanup(dry_run, confirm_token)` — **Safety-gated maintenance**: `dry_run: true` returns exact expired Parquet segments + expired SQLite rows (`runtime_assets` containers >7d, `waf_hourly_stats` >30d, closed `attack_stories` >30d, expired `sessions`; NEVER pruning `audit_logs`) plus a 5m single-use `confirm_token` bound to tenant + actor + plan hash; `dry_run: false` with that token executes compaction + pruning and logs exact freed bytes in `audit_logs`.

3. **Demo Workspace Showcase Fixtures** *(user decision)*:
   - `demo.Generator` (`v2.0.0` seed) populates synthetic demo integrations (`GitHub acme/commerce-mono`, `AWS eu-west-1`, `Cloudflare acme-shop.com`), synthetic demo team roster (`owner`, `analyst`, `operator`, `viewer`), and a valid SHA-256 hash-chained demo Audit Log containing realistic AI-agent investigations (`agent:secops-triage-bot`) so visitors opening `SettingsModal` on `https://app.siembox.com` experience the full Settings/Integrations/RBAC/Audit UI read-only (while keeping Webhooks, API Keys, and all mutations strictly `403`-locked per existing lockdown tests!).
   - Keep `/siem/webhooks` and `/settings` legacy URL routes functional (opening the matching Settings/Webhooks panel cleanly without breaking existing bookmarks or tests).

---

### 3.7 Console UI Overhaul (`web/`): SRE Naming, Pan/Zoom/Fullscreen Map, Equal-Height Inspector, Onboarding Wizard & Centered Settings Modal

1. **SRE-Native Terminology & Routing (`web/src/utils/router.ts`, `web/src/App.tsx`)**:
   - Primary Nav `1`: **`Posture`** (`/posture`, chord `G+P`; `/command` seamlessly redirects/aliases to `/posture` preserving all query params!).
   - Map Panel Title: **`Service & Threat Map`**.
   - Inspector Panel Title: **`Asset Inspector`**.
   - Replace `SB` text square in sidebar with `<SiemboxLogo size={24} />`.
   - Add **Settings** button in sidebar footer + header (`Ctrl+,` / `Cmd+,` shortcut) opening the centered **`SettingsModal`**.

2. **Interactive `Service & Threat Map` (`web/src/components/TacticalGraph.tsx`)**:
   - **Pan / Pinch-to-Move**: Pointer-dragging empty canvas pans smoothly (`translate(panX, panY) scale(zoom)` via GPU `transform`), multi-touch 2-finger pinch zooms & pans smoothly on touchscreens/trackpads (`touch-action: none`).
   - **Zoom**: `Ctrl + mouse wheel` (and trackpad pinch `wheel` with `e.ctrlKey`) zooms smoothly (`0.4x` to `2.2x`) anchored around the cursor position — plain scrollwheel continues scrolling the page normally so the canvas never traps scroll!
   - **Top-Right Control Strip**: Crisp floating toolbar inside the map header/corner with `-`, current zoom `%` (click to reset `100%`), `+`, `Fit` (auto-fits all nodes into viewport with breathing room), `Reset` (resets manual node drags when dirty), and **`Fullscreen`** toggle (`requestFullscreen` / `exitFullscreen` with clean CSS fixed-fullscreen fallback if unsupported, `Escape` exits).
   - **Zoom-Compensated `1:1` Node Drag**: Dragging any node converts screen delta by `1 / zoom` so nodes track the cursor `1:1` at every zoom level.

3. **Equal-Height Expandable `Asset Inspector` (`web/src/views/PostureView.tsx`)**:
   - Every informational card/quick-action tile inside `Asset Inspector` (lead story/toxic quick-open cards, runtime metadata boxes, risk factor summaries, finding rows) uses equal-height CSS Grid (`grid-auto-rows: 1fr` / uniform `min-height`), `min-width: 0`, `overflow: hidden`, crisp 2-line clamp (`-webkit-line-clamp: 2`) with an explicit **Expand / Collapse** button (`aria-expanded`) so long titles/ARNs/remediations NEVER distort box height or overflow borders, yet expand smoothly on click to show full details and syntax-highlighted `LoC` snippets!

4. **First-Run Guided Onboarding Wizard (`web/src/components/SetupWizardModal.tsx`)**:
   - Triggered automatically when a non-demo tenant has `onboarding_completed == false` (stored in `tenant_settings`), and manually re-launchable from Settings or Onboarding:
     - **Step 1 — Workspace & Storage**: Workspace name, storage tier (`Local Disk` / `AWS S3` / `Cloudflare R2` + optional `Cloudflare K2 Streams`), and retention cost guardrails (`Logs / Spans / Metrics` days).
     - **Step 2 — Connect Stack (GitHub, GitLab, AWS, Cloudflare)**: Connect provider credentials, run live resource discovery, check boxes for repos/ECS services/RDS/WAF/CF zones, and bind repos -> services.
     - **Step 3 — Team & AI Agents**: Add additional users with RBAC roles (`Admin`, `Analyst`, `Operator`, `Viewer`) and optionally mint a scoped AI Agent MCP key (`read` / `triage` / `ops_admin`) with 1-click copy of the MCP config JSON.
     - **Step 4 — Verify & Launch**: Live connectivity check -> marks `onboarding_completed = true` -> lands cleanly on `/posture`.

5. **Centered Global Settings Modal (`web/src/components/SettingsModal.tsx`, `Ctrl+,` / `Cmd+,`)**:
   - Centered `<Modal width="min(960px, 94vw)" />` with left category rail and independent section loading:
     - **Alerts & Webhooks**: Manage Slack/Discord/PagerDuty/Generic channels, severity thresholds, event subscriptions, Send Test Sitrep.
     - **Connected Repos**: GitHub & GitLab integrations, discovered repo picker, codebase-to-service bindings.
     - **Cloud & Edge**: AWS & Cloudflare integrations, discovered ECS/RDS/WAF/R2/K2 resource selection.
     - **Storage & Retention**: Local vs S3 vs R2 + K2 Streams config, per-signal retention days, quota ceiling, estimated monthly object-storage cost preview, and safe dry-run -> confirm manual compaction/cleanup trigger.
     - **Users & Permissions (RBAC)**: Multi-user roster, add/edit role/disable accounts, role capability matrix.
     - **AI Agents & Audit Trail**: Mint/revoke scoped `sbx_agt_` MCP keys, copy MCP client snippet, browse live Audit Log with `actor_type=agent` filter, and click **Verify Hash Chain** (`GET /api/v1/admin/audit/verify`).
     - **API Keys**: Ingest/Query/Admin keys management.

---

### 3.8 Stripe/Linear-Grade `site/` & Dedicated `docs.siembox.com` (`docs-site/`)

1. **Refreshed Marketing Site (`site/`, `https://siembox.com`)**:
   - Dedicated `siembox-logo.svg` in navbar, favicon, and footer; add prominent `Docs` link (`https://docs.siembox.com`) alongside `Live Demo` (`https://app.siembox.com`) and `GitHub`.
   - **Tighten Copy (`unslop-ui`)**: Cut verbose paragraphs by ~40%; punchy SRE/DevOps/Security Engineer headlines ("One binary. Code to runtime. Built for engineers and AI agents.").
   - **Richer Interactive Elements** (Stripe/Linear craft, GPU-composited, zero bloat):
     1. Interactive **Code-to-Runtime Walkthrough** (switch between `WAF Block -> Trace Span -> Vulnerable LoC -> Container Drift` showing exact correlated telemetry).
     2. Interactive **Storage & Cost Estimator** (compare Datadog/OpenObserve vs Siembox on S3/R2/K2 with live Zstd compression ratio slider).
     3. **Measured `v2.0.0` Benchmark Strip** (real `testing.B` numbers from our own repo — zero made-up metrics!).
     4. **MCP AI-Agent Terminal Preview** (showing an AI agent querying SiQL, investigating an attack story, running dry-run cleanup, and leaving a verified SHA-256 audit log entry).

2. **Dedicated Documentation Site (`docs-site/`, `https://docs.siembox.com`)**:
   - Clean, ultra-fast Vite + TypeScript static app (`docs-site/wrangler.jsonc` with `"name": "siembox-docs"`, `"routes": [{ "pattern": "docs.siembox.com", "custom_domain": true }]`), reusing Siembox's dark palette, `<SiemboxLogo />`, instant `Ctrl+K` client-side doc search, sidebar table of contents, and copyable code blocks across 8 comprehensive guides:
     1. **Getting Started & Installation** (Binary, Systemd, Docker Compose, Kubernetes, First-Run Wizard)
     2. **Telemetry Ingestion** (OTLP gRPC/HTTP, NestJS/Next.js/Go/Python, AWS WAF/ECS/RDS, Cloudflare Logpush, Syslog, NDJSON)
     3. **Storage & Tiering** (Local Parquet/Zstd, AWS S3, Cloudflare R2, Cloudflare K2 Streams, LRU Cache & Retention Cost Tuning)
     4. **Posture & 7-Pillar Security Scans** (Trivy, Semgrep, Gitleaks, Nuclei, OWASP ZAP, Checkov, Prowler, AWS Security Hub ASFF, `--attach-source`)
     5. **Integrations** (GitHub, GitLab, AWS, Cloudflare discovery & codebase-to-service linking)
     6. **SiQL Query Language & Detection Engine** (Full grammar, `logs`/`spans`/`metrics`/`signals`/`findings`/`stories`/`audit`, 40 built-in rules, behavioral anomalies, Attack Stories)
     7. **AI Agents & MCP Server** (`/mcp` HTTP, `siembox mcp` stdio config for Antigravity/Claude/Cursor, Scoped Agent Keys, Dry-Run Cleanup, Tamper-Evident Audit Log)
     8. **Enterprise Operations & Security** (Multi-User RBAC, SSRF-Safe Webhooks, Prometheus `/metrics`, Upgrades & Backups)

---

## 4. Stacked 4-Milestone Delivery Plan (`v2.0.0`)

Each milestone executes in an isolated git worktree (`using-git-worktrees`) with parallel subagent execution where modules have zero file overlap, passes `go vet`, `go test -count=1`, `go test -race`, Vitest, and all 4 GitHub CI checks before squash-merging to `main`:

1. **Milestone 1 (`feat/v2-scrub-brand-perf-storage`)**: Complete work scrub (31 files + secondary strings) + canonical SVG brand logo + baseline microbenchmarks + all 5 order-of-magnitude backend performance fixes (verified with before/after benchmark table!) + hardened `S3Store` (AWS S3 & R2) + `CachedBlobStore` LRU Range cache + `Cloudflare K2 Streams` producer/consumer.
2. **Milestone 2 (`feat/v2-enterprise-rbac-audit-mcp-integrations`)**: Multi-user RBAC (5 roles, tenant-scoped emails, cached `VerifySession`), immutable SHA-256 hash-chained `audit_logs` + SiQL `audit` source, Prometheus `/metrics`, GitHub/GitLab/AWS/Cloudflare Integrations Hub + live discovery, tenant settings persistence (`storage`/`retention`/`onboarding`), and native MCP Server (`/mcp` HTTP + `siembox mcp` stdio) with scoped `sbx_agt_` keys & dry-run confirmation tokens.
3. **Milestone 3 (`feat/v2-posture-ui-onboarding-settings`)**: Rename to `Posture` / `Service & Threat Map` / `Asset Inspector`, pan/pinch/`Ctrl+scroll`-zoom/`+/-`/`Fit`/`Fullscreen` canvas, equal-height expandable `Asset Inspector` cards, First-Run Guided Onboarding Wizard, Centered Global Settings Modal (`Ctrl+,`), and Headless Chromium CDP audit (`1024px`–`1920px`).
4. **Milestone 4 (`feat/v2-site-docs-release`)**: Stripe/Linear-grade `site/` refresh + dedicated `docs-site/` (`docs.siembox.com`) + `README.md` SVG logo + CI matrix update + SemVer **`v2.0.0`** bump, full regression/benchmark proof, GitHub Release `v2.0.0`, live Cloudflare Workers deployment for BOTH `siembox.com` and `docs.siembox.com`, and local `bin/siembox{,d}` `v2.0.0` build & systemd deploy/handoff.

---

## 5. Left to the Builder

- Exact LRU cache eviction policy details (e.g., 2Q vs. clock-LRU) and Parquet row-group chunk coalescing window size inside `CachedBlobStore` (provided Range reads avoid full-object downloads and `-race` passes).
- Exact Aho-Corasick / literal-index implementation inside `internal/siem/sigma.go` (provided all 40 built-in rules + replay tests remain 100% semantically identical and `BenchmarkSIEMProcessLogsBenign` improves by an order of magnitude).
- Exact visual micro-spacing, interactive widget transitions, and copy polish in `site/` and `docs-site/` adhering to `unslop-ui`, `ui-motion-craft`, and `product-taste-craft`.
- Exact provider pagination limits in GitHub/GitLab/AWS/Cloudflare discovery clients (bounded sensibly, e.g., top 100 resources per call with 10s HTTP timeout).
