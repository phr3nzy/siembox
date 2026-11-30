# Siembox `v2.0.0` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (via `/boost` Delegation Routine across 4 isolated git worktrees, max 2 concurrent pipelines in Wave 2 for quota safety and zero file overlap). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver Siembox `v2.0.0` — complete work-reference scrub, unified SVG logo, verified order-of-magnitude (`5x–50x`) performance wins, tiered Local/S3/R2/K2 storage with AES-256-GCM secret vault, 5-role RBAC + tamper-evident Audit Log + Prometheus `/metrics`, GitHub/GitLab/AWS/Cloudflare Integrations, native auditable MCP Server (`/mcp` + `siembox mcp`), SRE-native `Posture` / `Service & Threat Map` / `Asset Inspector` + Guided Setup Wizard + Centered Settings Modal, refreshed `siembox.com`, and dedicated `docs.siembox.com`.

**Architecture:** 4 isolated git worktrees executed in 3 waves: Wave 1 (`v2-m1-scrub-perf-storage`), Wave 2 in parallel with zero file overlap (`v2-m2-enterprise-mcp` on `internal/`+`cmd/` AND `v2-m4-site-docs` on `site/`+`docs-site/`+`README.md`), and Wave 3 (`v2-m3-posture-settings-ui` on `web/`+`internal/api/ui/dist/` + `v2.0.0` release & deploy).

**Tech Stack:** Go 1.24+ (`chi/v5`, `modernc.org/sqlite`, `parquet-go`, `klauspost/compress/zstd`, `cobra`), React 19 + TypeScript + Vite 6/8 + Vitest, Cloudflare Workers (`wrangler`).

**Spec:** `docs/superpowers/specs/2026-11-30-siembox-v2-magnum-opus-design.md`

## Global Constraints

- Single Go binary (`CGO_ENABLED=0`) + embedded SPA (`internal/api/ui/dist/`); zero external DBs or message brokers required.
- Additive SQLite migrations only; AES-256-GCM (`enc:v1:...`) via `SIEMBOX_ENCRYPTION_KEY` or auto-generated `0600` `<DataDir>/master.key` with transparent fallback for legacy plaintext webhook rows.
- Strict `tenant_id` isolation across every table, cache key, K2 consumer, integration, MCP tool, and audit log entry.
- `audit_logs` is forever append-only (never pruned); SHA-256 chain always verifies from genesis `seq=1`; secrets and `?token=` scrubbed before hashing.
- `ScopeAgent` (`sbx_agt_`) strictly confined to `/mcp` (`403` on `/api/v1/*`, `/v1/*`, `/api/v1/auth/login`).
- Instance-wide cold storage (`local` | `s3` | `r2`) with `segments.storage_backend` read fallback; per-tenant `K2Consumer` supervisor with quota-aware backoff; async bounded `K2Producer` with `X-Siembox-Origin: k2-mirror` echo guard.
- Prometheus self-metrics on `--metrics-addr` (`127.0.0.1:9090/metrics`) + admin/token-guarded `GET /api/v1/prometheus/metrics` (never colliding with Console `/metrics` SPA).
- `ScopeReadOnlyDemo` keeps write routes, webhooks, and API keys `403`-locked while exposing seeded read-only showcase data for Integrations, Users, Audit Log, Storage Settings, and zero-network synthetic `POST /integrations/{id}/discover`.
- Exact before/after `go test -bench` numbers required proving order-of-magnitude gains across all 5 profiled subsystems.

## Review Focus

- **Work-reference zero-leak gate**: Automated grep after Milestone 1 must report `0` non-repo-URL matches for `(twig|increo|b2b-platform|b2b-mono|acme-b2b|SecurityAuditListener|merchant_member_updated|RateLimitOtpRequests|c22fa7d0-890d-44bf-b490-9d907a296834)` across all tracked files (including rebuilt `internal/api/ui/dist/`), and upgrading an existing `v1.6.1` `demo` DB must purge legacy demo rows via the `v2.0.0` reset marker. (Pinned in Task 1.)
- **Legacy local segment readability after live `Local -> S3/R2` switchover & `K2Producer` echo-loop prevention**: Switching storage backend to S3/R2 must still query pre-existing `storage_backend='local'` segments seamlessly via `CachedBlobStore` + local fallback without `ErrBlobNotFound` data loss, and `K2Consumer` must ignore records carrying `X-Siembox-Origin: k2-mirror`. (Pinned in Task 3.)
- **RBAC privilege-escalation & SiQL `audit` / `sbx_agt_` boundary enforcement**: `admin` users must receive `403` when attempting to create/edit `owner`, delete an `owner`, or mint `ScopeAdmin` keys; `viewer`/`operator`/`ScopeQuery` must receive `403` on `POST /api/v1/query` against `audit`; `sbx_agt_` keys must receive `403` on `/api/v1/*` and `/api/v1/auth/login`; MCP `siembox_run_cleanup(dry_run: false)` must reject missing, expired, wrong-tenant, or replayed `confirm_token`s. (Pinned in Tasks 4 & 6.)
- **Multi-tenant login disambiguation & AES-256-GCM legacy webhook upgrade**: Under `--single-org=false`, `POST /api/v1/auth/login` without `tenant_slug` must fail cleanly without leaking email existence; opening `meta.db` containing a pre-`v2.0.0` plaintext `alert_webhooks` row must still dispatch and upgrade cleanly to `enc:v1:...` on write. (Pinned in Task 4.)
- **Pan/zoom/fullscreen cursor-focal accuracy & equal-height `Asset Inspector` containment**: `Ctrl+wheel` zoom must stay anchored under cursor without trapping plain page scroll; `1:1` node dragging must scale by `1 / zoom`; `Asset Inspector` quick cards & metadata boxes must maintain identical height and `0px` text/horizontal overflow across `1024px`–`1920px` in real Headless Chromium. (Pinned in Task 9.)

---

## Execution Topology (3 Waves, 4 Worktrees, Max 2 Concurrent Pipelines)

| Wave | Worktree(s) & Branch(es) | Parallel Agents | Touched Paths (Zero Overlap) |
|---|---|---|---|
| **Wave 1** | `.worktrees/v2-m1-scrub-perf-storage` (`feat/v2-scrub-brand-perf-storage`) | 1 `DeepCoder` | `assets/`, `internal/{crypto,storage,siem,siql,hotring,engine,store/meta,ingest,demo,config}`, `rules/`, `deploy/`, `web/` scrub |
| **Wave 2** *(parallel)* | `.worktrees/v2-m2-enterprise-mcp` (`feat/v2-enterprise-rbac-audit-mcp-integrations`) **+** `.worktrees/v2-m4-site-docs` (`feat/v2-site-docs`) | **2 parallel `DeepCoder`s** | **M2:** `internal/{model,tenant,store/meta,integrations,mcp,api,metrics}`, `cmd/siembox/` · **M4:** `site/`, `docs-site/`, `README.md`, `.github/workflows/ci.yml` |
| **Wave 3** | `.worktrees/v2-m3-posture-settings-ui` (`feat/v2-posture-ui-onboarding-settings`) | 1 `DeepCoder` | `web/`, `internal/api/ui/dist/`, version manifests (`v2.0.0`), live release & deploy |

---

## Milestone 1: Scrub, Brand SVG, Magnitude Perf & S3/R2/K2 Storage (`feat/v2-scrub-brand-perf-storage`)

### Task 1: Canonical SVG Logo, Complete Work Scrub & `v2.0.0` Demo Reset

**Files:**
- Create: `assets/siembox-logo.svg`, `web/public/siembox-logo.svg`, `site/public/siembox-logo.svg`
- Modify: All 31 tracked scrub files from recon (`internal/demo/generator.go`, `internal/engine/command_stories_webhooks.go`, `rules/builtin/{09,27,28,29,34}_*.yml`, `internal/siem/builtin.go`, `internal/ingest/ndjson.go`, `internal/scans/parser.go`, `web/src/views/{CommandView,ScansView}.tsx`, `deploy/systemd/install.sh`, `deploy/cloudflare/{configure-tunnel.sh,tunnel-ingress.json}`, 15 test files, tracked specs/plans)

**Interfaces:**
- Produces: `assets/siembox-logo.svg`, clean generic commerce demo (`storefront-web`, `checkout-api`, `orders-db`, `session-cache`, `billing-worker`, `acme/commerce-mono`, `arn:aws:rds:eu-west-1:123456789012:db:orders-prod`), and one-time `tenant_id="demo"` reset on `v2.0.0` marker upgrade in `EnsureDemoCommandBootstrap`.

- [ ] **Step 1: Add regression test `TestDemoUpgradePurgesLegacyWorkReferences` in `internal/demo/generator_test.go`** — seeds a DB with legacy `b2b-platform-api` scan run & story without `v2.0.0` marker, runs bootstrap, asserts legacy rows purged and `checkout-api` / `storefront-web` / `orders-db` seeded idempotently.
- [ ] **Step 2: Create `assets/siembox-logo.svg` (exact decoded favicon SVG) and scrub all 31 tracked files + secondary identifiers.**
- [ ] **Step 3: Verify zero leaks & green tests** — Run `rg -in 'twig|increo|b2b-platform|b2b-mono|acme-b2b|SecurityAuditListener|merchant_member_updated|RateLimitOtpRequests|c22fa7d0-890d-44bf-b490-9d907a296834' --glob '!.git' --glob '!bin' --glob '!**/node_modules' --glob '!internal/api/ui/dist' .` (expect 0 matches) and `CGO_ENABLED=0 go test -count=1 ./...`.
- [ ] **Step 4: Commit** — `feat(brand): add dedicated SVG logo and scrub private work references across codebase`

---

### Task 2: Baseline Microbenchmarks & 5 Order-of-Magnitude Performance Overhauls

**Files:**
- Modify: `internal/storage/{index.go,parquet.go,engine.go,bench_test.go}`
- Modify: `internal/siem/{sigma.go,engine.go,bench_test.go}`
- Modify: `internal/siql/{executor.go,planner.go}` & Create: `internal/siql/bench_test.go`
- Modify: `internal/hotring/{ring.go,bench_test.go}`, `internal/engine/{coordinator.go,command_stories_webhooks.go}`, `internal/api/handlers_command.go` & Create: `internal/api/bench_command_test.go`
- Modify: `internal/store/meta/{sqlite.go,scans.go,assets.go}` & Create: `internal/store/meta/bench_test.go`

**Interfaces:**
- Produces:
  - Stack-safe `forEachTokenBytes` (`0` heap escapes verified by `go build -gcflags=-m`), projected Parquet row-group readers with lazy `Attrs` decode, bounded `.sbidx` LRU cache (64 MiB default), pooled Zstd encoders.
  - Signal + field + multi-pattern literal prefilter in `siem.Engine` bypassing regexes on benign events.
  - Typed `siql` row evaluators (zero per-row `map[string]any`), `[]byte` scratch group keys, lazy stats accumulators, parallel segment workers (`min(NumCPU, 8)`), `maxFlushedSeq` dedup.
  - `FetchTenantSpans` fixed to `ORDER BY max_ts DESC`, incremental streaming topology/RED rollup in `Coordinator`, `HotRing` secondary `traceID -> slots` index, batched single-query `ComputeAllServiceDrifts`, epoch-invalidated `singleflight` fleet cache.
  - Split SQLite RO pool (`mode=ro`) + 1-conn RW pool (`_txlock=immediate`), cached `*sql.Stmt` registry, sargable `COLLATE NOCASE` indexes, SQL `GROUP BY` `GetScanSummary`.

- [ ] **Step 1: Add missing baseline benchmarks (`BenchmarkSIQLStats50k`, `BenchmarkCommandFleet20Services`, `BenchmarkMetaConcurrentReadWrite`, `BenchmarkLookupTraceHotRing`) and record `v1.6.1` baseline output to `/tmp/v2_bench_before.txt`.**
- [ ] **Step 2: Implement the 5 performance overhauls cleanly with zero behavior regressions.**
- [ ] **Step 3: Verify `-race`, escape analysis, and order-of-magnitude gains** — Run `go test -bench=. -benchmem -benchtime=1s ./internal/... > /tmp/v2_bench_after.txt`, compare against baseline proving multi-x magnitude speedups (`ScanLogsTokenPruned4096`, `SIEMProcessLogsBenign`, `SIQLStats50k`, `CommandFleet20Services`, `LookupTraceHotRing`), and pass `CGO_ENABLED=1 go test -race -count=1 ./internal/...`.
- [ ] **Step 4: Commit** — `perf: order-of-magnitude speedups across storage scan, SIEM prefilter, SiQL, posture fleet, HotRing, and SQLite`

---

### Task 3: AES-256-GCM Secret Vault + Tiered S3/R2 Storage with LRU Range Cache + Cloudflare K2 Streams

**Files:**
- Create: `internal/crypto/vault.go`, `internal/crypto/vault_test.go`
- Modify: `internal/storage/blob.go`, `internal/storage/engine.go`, `internal/storage/compactor.go`, `internal/store/meta/sqlite.go`
- Create: `internal/storage/cache.go`, `internal/storage/cache_test.go`, `internal/ingest/k2.go`, `internal/ingest/k2_test.go`
- Modify: `internal/config/config.go`, `internal/engine/coordinator.go`

**Interfaces:**
- Produces:
  - `crypto.Vault` (`NewVault(envKey, dataDir string)`, `Encrypt(plain) string`, `Decrypt(raw) string` with `enc:v1:` envelope & legacy plaintext passthrough).
  - `BlobStore.GetRange(ctx, key, offset, length)` & `Stat(ctx, key)`; hardened `S3Store` (virtual-hosted + path style, `MaxIdleConnsPerHost=64`, STS `SessionToken`, 429/503 exponential retries, streaming `Put`); `CachedBlobStore` (local LRU disk cache + 256 KiB aligned `RangeReaderAt` footer prefetch); `segments.storage_backend` multi-backend router (`local` | `s3` | `r2`).
  - `ingest.K2Client`, `ingest.K2Consumer` (official `/subscriptions`, `/consume`, `/batches/{id}/{ack,extend,nack}`, quota-aware backoff, `X-Siembox-Origin: k2-mirror` loop skip), `ingest.K2Producer` (async bounded queue `POST /produce`), and dynamic `Coordinator` K2 supervisor.

- [ ] **Step 1: Write failing tests** (`TestVaultAutoKeyfileAndLegacyPlaintextPassthrough`, `TestCachedBlobStoreRangeReadsAndLocalToS3Switchover` *(Review Focus #2)*, `TestK2ConsumerAckExtendNackQuotaBackoffAndEchoGuard` *(Review Focus #2)*).
- [ ] **Step 2: Run failing tests** — `CGO_ENABLED=0 go test ./internal/crypto/... ./internal/storage/... ./internal/ingest/...`.
- [ ] **Step 3: Implement `vault.go`, `S3Store` hardening, `CachedBlobStore`, `segments.storage_backend` router, and `k2.go` + `Coordinator` wiring.**
- [ ] **Step 4: Run full Milestone 1 verification & merge PR #1** — `CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test -count=1 ./... && CGO_ENABLED=1 go test -race -count=1 ./...`; push `feat/v2-scrub-brand-perf-storage`, watch 4/4 CI, squash-merge to `main`.

---

## Milestone 2 (Wave 2A — Parallel): Enterprise RBAC, Audit Log, Prometheus, Integrations & MCP (`feat/v2-enterprise-rbac-audit-mcp-integrations`)

### Task 4: 5-Role Multi-User RBAC, Cached `VerifySession`, Forever-Immutable Audit Log & Prometheus `/metrics`

**Files:**
- Modify: `internal/model/siem.go`, `internal/tenant/service.go`, `internal/store/meta/sqlite.go`, `internal/store/meta/webhooks.go`, `internal/api/handlers_admin.go`, `internal/api/server.go`, `cmd/siembox/main.go`, `cmd/siemboxd/main.go`
- Create: `internal/store/meta/audit.go`, `internal/store/meta/audit_test.go`, `internal/api/handlers_users_audit.go`, `internal/api/handlers_prometheus.go`
- Modify: `internal/siql/executor.go`

**Interfaces:**
- Produces:
  - Roles `owner | admin | operator | analyst | viewer`, granular `CanQuery`, `CanTriage`, `CanOperate`, `CanAdmin`, `CanManageOwners`, `CanQueryAudit`; `ScopeAgent = "agent"` (`sbx_agt_`) strictly rejected outside `/mcp` & `/auth/login`.
  - `UNIQUE(tenant_id, email)` migration, `admin -> owner` migration, `siembox users create`, single-JOIN cached `VerifySession`, `!single_org` mandatory `tenant_slug` login, per-tenant `AllowIngest` quota enforcement.
  - Append-only SHA-256 hash-chained `audit_logs` + `GET /api/v1/admin/audit` + `GET /api/v1/admin/audit/verify` + auth-gated SiQL `audit` source.
  - Prometheus `--metrics-addr` (`127.0.0.1:9090/metrics`) + `GET /api/v1/prometheus/metrics`; encrypted `alert_webhooks` secret/URL via `crypto.Vault`.

- [ ] **Step 1: Write failing tests** (`TestRBACPrivilegeBoundaryAndSiQLAuditGate` *(Review Focus #3)*, `TestMultiTenantLoginSlugAndEncryptedLegacyWebhooks` *(Review Focus #4)*, `TestAuditHashChainTamperDetection`, `TestPrometheusListenerDoesNotCollideWithMetricsSPA`).
- [ ] **Step 2: Implement RBAC, `users` CRUD, `audit.go` + middleware, SiQL `audit` source, and Prometheus exporter.**
- [ ] **Step 3: Verify pass** — `CGO_ENABLED=0 go test -count=1 ./internal/tenant/... ./internal/store/meta/... ./internal/siql/... ./internal/api/...`.
- [ ] **Step 4: Commit** — `feat(enterprise): add 5-role RBAC, forever-immutable SHA-256 audit log, and Prometheus metrics`

---

### Task 5: Native Integrations Hub (GitHub, GitLab, AWS, Cloudflare) & Settings Persistence

**Files:**
- Create: `internal/model/integrations.go`, `internal/store/meta/integrations.go`, `internal/integrations/discover.go`, `internal/integrations/discover_test.go`, `internal/api/handlers_integrations_settings.go`
- Modify: `internal/model/command.go` (`MappingKindRepo = "repo"`), `internal/api/handlers_command.go`, `internal/api/server.go`, `internal/demo/generator.go`

**Interfaces:**
- Produces:
  - `integrations`, `tenant_settings`, `instance_settings` tables (all secrets AES-256-GCM encrypted via `crypto.Vault`).
  - `GET/POST/PATCH/DELETE /api/v1/integrations`, `POST /api/v1/integrations/{id}/discover` (live GitHub/GitLab/AWS SigV4/Cloudflare discovery + zero-network synthetic preview for `p.IsDemo`, plus R2 S3 key fields & one-click K2 Stream attachment).
  - `GET/PATCH /api/v1/settings` (storage backend switchover, per-signal retention clamped `<=` platform quota, onboarding completion state, safe manual dry-run/confirm cleanup endpoint).
  - Demo showcase seeding for synthetic integrations, demo users, and valid SHA-256 agent audit chain.

- [ ] **Step 1: Write failing tests** (`TestIntegrationsDiscoveryAndDemoZeroNetworkPreview`, `TestSettingsRetentionQuotaClampAndRepoMappingSync`).
- [ ] **Step 2: Implement discovery clients (mockable `http.Client`, SSRF-guarded custom URLs), `integrations` + `settings` handlers, and `MappingKindRepo` fleet wiring.**
- [ ] **Step 3: Verify pass** — `CGO_ENABLED=0 go test -count=1 ./internal/integrations/... ./internal/api/... ./internal/demo/...`.
- [ ] **Step 4: Commit** — `feat(integrations): add GitHub, GitLab, AWS, Cloudflare discovery, repo-service linking, and settings API`

---

### Task 6: Auditable AI-Agent Platform (MCP Server `/mcp` + `siembox mcp` Stdio + Scoped Agent Keys)

**Files:**
- Create: `internal/mcp/server.go`, `internal/mcp/server_test.go`, `cmd/siembox/mcp.go`, `cmd/siembox/mcp_test.go`
- Modify: `internal/tenant/service.go`, `internal/store/meta/sqlite.go`, `internal/api/server.go`, `internal/api/handlers_admin.go`

**Interfaces:**
- Produces:
  - `api_keys` additive columns (`agent_name`, `agent_permissions`, `expires_at`, `rate_limit_rpm`, `created_by_user_id`), batched `last_used_at`, per-key token-bucket rate limiter.
  - `POST /mcp` Streamable HTTP JSON-RPC 2.0 server (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`, CORS `Mcp-Session-Id`/`MCP-Protocol-Version`, loopback `Origin` guard) + `cmd/siembox/mcp.go` stdio bridge.
  - All 13 permission-gated MCP tools (`read`/`triage`/`ops_admin`), dry-run 5m single-use `confirm_token` for `siembox_run_cleanup`, mandatory hash-chained `audit_logs` write for every tool call.

- [ ] **Step 1: Write failing tests** (`TestAgentKeyStrictlyMCPOnlyAndRateLimited` *(Review Focus #3)*, `TestMCPToolsPermissionsDryRunConfirmTokenAndAuditChain` *(Review Focus #3)*, `TestCLIMCPStdioBridgeRoundTrip`).
- [ ] **Step 2: Implement `internal/mcp/server.go`, `cmd/siembox/mcp.go`, and `server.go` `/mcp` mount.**
- [ ] **Step 3: Run full Milestone 2 verification & merge PR #2** — `CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test -count=1 ./... && CGO_ENABLED=1 go test -race -count=1 ./...`; push `feat/v2-enterprise-rbac-audit-mcp-integrations`, watch 4/4 CI, squash-merge to `main`.

---

## Milestone 4 (Wave 2B — Parallel with M2): Stripe/Linear `site/` Refresh & Dedicated `docs.siembox.com` (`feat/v2-site-docs`)

### Task 7: Stripe/Linear-Grade `site/` Refresh + Dedicated `docs-site/` (`docs.siembox.com`) + `README.md` SVG Logo

**Files:**
- Modify: `site/index.html`, `site/src/main.ts`, `site/src/styles.css`, `README.md`, `.github/workflows/ci.yml`
- Create: `docs-site/package.json`, `docs-site/tsconfig.json`, `docs-site/vite.config.ts`, `docs-site/wrangler.jsonc`, `docs-site/index.html`, `docs-site/public/siembox-logo.svg`, `docs-site/src/{main.ts,styles.css,content.ts}`

**Interfaces:**
- Produces:
  - Refreshed `site/` using `siembox-logo.svg`, tightened `unslop-ui` copy (~40% tighter), interactive Code-to-Runtime path explorer, interactive S3/R2/K2 cost estimator, real measured benchmark strip, MCP agent audit terminal preview, and prominent `https://docs.siembox.com` link.
  - Complete searchable `docs-site/` covering all 8 guides (Install, Ingestion, S3/R2/K2 Storage, Posture & 7-Pillar Scans, Integrations, SiQL & Detection, AI Agents MCP & Audit, Enterprise Hardening) with instant `Ctrl+K` doc search and `docs-site/wrangler.jsonc` (`name: "siembox-docs"`, `docs.siembox.com`).
  - `.github/workflows/ci.yml` `matrix.dir: [web, site, docs-site]` and `README.md` embedding `assets/siembox-logo.svg`.

- [ ] **Step 1: Build `docs-site/` with all 8 engineering guides, `Ctrl+K` search, and `wrangler.jsonc`.**
- [ ] **Step 2: Refresh `site/` with Stripe/Linear craft, dedicated SVG logo, and interactive showcases; update `README.md` & `.github/workflows/ci.yml`.**
- [ ] **Step 3: Verify builds + headless Chromium check on both `site/` and `docs-site/`** — `pnpm --dir site build && pnpm --dir docs-site install && pnpm --dir docs-site build`.
- [ ] **Step 4: Push `feat/v2-site-docs`, watch CI pass, squash-merge to `main`.**

---

## Milestone 3 (Wave 3 — After M2 & M4 Merge): Posture UI Overhaul, Onboarding Wizard, Settings Modal & `v2.0.0` Release (`feat/v2-posture-ui-onboarding-settings`)

### Task 8: SRE-Native Renaming, Pan/Pinch/Zoom/Fullscreen `Service & Threat Map` & Equal-Height Expandable `Asset Inspector`

**Files:**
- Modify: `web/index.html`, `web/src/components/Icons.tsx`, `web/src/types.ts`, `web/src/api/client.ts`, `web/src/utils/router.ts`, `web/src/utils/siql.ts`, `web/src/App.tsx`, `web/src/components/TacticalGraph.tsx`, `web/src/styles/console.css`
- Create/Rename: `web/src/views/PostureView.tsx` (re-exporting/replacing `CommandView.tsx` cleanly while preserving `/command` -> `/posture` URL alias)
- Modify: `web/src/__tests__/commandView.test.tsx`, `web/src/__tests__/routingAndUx.test.tsx`

**Interfaces:**
- Produces:
  - `<SiemboxLogo />` across favicon, sidebar rail, auth & onboarding headers.
  - `/posture` (Nav `1`, chord `G+P`, `/command` seamless alias), panel titles `Service & Threat Map` and `Asset Inspector`, `<SiqlEditor />` `audit` source completions.
  - `<TacticalGraph />`: click-drag canvas pan + 2-finger touch pinch-to-move/zoom, `Ctrl+scrollwheel` cursor-focal zoom (`0.4x`–`2.2x`, plain wheel still scrolls page), top-right toolbar (`-`, `100%`, `+`, `Fit`, `Reset`, `Fullscreen`), zoom-compensated `1:1` node drag.
  - `Asset Inspector`: strict equal-height grid cards (`grid-auto-rows: 1fr`), 2-line clamp + smooth `Expand`/`Collapse` toggle (`aria-expanded`), zero border overflow.

- [ ] **Step 1: Write failing Vitest tests** (`Service & Threat Map Ctrl+wheel zoom, pan, top-right controls, fullscreen toggle, zoom-compensated drag` + `Asset Inspector equal-height expandable cards` *(Review Focus #5)* + `/command` -> `/posture` URL alias).
- [ ] **Step 2: Implement logo, SRE renaming, pan/zoom/fullscreen graph, and equal-height expandable inspector.**
- [ ] **Step 3: Verify pass** — `pnpm --dir web test --run && pnpm --dir web build`.
- [ ] **Step 4: Commit** — `feat(ui): rename to Posture / Service & Threat Map / Asset Inspector with pan-zoom-fullscreen and equal-height cards`

---

### Task 9: First-Run Guided Onboarding Wizard & Centered Global Settings Modal (`Ctrl+,`)

**Files:**
- Create: `web/src/components/SetupWizardModal.tsx`, `web/src/components/SettingsModal.tsx`, `web/src/__tests__/settingsAndWizard.test.tsx`
- Modify: `web/src/App.tsx`, `web/src/components/AuthModal.tsx`, `web/src/views/SiemView.tsx`, `web/src/styles/console.css`

**Interfaces:**
- Produces:
  - `<SetupWizardModal />`: 4-step guided first-run walkthrough (Workspace/Storage -> GitHub/GitLab/AWS/Cloudflare Integrations & repo-service linking -> Team Users/RBAC & AI Agent MCP key -> Verify & Launch).
  - `<SettingsModal />`: centered modal (`Ctrl+,` / `Cmd+,` + sidebar button, `/settings` alias) with 7 sections: Alerts & Webhooks, Connected Repos, Cloud & Edge, Storage & Retention (with cost estimator + dry-run/confirm cleanup), Users & Permissions (RBAC), AI Agents & Audit Trail (MCP config copy + live Audit table + Verify Chain Integrity), API Keys.
  - `AuthModal`: conditional Workspace Slug field when `!single_org`.

- [ ] **Step 1: Write failing Vitest tests in `web/src/__tests__/settingsAndWizard.test.tsx`** — tests 4-step wizard progression, `Ctrl+,` centered Settings modal opening all 7 tabs, RBAC role edits, MCP key minting + audit chain verification, retention/dry-run cleanup, and read-only demo showcase mode (with webhooks/keys locked).
- [ ] **Step 2: Implement `SetupWizardModal.tsx`, `SettingsModal.tsx`, and `App.tsx` / `AuthModal.tsx` wiring.**
- [ ] **Step 3: Verify pass** — `pnpm --dir web test --run && pnpm --dir web build`.
- [ ] **Step 4: Commit** — `feat(ui): add First-Run Guided Setup Wizard and centered Global Settings Modal (Ctrl+,)`

---

### Task 10: Chromium Multi-Viewport Audit, Real Benchmark Update on `site/`, `v2.0.0` Release & Live Deploy

**Files:**
- Modify: `Makefile`, `cmd/siembox/main.go`, `cmd/siemboxd/main.go`, `web/package.json`, `site/package.json`, `docs-site/package.json`, `web/src/App.tsx`, `site/src/main.ts` (embed real verified `v2.0.0` benchmark deltas)
- Rebuild: `internal/api/ui/dist/`

- [ ] **Step 1: Update `v2.0.0` version manifests, embed real measured `v1.6.1 -> v2.0.0` benchmark numbers into `site/` and `docs-site/`, rebuild `internal/api/ui/dist/` + `bin/siembox{,d}`.**
- [ ] **Step 2: Run full Go (`-race`), Vitest, and real Headless Chromium CDP audit** across `1024x900`, `1280x900`, `1440x950`, `1920x1080` on `/posture`, `Service & Threat Map` (`Ctrl+wheel` zoom, pan, fullscreen, node drag), `Asset Inspector` equal-height card measurement, `SettingsModal` (`Ctrl+,`), `SetupWizardModal`, `site/`, and `docs-site/` (`0px` overflow, `0` console/page errors).
- [ ] **Step 3: Push `feat/v2-posture-ui-onboarding-settings`, watch all CI checks (`go`, `web (web)`, `web (site)`, `web (docs-site)`, `docker`), squash-merge to `main`.**
- [ ] **Step 4: Tag & push `v2.0.0`, deploy BOTH `siembox.com` (`site/`) AND `docs.siembox.com` (`docs-site/`) live via `npx wrangler deploy`, compile final `bin/siembox{,d}` (`v2.0.0`) on `main`, and deploy/handoff systemd cutover.**

---

## Self-Review Checklist (Completed)

1. **Spec coverage**: Every requirement from `2026-11-30-siembox-v2-magnum-opus-design.md` (work scrub, SVG logo, 5 perf bottlenecks, S3/R2/LRU/K2, AES-256-GCM vault, 5-role RBAC, immutable Audit Log, Prometheus `/metrics`, 4 Integrations, MCP `/mcp` + `siembox mcp` + dry-run confirm, Posture/Map/Inspector UI, Setup Wizard, Settings Modal, `site/`, `docs-site/`, `v2.0.0` release) maps directly to Tasks 1–10.
2. **Step scan**: Each task defines exact files, Interfaces, named tests pinning all 5 Review Focus edge cases, and concrete commands.
3. **Zero overlap in Wave 2**: M2 (`internal/`, `cmd/`) and M4 (`site/`, `docs-site/`, `README.md`, `.github/workflows/ci.yml`) touch strictly disjoint directories — zero merge conflicts.
4. **Quota safety**: Max 2 concurrent `DeepCoder` pipelines across 3 waves (4 worktrees total).
