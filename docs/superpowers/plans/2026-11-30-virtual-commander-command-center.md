# Virtual Commander: Code-to-Runtime Command Center Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans (and `/boost` Delegation Routine with isolated git worktrees) to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver Siembox `v1.6.0` — a unified Code-to-Runtime Command Center fusing 7-pillar security posture (SAST, DAST, SCA, Secrets, IaC, Cloud Misconfig, WAF) with offending `LoC` code excerpts, strict container image digest drift, persistent behavioral anomaly baselines, automated kill-chain Attack Stories, Toxic Combination scoring, and SSRF-safe tenant alert webhooks.

**Architecture:** Three stacked, independently testable worktree PRs against protected `main` (`feat/command-posture-assets`, `feat/command-stories-anomalies-webhooks`, `feat/command-center-ui`). All persistence uses additive SQLite migrations (`modernc.org/sqlite`, `CGO_ENABLED=0`) with strict `tenant_id` isolation, debounced runtime extraction off hot ingest paths, and progressive section-loaded React views with bidirectional URL routing.

**Tech Stack:** Go 1.24+ (`chi/v5`, `modernc.org/sqlite`, `cobra`), React 19 + TypeScript + Vite 6 + Vitest, custom SVG `TacticalGraph` (`1:1` pointer drag + obstacle deflection).

**Spec:** `docs/superpowers/specs/2026-11-30-virtual-commander-command-center-design.md`

## Global Constraints

- Single Go binary (`CGO_ENABLED=0` buildable) and embedded SPA (`internal/api/ui/dist/`); zero external DBs, brokers, or paid APIs.
- Additive SQLite migrations only (`CREATE TABLE IF NOT EXISTS`, guarded `ALTER TABLE ... ADD COLUMN`) preserving existing `/var/lib/siembox/meta.db` data.
- Strict `tenant_id` isolation across every table, baseline, asset, mapping, story, query, and webhook.
- All persisted `code_snippet` excerpts pass secret redaction (max 1,024 bytes); never persist raw credentials.
- All outbound alert webhooks route through `siem.NewSafeWebhookClient` (DNS-pinning SSRF protection); all `/api/v1/admin/webhooks` routes enforce `requireMutate` (`ScopeAdmin`-only) and mask secrets + Slack/Discord bearer URL paths on `GET`.
- `ScopeReadOnlyDemo` receives `403` on all mutating routes (`PATCH /command/stories/{id}`, `POST .../promote`, `POST /command/baselines/trust`, `POST/DELETE /command/mappings`, `/admin/webhooks`).
- UI craft: progressive section loading, geometry-matched zero-CLS skeletons, `formatCompactCount` (`1.4k`, `1.29m`), `0px` horizontal clipping across `1024px`–`1920px`, GPU-only sub-250ms motion (`prefers-reduced-motion` honored), `/` stays Overview, `/command` added as Nav `1` (chord `G+V`).
- Isolated git worktrees per milestone PR; `CGO_ENABLED=0 go vet ./...`, `CGO_ENABLED=0 go test -count=1 ./...`, `CGO_ENABLED=1 go test -race -count=1 ./...`, `pnpm --dir web test --run`, and all 4 GitHub CI checks pass before merging.

## Review Focus

- **Unredacted secrets inside multi-line `code_snippet` or `--attach-source`**: Input containing `AWS_SECRET_ACCESS_KEY=...`, Stripe `sk_live_...`, or PEM blocks in Semgrep/Gitleaks/SARIF/Checkov/CLI snippets must never persist raw credential substrings in SQLite or return them over `/api/v1/command/assets/*`. (Pinned in Task 2.)
- **Drained ECS tasks and feature-branch CI scans poisoning production drift**: Stopped rolling-deploy containers silent `>15m` must not flag a service `drifted`/`unscanned`, and PR/feature-branch container scans must not overwrite authoritative `main`/prod passing digest verification. (Pinned in Task 3.)
- **Cross-service attack chains vs. unrelated scanners on the same endpoint**: Multi-hop traces (`WAF -> web -> api -> redis`) with different actors/tactics must fuse via `trace_id`, actor-less post-compromise anomalies (`egress_first_seen`, `tls_issuer_change`) must attach to active stories on the same service, static `ci_security_scan` signals must never spawn runtime stories, and two distinct external attacker IPs hitting the same endpoint must never merge into one story. (Pinned in Task 5.)
- **SSRF & bearer-URL leakage on Alert Webhooks**: `POST /api/v1/admin/webhooks` targeting loopback/RFC1918/IMDS (`169.254.169.254`) must be rejected when `--allow-private-webhooks` is false; `GET /api/v1/admin/webhooks` must return `403` for demo/query tokens and mask Slack/Discord path tokens and PagerDuty routing keys for admins. (Pinned in Task 6.)
- **Slash-bearing AWS ARNs & deep-link reload on `/command`**: Direct navigation or hard refresh to `/command?asset=datastore:arn:aws:rds:eu-west-1:123456789012:db:twig-prod` or `/command?story=<id>&range=7d` must decode cleanly through Chi wildcard routing, open the right-hand Tactical Dossier / Kill-Chain Timeline with `0px` horizontal table overflow across `1024px`–`1920px`, and restore prior state on Browser Back. (Pinned in Tasks 7 & 9.)

---

## File Structure

**Milestone 1 (`feat/command-posture-assets`)**
- Modify: `internal/model/scans.go` — add `FindingCategoryDAST`, `FindingCategoryMisconfig`, `CodeSnippet`, `SnippetStartLine`, `EndpointURL`, `ResourceID`, `Remediation`, `LifecycleStatus` (native payload status), `ScanRun.ArtifactType`.
- Create: `internal/model/command.go` — structs for `RuntimeAsset`, `ObservedDestination`, `ObservedTLSIssuer`, `WAFHourlyStat`, `AssetMapping`, `DriftVerdict`, `TenantBaseline`, `AttackStory`, `StoryEvent`, `ToxicCombination`, `ToxicFactor`, `AlertWebhook`.
- Modify: `internal/store/meta/sqlite.go` — additive migrations for `scan_findings` / `scan_runs` columns plus `runtime_assets`, `waf_hourly_stats`, `asset_mappings`, `tenant_baselines`, `attack_stories`, `alert_webhooks` tables & indexes.
- Modify: `internal/store/meta/scans.go` — native ASFF/Prowler resolution, scoped non-repo reconciliation (`scanner, target, environment`), `LatestAuthoritativeContainerScan`, persist new columns.
- Create: `internal/store/meta/assets.go`, `internal/store/meta/assets_test.go` — CRUD & pruning for `runtime_assets`, `waf_hourly_stats`, `asset_mappings`, and strict drift computation.
- Modify: `internal/scans/parser.go`, `internal/scans/parser_test.go` — secret-masked snippet extraction across Semgrep/SARIF/Trivy/Gitleaks; native parsers for Nuclei JSON/JSONL, OWASP ZAP JSON, Checkov JSON, Prowler JSON/OCSF, AWS Security Hub ASFF; per-format `reconcile` defaults.
- Modify: `internal/ingest/scan.go`, `cmd/siembox/scan.go`, `cmd/siembox/scan_test.go` — CLI `--attach-source` bounded ±3-line local snippet reader with redaction + envelope pass-through.
- Modify: `internal/ingest/ndjson.go` — extract `Host` from AWS WAFv2 `httpRequest.headers` array and unify `waf.action` / `waf.webacl` aliases.
- Modify: `internal/engine/coordinator.go` — debounced 5s async `runtime_assets` + `waf_hourly_stats` tracker off hot ingest paths and SQLite row pruning in `maintenanceLoop`.

**Milestone 2 (`feat/command-stories-anomalies-webhooks`)**
- Create: `internal/store/meta/baselines.go` — `tenant_baselines` persistence (`baseline|anomalous|trusted`), warm-up event counters, trust updates.
- Create: `internal/siem/anomaly.go`, `internal/siem/anomaly_test.go` — 4 behavioral detectors (`egress_first_seen`, `tls_issuer_change`, `unscanned_image_drift`, `waf_to_origin_penetration`) with 1h cooldown & `image_digest` warm-up bypass.
- Modify: `internal/config/config.go` — `AnomalyWarmupEvents` (default `50`), `AnomalyWarmupDuration` (default `10m`).
- Create: `internal/store/meta/stories.go`, `internal/siem/stories.go`, `internal/siem/stories_test.go` — kill-chain Story Engine clustering, `ci_security_scan` exclusion, `false_positive` 24h suppression + auto-benign/trust, idempotent `PromoteStoryToCase`.
- Create: `internal/store/meta/webhooks.go`, `internal/api/handlers_webhooks.go` & modify `internal/siem/webhook.go`, `internal/siem/webhook_test.go` — persisted `alert_webhooks`, Slack/Discord/PagerDuty/Generic formatters, URL masking, bounded async dispatcher, admin-only CRUD + test endpoint.
- Create: `internal/api/handlers_command.go`, `internal/api/command_test.go` & modify `internal/api/server.go` — `/api/v1/command/{sitrep,graph,assets/*,stories,stories/{id},stories/{id}/promote,baselines/trust,mappings}` + 2-hop Toxic Combination scorer.
- Modify: `internal/siql/executor.go` — `stories` SiQL source + `endpoint_url`, `resource_id`, `has_snippet` fields on `findings`.
- Modify: `internal/demo/generator.go`, `internal/demo/generator_test.go` — `v1.6.0` idempotent Virtual Commander demo (`twig` fleet, 7-pillar findings with `LoC` snippets, image drift, rogue TLS CA, 2 Attack Stories, 3 Toxic Combinations, `asset_mappings`).

**Milestone 3 (`feat/command-center-ui`)**
- Modify: `web/src/types.ts`, `web/src/api/client.ts`, `web/src/utils/router.ts`, `web/src/utils/siql.ts`, `web/src/App.tsx` — `/command` route (`Nav 1`, chord `G+V`, `?asset=&story=&focus=&range=`), `/siem/webhooks` tab, `stories` SiQL completions.
- Create: `web/src/components/TacticalGraph.tsx`, `web/src/views/CommandView.tsx`, `web/src/__tests__/commandView.test.tsx` — Sitrep Strip, Code-to-Runtime Tactical Graph, Pinned Tactical Dossier with highlighted `LoC` block + "Trust in Baseline", Attack Story Kill-Chain Timeline, Asset Mappings modal, Toxic Combinations & Stories tables.
- Modify: `web/src/views/SiemView.tsx`, `web/src/components/Skeleton.tsx`, `web/src/styles/console.css` — Admin Webhooks sub-tab with Send Test Sitrep, Command skeletons & responsive zero-clipping CSS.
- Modify: `site/src/main.ts`, `Makefile`, `cmd/siembox/main.go`, `cmd/siemboxd/main.go`, `web/package.json`, `site/package.json`, `internal/api/ui/dist/` — `v1.6.0` SemVer bump, embedded UI rebuild, site refresh.

---

## Milestone 1: Posture Expansion, LoC Snippets, Runtime Assets & Drift (`feat/command-posture-assets`)

### Task 1: Scan Model Additions, Additive SQLite Schema & Native/Scoped Reconciliation

**Files:**
- Modify: `internal/model/scans.go`
- Create: `internal/model/command.go`
- Modify: `internal/store/meta/sqlite.go`
- Modify: `internal/store/meta/scans.go`
- Test: `internal/store/meta/sqlite_test.go`

**Interfaces:**
- Produces:
  - `model.FindingCategoryDAST`, `model.FindingCategoryMisconfig`
  - `model.ScanFinding` fields: `CodeSnippet`, `SnippetStartLine`, `EndpointURL`, `ResourceID`, `Remediation`, `IncomingStatus`
  - `model.ScanRun.ArtifactType` (`"container" | "filesystem" | "repo" | "dast" | "cloud"`)
  - `model.RuntimeAsset`, `model.WAFHourlyStat`, `model.AssetMapping`, `model.DriftVerdict`, `model.TenantBaseline`, `model.AttackStory`, `model.StoryEvent`, `model.ToxicCombination`, `model.ToxicFactor`, `model.AlertWebhook`
  - `(*meta.Store).LatestAuthoritativeContainerScan(ctx context.Context, tenantID, service, env string) (*model.ScanRun, error)`
  - `(*meta.Store).HasContainerScanForDigest(ctx context.Context, tenantID, service, env, digest string) (*model.ScanRun, error)`

- [ ] **Step 1: Write failing tests in `internal/store/meta/sqlite_test.go`**
  - `TestScanMigrationAndNativeASFFResolution`: opens a DB, runs migrations twice (idempotency check), inserts an open `asff` finding (`CodeSnippet`, `SnippetStartLine`, `EndpointURL`, `ResourceID`, `Remediation`), then ingests a second batch with `reconcile=false` and `IncomingStatus: model.FindingStatusResolved` (and another with `FindingStatusFalsePositive`); assert matching fingerprint transitions to `resolved` / `false_positive` without touching unrelated open findings.
  - `TestNonRepoNucleiScopedReconciliation`: ingests two `nuclei` runs with `repo=""`, `target="https://api.acme.test"`, `environment="prod"` — first with `reconcile=false` (keeps existing findings), second with `reconcile=true` (auto-resolves absent findings ONLY for `(scanner="nuclei", target="https://api.acme.test", environment="prod")` without resolving `staging` or `prowler` findings).
- [ ] **Step 2: Run failing tests**
  - Run: `CGO_ENABLED=0 go test -v -run 'TestScanMigrationAndNativeASFFResolution|TestNonRepoNucleiScopedReconciliation' ./internal/store/meta/...`
  - Expected: FAIL (missing fields/methods).
- [ ] **Step 3: Implement model types, additive migrations, and updated `RecordScanRunWithGate`**
  - Add constants & fields to `internal/model/scans.go` and domain structs to `internal/model/command.go`.
  - Add guarded `ALTER TABLE` column helpers and `CREATE TABLE IF NOT EXISTS` statements for `runtime_assets`, `waf_hourly_stats`, `asset_mappings`, `tenant_baselines`, `attack_stories`, `alert_webhooks` in `internal/store/meta/sqlite.go`.
  - Update `RecordScanRunWithGate` in `internal/store/meta/scans.go` to persist the 5 new columns, handle `IncomingStatus` (`resolved`/`false_positive`), and allow scoped `(tenant_id, scanner, target, environment)` reconciliation when `reconcile && run.Repo == "" && run.Target != ""`. Implement `LatestAuthoritativeContainerScan` & `HasContainerScanForDigest` filtering `artifact_type = 'container'` (or `image_digest != ''`), matching `environment` (or `branch IN ('main','master')` when `env == ""`).
- [ ] **Step 4: Run tests to verify pass**
  - Run: `CGO_ENABLED=0 go test -count=1 ./internal/store/meta/...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add internal/model/ internal/store/meta/ && git commit -m "feat(meta): add v1.6 command center schema, scan snippet fields, and native ASFF/DAST reconciliation"`

---

### Task 2: Nuclei, ZAP, Checkov, Prowler, ASFF Parsers, Redacted `LoC` Snippets & CLI `--attach-source`

**Files:**
- Modify: `internal/scans/parser.go`
- Modify: `internal/scans/parser_test.go`
- Modify: `internal/ingest/scan.go`
- Modify: `cmd/siembox/scan.go`
- Modify: `cmd/siembox/scan_test.go`

**Interfaces:**
- Consumes: Task 1 `model.ScanFinding` fields, `model.FindingCategoryDAST`, `model.FindingCategoryMisconfig`, `model.ScanRun.ArtifactType`.
- Produces:
  - `scans.RedactCodeSnippet(raw string, maxBytes int) string` (masks AWS keys `AKIA...`, `AWS_SECRET_ACCESS_KEY`, Stripe `sk_live_`/`rk_live_`, GitHub `ghp_`/`gho_`, JWT/Bearer tokens, `password=`/`token=`/`secret=` assignments, and PEM blocks; truncates cleanly to `<= 1024` bytes).
  - `scans.Parse(...)` supporting auto-detection & explicit formats `"nuclei"`, `"zap"`, `"checkov"`, `"prowler"`, `"asff"` alongside `"trivy"`, `"semgrep"`, `"gitleaks"`, `"sarif"`, setting `ArtifactType` (`container` for Trivy image scans, `dast` for Nuclei/ZAP, `cloud` for Prowler/ASFF) and `reconcile = false` default for `nuclei|zap|prowler|asff`.
  - CLI `siembox scan upload --attach-source` flag attaching redacted ±3-line excerpts via upload envelope.

- [ ] **Step 1: Write failing tests in `internal/scans/parser_test.go` and `cmd/siembox/scan_test.go`**
  - `TestParseNucleiZAPCheckovProwlerASFF`: fixture tests asserting exact `Category`, `Severity`, `EndpointURL`, `ResourceID`, `Remediation`, `CodeSnippet`, `SnippetStartLine`, `IncomingStatus` (including ASFF `ARCHIVED`/`PASSED`/`SUPPRESSED` and Prowler `PASS` -> `resolved`), deterministic fingerprints, and `reconcile == false` defaults for `nuclei|zap|prowler|asff`.
  - `TestCodeSnippetRedactionNeverLeaksSecrets` *(Review Focus #1)*: passes multi-line snippets containing `AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`, `sk_live_51H...`, `ghp_...`, and `-----BEGIN PRIVATE KEY-----` through Semgrep, Gitleaks, Checkov, and `scans.RedactCodeSnippet`; asserts zero raw secret substrings survive and length `<= 1024`.
  - `TestCLIScanUploadAttachSourceRedactsAndSendsSnippets`: writes a temp TypeScript file + Semgrep report with `"requires login"`, runs `siembox scan upload --attach-source` against an `httptest.Server`, verifies ±3 lines around `start_line` are sent redacted in the envelope.
- [ ] **Step 2: Run failing tests**
  - Run: `CGO_ENABLED=0 go test -v -run 'TestParseNuclei|TestCodeSnippetRedaction|TestCLIScanUploadAttachSource' ./internal/scans/... ./cmd/siembox/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement parsers, `RedactCodeSnippet`, envelope snippet merging, and `--attach-source`**
  - Add `RedactCodeSnippet` and snippet/remediation extraction to existing Semgrep/SARIF/Trivy/Gitleaks parsers in `internal/scans/parser.go`.
  - Add `parseNuclei`, `parseZAP`, `parseCheckov`, `parseProwler`, `parseASFF` and format auto-detection.
  - Update `internal/ingest/scan.go` to accept optional `snippets` map (`fingerprint -> {code_snippet, snippet_start_line}`) in the JSON envelope and always re-run `scans.RedactCodeSnippet` server-side.
  - Add `--attach-source` flag to `cmd/siembox/scan.go`.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `CGO_ENABLED=0 go test -count=1 ./internal/scans/... ./internal/ingest/... ./cmd/siembox/...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add internal/scans/ internal/ingest/scan.go cmd/siembox/ && git commit -m "feat(scans): add Nuclei, ZAP, Checkov, Prowler, ASFF parsers, redacted LoC snippets, and CLI --attach-source"`

---

### Task 3: Live Runtime Assets, Windowed WAF Stats, Asset Mappings, Strict Drift & Pruning

**Files:**
- Create: `internal/store/meta/assets.go`
- Create: `internal/store/meta/assets_test.go`
- Modify: `internal/ingest/ndjson.go`
- Modify: `internal/engine/coordinator.go`
- Test: `internal/engine/wal_compat_test.go` (or create `internal/engine/assets_test.go`)

**Interfaces:**
- Consumes: Task 1 `model.RuntimeAsset`, `model.WAFHourlyStat`, `model.AssetMapping`, `model.DriftVerdict`, `LatestAuthoritativeContainerScan`, `HasContainerScanForDigest`.
- Produces:
  - `(*meta.Store).UpsertRuntimeAssetsBatch(ctx context.Context, assets []model.RuntimeAsset) error`
  - `(*meta.Store).ListActiveRuntimeAssets(ctx context.Context, tenantID string, nowNS int64) ([]model.RuntimeAsset, error)` (active containers `<= 15m`, other assets `<= 24h`)
  - `(*meta.Store).RecordWAFHourlyDeltas(ctx context.Context, deltas []model.WAFHourlyStat) error`
  - `(*meta.Store).QueryWAFStatsWindow(ctx context.Context, tenantID string, sinceNS int64) ([]model.WAFHourlyStat, error)`
  - `(*meta.Store).ListAssetMappings / UpsertAssetMapping / DeleteAssetMapping` & `(*meta.Store).ResolveMappedAsset(ctx context.Context, tenantID, matchKind, rawValue string) (assetType, assetID string, ok bool)`
  - `(*meta.Store).ComputeServiceDrift(ctx context.Context, tenantID, service string, nowNS int64) (model.DriftVerdict, error)`
  - `(*meta.Store).PruneCommandState(ctx context.Context, nowNS int64) error` (containers `>7d`, WAF hourly & closed stories `>30d`)

- [ ] **Step 1: Write failing tests in `internal/store/meta/assets_test.go` and `internal/engine/assets_test.go`**
  - `TestAssetMappingsPrecedenceAndAWSWAFHostExtraction`: verifies explicit `asset_mappings` (`cloud_arn_prefix`, `waf_host`, `waf_webacl`, `dast_host`) override heuristics, and verifies `internal/ingest/ndjson.go` extracts `Host` from AWS WAFv2 `httpRequest.headers` JSON array (`[{"name":"Host","value":"api.twig.app"}]`) into `attrs["http.host"]`.
  - `TestStrictImageDriftIgnoresDrainedContainersAndPRScans` *(Review Focus #2)*: creates an active container (`last_seen = now - 2m`) with passing `main`/`prod` container scan (`verified`), adds a drained old container (`last_seen = now - 20m`) with an unscanned digest AND a feature-branch (`branch="feat/wip"`) container scan with a newer digest — asserts `ComputeServiceDrift` still returns `verified`. Then switches active container to a `gate_failed=true` digest (asserts `drifted`), an older superseded digest (asserts `drifted`), and an unknown digest (asserts `unscanned`).
  - `TestMaintenanceLoopPrunesExpiredCommandState`: verifies `PruneCommandState` deletes inactive `container` rows `>7d`, `waf_hourly_stats >30d`, and closed `attack_stories >30d` while keeping active rows intact.
- [ ] **Step 2: Run failing tests**
  - Run: `CGO_ENABLED=0 go test -v -run 'TestAssetMappings|TestStrictImageDrift|TestMaintenanceLoopPrunes' ./internal/store/meta/... ./internal/engine/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `assets.go`, AWS WAFv2 `Host` parsing, and debounced `Coordinator` asset/WAF flush**
  - Implement `internal/store/meta/assets.go` methods + strict worst-case container rollup (`unscanned > drifted > verified > unknown`).
  - Update `internal/ingest/ndjson.go` to parse `Host` from AWS WAFv2 `httpRequest.headers` slice and set unified `waf.action` + `waf.webacl` attributes.
  - Add lock-light in-memory pending buffers on `Coordinator` (flushed every 5s and on `Close()`) extracting `service`, `container` (`container.id`/`aws.ecs.task.arn`/`container.image.digest`), `host`, `datastore` (`db.system`/`db.name`), `waf` (`waf.action`), `observed_hosts`, `observed_egress`, and `observed_tls_issuers`, and call `PruneCommandState` inside `maintenanceLoop`.
- [ ] **Step 4: Run full Milestone 1 verification (including `-race`)**
  - Run: `CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test -count=1 ./... && CGO_ENABLED=1 go test -race -count=1 ./internal/...`
  - Expected: PASS (0 races, 0 failures).
- [ ] **Step 5: Commit Milestone 1 and open/merge PR #1**
  - Push `feat/command-posture-assets`, open PR, wait for 4/4 CI green, squash-merge to `main`.

---

## Milestone 2: Behavioral Anomalies, Attack Stories, Webhooks, Command API & Demo (`feat/command-stories-anomalies-webhooks`)

### Task 4: Persistent Behavioral Baselines & 4 Early-Warning Anomaly Detectors

**Files:**
- Create: `internal/store/meta/baselines.go`
- Create: `internal/siem/anomaly.go`
- Create: `internal/siem/anomaly_test.go`
- Modify: `internal/config/config.go`
- Modify: `internal/engine/coordinator.go`

**Interfaces:**
- Consumes: Task 1 `tenant_baselines` table, Task 3 `ComputeServiceDrift` / `HasContainerScanForDigest`.
- Produces:
  - `(*meta.Store).GetBaseline / UpsertBaseline / TrustBaseline / ListBaselinesForScope`
  - `siem.NewAnomalyDetector(meta *meta.Store, warmupEvents int, warmupDur time.Duration) *siem.AnomalyDetector`
  - `(*siem.AnomalyDetector).ObserveLog(ctx, tenantID, logRec) []model.SecuritySignal`
  - `(*siem.AnomalyDetector).ObserveSpan(ctx, tenantID, spanRec) []model.SecuritySignal`
  - `config.Config.AnomalyWarmupEvents` (default `50`), `config.Config.AnomalyWarmupDuration` (default `10 * time.Minute`)

- [ ] **Step 1: Write failing tests in `internal/siem/anomaly_test.go`**
  - `TestEgressAndTLSIssuerUnblessedUntilTrusted`: feeds 50 warm-up events for `b2b-platform-api` (asserting 0 alerts during warm-up), then sends a novel egress host (`45.155.205.42`) and rogue TLS CA on upstream `payments.vendor.com|CN=Rogue-CA`: asserts `siembox-anomaly-egress-first-seen` and `siembox-anomaly-tls-issuer-change` fire once, suppress during 1h cooldown while incrementing `hit_count`, re-fire after 1h because `state == "anomalous"`, and stop firing permanently once `TrustBaseline` transitions `state == "trusted"`. Also verifies `CN=Let's Encrypt` trusted on `upstream-a` still alerts if substituted on `upstream-b` when `upstream-b` only saw `CN=DigiCert`.
  - `TestImageDriftBypassesWarmupAndWAFPenetrationFires`: verifies a brand-new service with 0 prior warm-up events immediately fires `siembox-anomaly-unscanned-image-drift` for unscanned, `gate_failed=true`, or stale rolled-back digests; and verifies `waf.action=BLOCK` followed within 10m by an `ERROR` span from the same `src_ip` fires `siembox-anomaly-waf-to-origin-penetration`.
- [ ] **Step 2: Run failing tests**
  - Run: `CGO_ENABLED=0 go test -v -run 'TestEgressAndTLSIssuer|TestImageDriftBypasses' ./internal/siem/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `baselines.go`, `anomaly.go`, config defaults, and `Coordinator` wiring**
  - Implement in-memory cached + SQLite-backed `AnomalyDetector` keyed by `scope_key = service` (fallback `host`).
  - Wire into `Coordinator.IngestLogs` / `IngestSpans` so emitted anomaly `SecuritySignal`s persist into `signals`, update Entity Risk, feed the Story Engine, and trigger alert webhooks.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `CGO_ENABLED=0 go test -count=1 ./internal/siem/... ./internal/config/... ./internal/store/meta/...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add internal/store/meta/baselines.go internal/siem/anomaly* internal/config/config.go internal/engine/coordinator.go && git commit -m "feat(siem): add persistent behavioral baselines and 4 early-warning anomaly detectors"`

---

### Task 5: Automated Live Attack Stories Engine, Kill-Chain Clustering & Case Promotion

**Files:**
- Create: `internal/store/meta/stories.go`
- Create: `internal/siem/stories.go`
- Create: `internal/siem/stories_test.go`

**Interfaces:**
- Consumes: Task 1 `attack_stories` table, Task 4 `TrustBaseline`, existing `meta.Store.CreateCase` / `UpdateSignalStatus`.
- Produces:
  - `(*meta.Store).UpsertAttackStory / ListAttackStories / GetAttackStory / UpdateAttackStoryStatus / IsStoryClusterSuppressed`
  - `siem.NewStoryCorrelator(meta *meta.Store) *siem.StoryCorrelator`
  - `(*siem.StoryCorrelator).IngestSignal(ctx context.Context, sig model.SecuritySignal, linkedFindings []model.ScanFinding, wafEvents []model.StoryEvent, downstreamDatastores []string) (*model.AttackStory, bool, error)` (bool = newly created or severity escalated)
  - `(*siem.StoryCorrelator).UpdateStatus(ctx context.Context, tenantID, storyID, status string) (*model.AttackStory, error)`
  - `(*siem.StoryCorrelator).PromoteToCase(ctx context.Context, tenantID, storyID, assignee string) (*model.Case, error)`

- [ ] **Step 1: Write failing tests in `internal/siem/stories_test.go`**
  - `TestStoryClusteringFusesTraceAndAnomaliesNeverMergesDistinctActors` *(Review Focus #3)*:
    1. Emits 3 signals across `b2b-platform-web` (`ip:198.51.100.140`, `TA0001`), `b2b-platform-api` (`user:usr_compromised_09`, `TA0004`), and `elasticache-redis` (`host:redis-prod-01`, `TA0040`) sharing `trace_id="tr-chain-1"` -> asserts all 3 fuse into **1** Attack Story.
    2. Emits an actor-less `egress_first_seen` anomaly (`TA0011`) on `b2b-platform-api` -> asserts it attaches to that same story.
    3. Emits a static `ci_security_scan` signal (rule #31) -> asserts it is excluded and spawns 0 stories.
    4. Emits a signal from a distinct attacker `ip:203.0.113.99` hitting `b2b-platform-web` (`TA0001`) -> asserts a **separate** 2nd story is created (never merged with `198.51.100.140`).
  - `TestStoryFalsePositiveSuppressionContainedReopenAndIdempotentPromote`: marks story `false_positive` -> asserts `suppressed_until` blocks duplicate story creation for 24h, marks constituent signals `benign`, and trusts constituent anomaly baseline; marks another story `contained` -> verifies renewed attack opens a fresh story; calls `PromoteToCase` twice -> verifies idempotent return of the same `case_id`.
- [ ] **Step 2: Run failing tests**
  - Run: `CGO_ENABLED=0 go test -v -run 'TestStoryClustering|TestStoryFalsePositive' ./internal/siem/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `internal/store/meta/stories.go` and `internal/siem/stories.go`**
  - Implement ordered kill-chain MITRE sorting, timeline deduplication, and `UpdateStatus` / `PromoteToCase` transactional updates.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `CGO_ENABLED=0 go test -count=1 ./internal/siem/... ./internal/store/meta/...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add internal/store/meta/stories.go internal/siem/stories* && git commit -m "feat(siem): add kill-chain Attack Stories correlator, suppression, and idempotent case promotion"`

---

### Task 6: Persisted Alert Webhooks, Multi-Provider Formatters & Admin-Only Masked CRUD

**Files:**
- Create: `internal/store/meta/webhooks.go`
- Create: `internal/api/handlers_webhooks.go`
- Modify: `internal/siem/webhook.go`
- Modify: `internal/siem/webhook_test.go`
- Modify: `internal/api/server.go`

**Interfaces:**
- Consumes: Task 1 `alert_webhooks` table, existing `siem.NewSafeWebhookClient`.
- Produces:
  - `(*meta.Store).CreateAlertWebhook / ListAlertWebhooks / DeleteAlertWebhook / RecordWebhookDelivery`
  - `siem.MaskWebhookURL(provider, rawURL string) string`
  - `(*siem.WebhookDispatcher).DispatchEvent(ctx context.Context, target model.AlertWebhook, eventType string, payload any) (int, error)` (formats Slack Block Kit, Discord embed, PagerDuty Events v2, Generic HMAC-SHA256 JSON)
  - Routes (all `requireMutate`): `GET/POST /api/v1/admin/webhooks`, `DELETE /api/v1/admin/webhooks/{id}`, `POST /api/v1/admin/webhooks/{id}/test`.

- [ ] **Step 1: Write failing tests in `internal/siem/webhook_test.go` and `internal/api/server_test.go`**
  - `TestWebhookAdminOnlySSRFBlockAndBearerURLMasking` *(Review Focus #4)*: verifies `GET /api/v1/admin/webhooks` returns `403` for `ScopeReadOnlyDemo` and `ScopeQuery`; `POST` with `http://169.254.169.254/latest/meta-data/` or `http://127.0.0.1:9999` returns `400` when `AllowPrivateWebhooks == false`; `POST` with Slack URL `https://hooks.slack.com/services/T12345/B67890/SuperSecretToken` succeeds for admin and `GET` returns masked URL (`https://hooks.slack.com/services/T12345/B67890/***`) and omits `secret`.
  - `TestWebhookProviderPayloadsSlackDiscordPagerDuty`: verifies each provider formats valid JSON payload shape and signs Generic payloads with `X-Siembox-Signature`.
- [ ] **Step 2: Run failing tests**
  - Run: `CGO_ENABLED=0 go test -v -run 'TestWebhookAdminOnly|TestWebhookProviderPayloads' ./internal/siem/... ./internal/api/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `webhooks.go`, provider formatters, bounded async dispatch queue on `Coordinator`, and `handlers_webhooks.go`**
  - Wire `attack_story`, `behavioral_anomaly`, `ci_gate_failed`, and `signal` event dispatch without blocking ingest.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `CGO_ENABLED=0 go test -count=1 ./internal/siem/... ./internal/api/...`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add internal/store/meta/webhooks.go internal/siem/webhook* internal/api/handlers_webhooks.go internal/api/server.go && git commit -m "feat(webhooks): add admin-only masked alert webhooks for Slack, Discord, PagerDuty, and Generic HMAC"`

---

### Task 7: `/api/v1/command/*` APIs, Toxic-Combination Scorer, `stories` SiQL Source & `v1.6.0` Demo Scenario

**Files:**
- Create: `internal/api/handlers_command.go`
- Create: `internal/api/command_test.go`
- Modify: `internal/api/server.go`
- Modify: `internal/siql/executor.go`
- Modify: `internal/demo/generator.go`
- Modify: `internal/demo/generator_test.go`

**Interfaces:**
- Consumes: Tasks 1–6 (`meta.Store` assets/WAF/mappings/baselines/stories, `siem.StoryCorrelator`, `siem.AnomalyDetector`, `traces.BuildServiceTopology`).
- Produces:
  - `GET /api/v1/command/sitrep` (`?section=summary|stories|graph|toxic&range=1h|24h|7d`)
  - `GET /api/v1/command/graph` (`?range=1h|24h|7d`)
  - `GET /api/v1/command/assets/{assetType}/*` (wildcard supporting slash-bearing ARNs)
  - `GET /api/v1/command/stories`, `GET /api/v1/command/stories/{id}`, `PATCH /api/v1/command/stories/{id}`, `POST /api/v1/command/stories/{id}/promote`
  - `POST /api/v1/command/baselines/trust`, `GET/POST/DELETE /api/v1/command/mappings`
  - SiQL `stories` source (`status`, `severity`, `primary_actor`, `signal_count`, `affected_services`, `title`, `first_seen_ts`, `last_seen_ts`) and `findings` additions (`endpoint_url`, `resource_id`, `has_snippet`).

- [ ] **Step 1: Write failing tests in `internal/api/command_test.go` and `internal/demo/generator_test.go`**
  - `TestCommandSitrepGraphDossierToxicCombinationsAndWildcardARN` *(Review Focus #5 backend)*: seeds a 3-tier `aws-waf -> b2b-platform-web -> b2b-platform-api -> rds-postgres` fleet with `asset_mappings` binding `arn:aws:rds:eu-west-1:123456789012:db:twig-prod -> datastore:rds-postgres`, verifies `GET /api/v1/command/sitrep` returns 7-pillar posture + 2-hop Toxic Combinations (`>= 55` with explicit `factors[]`), `GET /api/v1/command/assets/datastore/arn:aws:rds:eu-west-1:123456789012:db:twig-prod` returns `200` with linked Prowler misconfig, `POST /api/v1/query` executes `stories | where status == "open"`, and demo token gets `403` on all command mutating routes.
  - `TestDemoWorkspaceV160VirtualCommanderIdempotent`: runs demo bootstrap + `EmitCycle` twice (simulating daemon restart on an upgraded `v1.5.1` DB) and asserts 7-pillar findings with redacted `LoC` snippets, image digest drift on `b2b-platform-api`, rogue TLS CA anomaly, `>= 2` active Attack Stories, `>= 3` Toxic Combinations, `asset_mappings` present, and zero duplicate stories/runs on restart.
- [ ] **Step 2: Run failing tests**
  - Run: `CGO_ENABLED=0 go test -v -run 'TestCommandSitrep|TestDemoWorkspaceV160' ./internal/api/... ./internal/demo/...`
  - Expected: FAIL.
- [ ] **Step 3: Implement `handlers_command.go`, SiQL `stories` source, and `v1.6.0` demo generator**
  - Implement 2-hop BFS Toxic Combination scorer (`+25` internet-facing, `+25` active critical/high story, `+20` critical/high finding across all 7 categories, `+15` behavioral anomaly or strict `drifted`/`unscanned`, `+15` 2-hop datastore reachability).
  - Update `internal/demo/generator.go` with `v1.6.0` idempotent seed marker and full `twig` scenario.
- [ ] **Step 4: Run full Milestone 2 verification (including `-race`)**
  - Run: `CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test -count=1 ./... && CGO_ENABLED=1 go test -race -count=1 ./internal/...`
  - Expected: PASS (0 races, 0 failures).
- [ ] **Step 5: Commit Milestone 2 and open/merge PR #2**
  - Push `feat/command-stories-anomalies-webhooks`, open PR, wait for 4/4 CI green, squash-merge to `main`.

---

## Milestone 3: Flagship Command Center UI, Tactical Dossier, Webhooks UI & `v1.6.0` Release (`feat/command-center-ui`)

### Task 8: Types, API Client, Bidirectional `/command` & `/siem/webhooks` Router, & `<SiqlEditor />` `stories` Support

**Files:**
- Modify: `web/src/types.ts`
- Modify: `web/src/api/client.ts`
- Modify: `web/src/utils/router.ts`
- Modify: `web/src/utils/siql.ts`
- Modify: `web/src/App.tsx`
- Modify: `web/src/__tests__/siqlEditor.test.tsx`

**Interfaces:**
- Consumes: Task 6 & Task 7 HTTP JSON contracts.
- Produces:
  - `ConsoleViewId` including `'command'` (`Nav 1`, `/command`, chord `G+V`; `'overview'` remains `/` as `Nav 2` through `'onboarding'` `Nav 8`).
  - `SiemTabId` including `'webhooks'` (`/siem/webhooks`).
  - `ConsoleRouteState` fields: `commandAsset`, `commandStoryId`, `commandFocus`, `commandRange`.
  - `SiemboxApiClient` methods: `getCommandSitrep`, `getCommandGraph`, `getCommandAssetDossier`, `listCommandStories`, `updateCommandStoryStatus`, `promoteCommandStory`, `trustCommandBaseline`, `listCommandMappings`, `createCommandMapping`, `deleteCommandMapping`, `listAlertWebhooks`, `createAlertWebhook`, `deleteAlertWebhook`, `testAlertWebhook`.

- [ ] **Step 1: Write failing tests in `web/src/__tests__/siqlEditor.test.tsx` and `web/src/__tests__/routingAndUx.test.tsx`**
  - Verify `parseConsoleUrl('/command', '?asset=service:b2b-platform-api&range=24h')` & `buildConsoleUrl(...)` round-trip cleanly (including slash-bearing ARNs), `/siem/webhooks` parses to `{ view: 'siem', siemTab: 'webhooks' }`, `/` still resolves to `overview`, and `<SiqlEditor />` suggests `stories` source and its fields (`primary_actor`, `signal_count`, `affected_services`).
- [ ] **Step 2: Run failing tests**
  - Run: `pnpm --dir web test --run`
  - Expected: FAIL.
- [ ] **Step 3: Implement types, client methods, router state, SiQL schema, and `App.tsx` nav/chords**
  - Wire keyboard shortcuts `1`–`8`, chord `G+V`, and Command Palette entries for Command Center, Attack Stories, Toxic Combinations, and Alert Webhooks.
- [ ] **Step 4: Run tests to verify pass**
  - Run: `pnpm --dir web test --run`
  - Expected: PASS.
- [ ] **Step 5: Commit**
  - `git add web/src/ && git commit -m "feat(web): wire /command and /siem/webhooks routing, API client, and SiQL stories autocomplete"`

---

### Task 9: `TacticalGraph`, Flagship `CommandView`, Pinned Tactical Dossier (`LoC` Viewer) & SIEM Webhooks Tab

**Files:**
- Create: `web/src/components/TacticalGraph.tsx`
- Create: `web/src/views/CommandView.tsx`
- Create: `web/src/__tests__/commandView.test.tsx`
- Modify: `web/src/views/SiemView.tsx`
- Modify: `web/src/components/Skeleton.tsx`
- Modify: `web/src/styles/console.css`

**Interfaces:**
- Consumes: Task 8 `SiemboxApiClient`, `ConsoleRouteState`, existing `highlightCode`, `Select`, `Modal`, `Tooltip`, `ToastHost`, `formatCompactCount`.
- Produces:
  - `<TacticalGraph />`: reusable `1:1` pointer-captured draggable layered SVG graph (`Actors -> WAF -> Services/Containers -> Datastores/Egress`) with obstacle-aware Bezier edges, collision-free pills (`NEW EGRESS`, `NEW TLS CA`, `blocked`, `p95`/`p99`), and `Reset Layout`.
  - `<CommandView />`: progressive 3-band layout (4-cell Sitrep Strip, Interactive Tactical Graph + Pinned Tactical Dossier with highlighted `LoC` line-numbered snippet viewer + "Trust in Baseline" + Attack Story Kill-Chain Timeline + `Promote to Case` + Asset Mappings modal, and Attack Stories / Toxic Combinations tables).
  - Admin-gated `Webhooks` sub-tab inside `<SiemView />` (provider selector, SSRF validation feedback, masked URLs, Send Test Sitrep button).

- [ ] **Step 1: Write failing tests in `web/src/__tests__/commandView.test.tsx`** *(Review Focus #5 frontend)*
  - `renders Command Center progressively with skeletons, 7-pillar posture, Toxic Combinations, and opens Tactical Dossier with highlighted LoC snippet on node click`
  - `deep-links directly to /command?asset=datastore:arn:aws:rds:eu-west-1:123456789012:db:twig-prod and /command?story=... and restores selection on Browser Back`
  - `clicks Trust in Baseline, updates Attack Story status, promotes Story to Case, and manages Asset Mappings`
  - `renders admin Webhooks tab at /siem/webhooks with masked URLs, test delivery, and read-only lock for demo sessions`
- [ ] **Step 2: Run failing tests**
  - Run: `pnpm --dir web test --run src/__tests__/commandView.test.tsx`
  - Expected: FAIL.
- [ ] **Step 3: Implement `TacticalGraph.tsx`, `CommandView.tsx`, SIEM `Webhooks` tab, skeletons, and CSS**
  - Enforce `unslop-ui` (no decorative eyebrows/badges on healthy assets), `product-taste-craft` (asymmetric focal sitrep, sub-50ms keyboard pivots), and `ui-motion-craft` (`--ease-out-strong`, `prefers-reduced-motion`, `0px` horizontal clipping from `1024px` to `1920px`).
- [ ] **Step 4: Run Vitest & TypeScript builds**
  - Run: `pnpm --dir web test --run && pnpm --dir web build`
  - Expected: PASS (0 errors, 0 `act()` warnings).
- [ ] **Step 5: Commit**
  - `git add web/src/ && git commit -m "feat(ui): build flagship Command Center, Code-to-Runtime Tactical Graph, LoC Dossier, and SIEM Webhooks tab"`

---

### Task 10: Headless Chromium Visual Audit (`1024px`–`1920px`), `site/` Refresh, `v1.6.0` Release & Deploy

**Files:**
- Modify: `site/src/main.ts`
- Modify: `Makefile`
- Modify: `cmd/siembox/main.go`, `cmd/siemboxd/main.go`
- Modify: `web/package.json`, `site/package.json`, `web/src/App.tsx`
- Rebuild: `internal/api/ui/dist/`

**Interfaces:**
- Consumes: Tasks 1–9 merged on worktree branch.
- Produces: Tagged GitHub Release `v1.6.0`, updated Cloudflare Worker `siembox.com`, freshly compiled `bin/siemboxd` & `bin/siembox` (`v1.6.0`), and live systemd deployment (or exact sudo handoff if password needed).

- [ ] **Step 1: Bump version to `v1.6.0` across all 6 manifests, refresh `site/` highlights, and rebuild embedded UI + Go binaries**
  - Update `Makefile`, `cmd/siembox/main.go`, `cmd/siemboxd/main.go`, `web/package.json`, `site/package.json`, `web/src/App.tsx` to `v1.6.0` / `1.6.0`.
  - Run `pnpm --dir web build && rm -rf internal/api/ui/dist/* && cp -r web/dist/* internal/api/ui/dist/ && pnpm --dir site build && make build`.
- [ ] **Step 2: Run full Go (`-race`), Vitest, and real Headless Chromium CDP audit against `./bin/siemboxd --demo-workspace`**
  - Verify `CGO_ENABLED=0 go vet ./...`, `CGO_ENABLED=0 go test -count=1 ./...`, `CGO_ENABLED=1 go test -race -count=1 ./...`, `pnpm --dir web test --run`.
  - Launch `./bin/siemboxd --demo-workspace` on a temp data dir + port, open `/command`, `/command?asset=service:b2b-platform-api`, `/command?story=...`, and `/siem/webhooks` in `/usr/bin/google-chrome --headless=new` across `1024x900`, `1280x900`, `1440x950`, and `1920x1080`: verify `0px` horizontal clipping on all tables, `0px` drag lag on Tactical Graph nodes, zero edge-pill overlaps, clean highlighted `LoC` code rendering, and zero console/page errors.
- [ ] **Step 3: Push Milestone 3 PR (`feat/command-center-ui`), watch all 4 CI checks pass, squash-merge to `main`**
- [ ] **Step 4: Tag `v1.6.0`, push tag to GitHub, deploy `site/` to Cloudflare (`npx wrangler deploy`), rebuild `bin/siembox{,d}` on `main`, and deploy to `siemboxd.service` (or report sudo command if password required)**
  - Verify `https://siembox.com/` (`200`), `https://app.siembox.com/healthz` (`200`), and GitHub Actions `CI` + `Release v1.6.0` runs.

---

## Self-Review Checklist (Completed)

1. **Spec coverage**: Every section in `2026-11-30-virtual-commander-command-center-design.md` (5.1.A–C, 5.2.A–D, 5.3, 5.4, 5.5, 6) maps to Tasks 1–10 with zero gaps.
2. **Step scan**: Every task specifies exact files, Interfaces (`Consumes`/`Produces`), named tests + concrete assertions, verification commands, and commit boundaries.
3. **Type consistency**: `model.RuntimeAsset`, `model.WAFHourlyStat`, `model.AssetMapping`, `model.DriftVerdict`, `model.TenantBaseline`, `model.AttackStory`, `model.AlertWebhook`, `LatestAuthoritativeContainerScan`, `ComputeServiceDrift`, `TrustBaseline`, `PromoteToCase`, `MaskWebhookURL`, and `/api/v1/command/*` signatures match consistently across Tasks 1–9.
4. **Review Focus**: All 5 uncovered failure modes (secret redaction in snippets, drained container & PR-scan drift isolation, trace/anomaly clustering vs. distinct attackers, SSRF & webhook URL masking, slash-bearing ARN deep-linking & zero-clipping viewports) are pinned by explicit named tests in Tasks 2, 3, 5, 6, 7, and 9.
5. **Proportion**: ~280 lines — concise, unambiguous blueprint without writing full implementation transcripts.
