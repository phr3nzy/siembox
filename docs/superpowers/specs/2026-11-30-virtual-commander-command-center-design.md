# Virtual Commander: Code-to-Runtime Command Center Design

**Date:** 2026-11-30
**Target Release:** `v1.6.0` (delivered across 3 stacked PR milestones on isolated git worktrees)
**Repository:** `phr3nzy/siembox`

---

## 1. Intent & The Why

Siembox `v1.5.1` already ships fast single-binary ingestion, OpenObserve-grade Zstd Parquet compression, 40 built-in Sigma/correlation rules, OTLP traces/metrics, and Trivy/Semgrep/Gitleaks CI scan ingestion. However, those capabilities live in **co-located tabs** rather than one fused operational lens.

The missing 20% moat — inspired by Datadog's Code-to-Runtime SIEM situational awareness (the ability to spot an eMudhra-class compromise *before* public disclosure by seeing how an active attack hits a live container, links back to exact source lines/dependencies/misconfigs, and touches downstream data) delivered at OpenObserve's single-binary, zero-per-SKU footprint — is **fusion**:

> Make every SRE, DevOps, and CyberSec engineer feel like a **Virtual Commander** watching their entire fleet — from offending line of code (`LoC`) and CI/CD security posture, through container image provenance and WAF/firewall perimeter, straight into live runtime spans, behavioral anomalies, and active kill-chain attack stories.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. **Complete Code-to-Cloud Posture Coverage**: Expand CI/CD & posture ingestion from SAST/SCA/Secrets/IaC to also include **DAST** (`Nuclei` JSON/JSONL, `OWASP ZAP` JSON), **Cloud/Infra Misconfigurations** (`Prowler` JSON/OCSF, `Checkov` JSON, `AWS Security Hub` ASFF), **offending source-code excerpts (`LoC`)**, and **container image provenance**.
2. **Live Runtime Asset & Drift Inventory**: Automatically discover and continuously track services, containers/ECS tasks, hosts, datastores (RDS/Redis/DBs), WAF edges, running image digests, observed outbound egress targets, and observed TLS certificate issuers directly from existing OTLP traces, logs, WAF logs, and syslog — flagging **Image Digest Drift** (`running digest != last scanned passing digest`) and **Unscanned Running Images**.
3. **Early-Warning Behavioral Anomaly Radar**: Detect novel runtime compromises *without* waiting for a known CVE or static rule:
   - First-seen outbound egress host/IP per service/container (post-baseline warm-up).
   - Unexpected TLS CA / certificate issuer or fingerprint change per service/upstream.
   - Unscanned or drifted container image execution in production.
   - WAF-to-Origin penetration (client IP blocked by WAF triggering a 5xx or sensitive 2xx backend span within 10 minutes).
4. **Automated Live Attack Stories & Toxic Combinations**:
   - Cluster raw `SecuritySignal`s, WAF blocks, OTLP error traces, behavioral anomalies, and linked `ScanFinding`s into deduplicated **Attack Stories** with ordered kill-chain timelines, blast-radius graphs, lifecycle triage, and 1-click Case promotion.
   - Score **Toxic Combinations** deterministically (e.g., *Internet-facing via WAF + Critical SAST/DAST/Secret/Misconfig + Running container/traffic or active signal + Downstream datastore reachability*).
5. **Flagship `Command` View & Tactical Dossier**: A single navigable Code-to-Runtime command surface with a live interactive graph (`Actors & WAF -> Services & Containers -> Datastores & Egress`) and a pinned **Tactical Dossier** showing full 7-pillar posture, syntax-highlighted `LoC` code excerpts, container digest verification, WAF telemetry, linked Attack Stories, and instant deep links to Traces, Explorer, MITRE, and Cases.
6. **Outbound Alert Routing (Tenant Webhooks UI & API)**: Expose Siembox's existing SSRF-safe HMAC-SHA256 `WebhookDispatcher` (`internal/siem/webhook.go`) via persisted tenant alert channels (`Slack`, `Discord`, `PagerDuty`, `Generic JSON`) firing on new/escalated Attack Stories and high/critical Behavioral Anomalies.
7. **Realistic End-to-End Demo Scenario**: Expand `internal/demo/generator.go` so `--demo-workspace` immediately demonstrates the full Virtual Commander loop on a realistic NestJS + Next.js + AWS WAF + ECS + RDS Postgres + ElastiCache Redis fleet with SAST LoC snippets, DAST, SCA, Secrets, IaC, Cloud Misconfig, Image Digest Drift, an unexpected TLS CA issuer anomaly, 2 active Attack Stories, and 3 Toxic Combinations.

### Non-Goals
- Building an inline code editor, automated PR patch bot, or live container exec/kill runtime agent (Siembox remains passive telemetry + active detection + outbound webhooks).
- Replacing external cloud scanners (Prowler, Checkov, Nuclei, ZAP, Trivy, Semgrep, Gitleaks) — Siembox is the unified command/correlation plane that ingests their native JSON/SARIF outputs.
- Requiring external databases, message brokers, or paid third-party threat-intel APIs (everything runs inside the single `siemboxd` binary using SQLite + Parquet + HotRing).

### Anti-Goals (Failure even if technically working)
- **Tab sprawl / disconnected widgets**: Adding yet another table page that forces users to copy-paste IDs between tabs instead of clicking directly from an attack to its container, trace, and offending line of code.
- **Alert storm regression**: Emitting noisy behavioral anomalies on every cold restart or demo tick (baselines MUST persist in SQLite and enforce warm-up + per-key cooldown deduplication).
- **Layout shift or sluggishness**: Breaking `v1.4`–`v1.5` craft guarantees — every Command Center panel must load progressively with geometry-matched skeletons, compact counts (`formatCompactCount`), `0px` horizontal clipping across `1024px`–`1920px`, URL-synced deep links (`/command?...`), and GPU-only sub-250ms motion.
- **Secret leakage in `LoC` excerpts**: Storing unredacted credentials inside `code_snippet` for `secret` or `sast` findings (all persisted snippets MUST pass through secret masking).

---

## 3. Constraints

- **Architecture**: Single Go binary (`CGO_ENABLED=0` buildable via `modernc.org/sqlite`), embedded React 19 + TypeScript + Vite SPA (`internal/api/ui/dist/`), strict `tenant_id` isolation on every table, query, baseline, story, and webhook.
- **Backward Compatibility**: All SQLite migrations must be additive (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ... ADD COLUMN` guarded by column-existence checks) so existing `/var/lib/siembox/meta.db` databases upgrade in place without data loss. Existing `/api/v1/*` endpoints and `ScanFinding` fields remain backward-compatible.
- **Security**: Outbound alert webhooks MUST strictly route through `siem.NewSafeWebhookClient` (DNS-pinning SSRF blocklist against RFC1918/loopback/link-local/IMDS unless `--allow-private-webhooks` is explicitly configured). Webhook secrets are write-only and never returned in `GET` responses. Read-only demo tokens (`ScopeReadOnlyDemo`) receive `403` on all mutating routes (`PATCH /command/stories/{id}`, webhook CRUD, etc.).
- **Git & Release Hygiene**: Isolated git worktrees per milestone (`using-git-worktrees`), PRs against protected `main` passing all 4 CI checks (`go`, `web (web)`, `web (site)`, `docker`), `go test -race ./...` green, and headless Chromium verification across viewports.

---

## 4. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
|---|---|---|---|
| **Option A: Code-to-Runtime Command Center ("Virtual Commander")** | Full 3-pillar fusion: (1) DAST/Misconfig/LoC/Container-Drift posture engine, (2) Behavioral Anomaly Radar + Automated Attack Stories + Toxic Combinations + Webhook channels, (3) Flagship `Command` graph + Tactical Dossier UI. | Largest scope — requires 3 stacked milestones to keep PRs crisp and reviewable. Delivers the complete Datadog 6-SKU "Virtual Commander" experience in one self-hosted binary. | **Selected** (user choice) |
| **Option B: Live Attack-Story War Room Only** | Focus solely on clustering SIEM alerts + behavioral anomalies + webhooks without expanding DAST/Misconfig/LoC/Container-Drift provenance. | Faster initial build, but misses deep diagnostic linking (LoC, running container digest drift, DAST/misconfig posture) when investigating overall fleet readiness. | Rejected |
| **Option C: Code-to-Container Posture Catalog Only** | Focus solely on DAST/Misconfig/LoC/Container catalog without Attack-Story clustering or Behavioral Early-Warning Anomalies. | Strong static/inventory depth, but fails to surface novel zero-day or CA/egress compromises before rules/CVEs exist and leaves operators buried in raw alert rows. | Rejected |

---

## 5. Architecture & Detailed Design

### 5.1 Pillar 1 — Expanded Posture Ingestion, LoC Snippets & Live Runtime Asset / Drift Registry

#### A. Expanded Scan Categories & Native Parsers (`internal/scans/parser.go`, `internal/model/scans.go`)
Add two first-class finding categories to `model`:
- `FindingCategoryDAST = "dast"`
- `FindingCategoryMisconfig = "misconfig"`

Add five optional structured fields to `model.ScanFinding` (and additive `ALTER TABLE scan_findings ADD COLUMN` in `meta.Store`):
- `CodeSnippet string` (`code_snippet TEXT DEFAULT ''`): Up to 1,024 bytes of bounded, secret-redacted source context (surrounding ±3 lines around `StartLine` with line-number metadata in `SnippetStartLine int`, `snippet_start_line INTEGER DEFAULT 0`).
- `EndpointURL string` (`endpoint_url TEXT DEFAULT ''`): For DAST findings (matched HTTP path/URL, e.g., `POST https://api.twig.internal/v1/orders`).
- `ResourceID string` (`resource_id TEXT DEFAULT ''`): For Cloud/IaC misconfigs (e.g., AWS ARN `arn:aws:rds:eu-west-1:123456789012:db:twig-prod`, SG ID `sg-0a1b2c3d`, ECS task def `twig-api:42`, or Terraform resource address).
- `Remediation string` (`remediation TEXT DEFAULT ''`): Concise actionable fix guidance extracted from scanner output.

Parser upgrades:
1. **Semgrep**: Extract `extra.lines` (when not `"requires login"`) into `CodeSnippet` (masked via secret redactor) and `extra.metadata.fix` / `extra.fix` into `Remediation`.
2. **SARIF 2.1.0**: Extract `locations[0].physicalLocation.region.snippet.text` (or `contextRegion.snippet.text` with `contextRegion.startLine`) into `CodeSnippet` + `SnippetStartLine`.
3. **Trivy**: Extract IaC `CauseMetadata.Code.Lines` into `CodeSnippet` + `SnippetStartLine`, `CauseMetadata.Resource` into `ResourceID`, and `Resolution` into `Remediation`. Keep `ImageDigest` extraction for container scans.
4. **Gitleaks**: Extract masked `Match`/`Line` context into `CodeSnippet` (guaranteed redacted before storage; never store raw secret bytes).
5. **Nuclei JSON / JSONL (`format: "nuclei"`, `category: "dast"`)**: Parse single JSON array or newline-delimited JSON records (`template-id`, `info.name`, `info.severity`, `info.description`, `info.remediation`, `info.classification.cve-id`/`cwe-id`, `matched-at`, `host`, `curl-command` redacted in `Attrs["curl_hint"]`). Normalize `EndpointURL` and infer `Service` from `metadata.Service` or host-to-service mapping.
6. **OWASP ZAP JSON (`format: "zap"`, `category: "dast"`)**: Parse `site[].alerts[]` (`pluginid`, `alert`/`name`, `riskcode` -> severity, `cweid`, `desc`, `solution` -> `Remediation`, `instances[0].uri` -> `EndpointURL`, `instances[0].method`).
7. **Checkov JSON (`format: "checkov"`, `category: "iac"` / `"misconfig"`)**: Parse `results.failed_checks[]` (supports single object or array of runner outputs; maps `check_id`, `check_name`, `severity`, `file_path`, `file_line_range`, `resource` -> `ResourceID`, `guideline` -> `Remediation`, `code_block` -> `CodeSnippet`).
8. **Prowler JSON / OCSF & AWS Security Hub ASFF (`format: "prowler"` / `"asff"`, `category: "misconfig"`)**: Parse Prowler v3/v4 JSON arrays, Prowler OCSF JSON, and AWS Security Hub ASFF `Findings[]` (`GeneratorId`/`CheckID`, `Title`, `Severity.Label`, `Resources[0].Id` -> `ResourceID`, `Region`, `AccountId`, `Remediation.Recommendation.Text`, compliance frameworks in `Attrs["compliance"]`).
9. **CLI `--attach-source` (`cmd/siembox/scan.go`)**: Optional flag (default `false` for raw uploads, opt-in in CI) that reads ±3 lines around `file_path:start_line` from the local workspace when the scanner omitted `CodeSnippet` (e.g., Semgrep OSS `"requires login"`), runs the exact same secret redactor client-side + server-side, and sends snippets via a lightweight JSON envelope.

#### B. Non-Repo Scan Reconciliation & Native Lifecycle (`internal/store/meta/scans.go`) *(settled engineering call)*
- **ASFF & Prowler (`format: "asff" | "prowler"`)**: Default `reconcile = false` (safe for incremental/single-region/event-driven uploads) and add native status-driven lifecycle resolution inside `RecordScanRunWithGate`: incoming findings carrying `RecordState: ARCHIVED`, `Workflow.Status: RESOLVED|SUPPRESSED`, `Compliance.Status: PASSED`, or Prowler `PASS` mark matching open fingerprints `resolved` (or `false_positive` for `SUPPRESSED`) instead of reopening them.
- **Nuclei & OWASP ZAP (`format: "nuclei" | "zap"`)**: Default `reconcile = false` unless explicitly passed `--reconcile` / `reconcile=true`. When `reconcile = true` and `repo == ""`, scope snapshot reconciliation to `(tenant_id, scanner, target, environment)` so full scheduled DAST sweeps auto-resolve fixed findings without clobbering partial runs.

#### C. Live Runtime Asset, Container & Mapping Registry (`internal/store/meta/assets.go`, `internal/engine/coordinator.go`)
Persist discovered infrastructure & application assets in SQLite (`runtime_assets`) updated asynchronously via a bounded 5s flush/debounce to keep `Coordinator.IngestLogs` / `IngestSpans` hot paths zero-contention:

1. **Table `runtime_assets`**:
   - `tenant_id TEXT`, `asset_type TEXT` (`service` | `container` | `host` | `datastore` | `waf`), `asset_id TEXT` (PK `(tenant_id, asset_type, asset_id)`)
   - `service TEXT` (owning logical service, e.g., container -> `b2b-platform-api`)
   - `environment TEXT`, `host TEXT`, `region TEXT`, `cloud_account TEXT`
   - `container_id TEXT`, `ecs_task_arn TEXT`, `image_name TEXT`, `image_digest TEXT`, `commit_sha TEXT`, `version TEXT`
   - `internet_facing INTEGER` (1 if reached via WAF/edge ingress or entry-point `SpanKind == SERVER` receiving public `client.address`)
   - `observed_hosts_json TEXT` (bounded top-16 observed HTTP `Host` values for heuristic WAF/DAST matching)
   - `observed_egress_json TEXT` (bounded top-32 observed outbound destinations with `first_seen_ts` & `last_seen_ts`)
   - `observed_tls_issuers_json TEXT` (bounded top-16 observed `(upstream_host, tls_issuer)` pairs)
   - `first_seen_ts INTEGER`, `last_seen_ts INTEGER`, `attrs TEXT`

2. **Table `waf_hourly_stats` (Windowed WAF Telemetry)** *(settled engineering call)*:
   - `tenant_id TEXT`, `hour_ts INTEGER`, `waf_id TEXT`, `service TEXT`, `blocked_count INTEGER`, `allowed_count INTEGER` (PK `(tenant_id, hour_ts, waf_id, service)`).
   - Aligns WAF counts on `/api/v1/command/sitrep` and `/api/v1/command/graph` with a clean trailing window (default `24h`, optional `?range=1h|24h|7d`) rather than stale lifetime monotonic counters.

3. **Table `asset_mappings` (Hybrid Auto + Explicit Correlation)** *(user decision)*:
   - `id TEXT`, `tenant_id TEXT`, `match_kind TEXT` (`waf_host` | `waf_webacl` | `dast_host` | `cloud_arn_prefix` | `db_host`), `pattern TEXT`, `target_asset_type TEXT` (`service` | `datastore`), `target_asset_id TEXT`, `created_at INTEGER`.
   - Resolution order: (1) explicit `asset_mappings` match first (supporting exact match or glob/prefix match such as `arn:aws:rds:eu-west-1:123456789012:db:twig-prod -> datastore:rds-postgres` or `api.twig.app -> service:b2b-platform-api`), (2) automatic telemetry heuristics (extracting AWS WAFv2 `Host` header from `httpRequest.headers` array + Cloudflare `ClientRequestHost`, matching against `runtime_assets.observed_hosts_json`, `db.name`, and `metadata.Service`).
   - CRUD routes under `requireMutate`: `GET/POST/DELETE /api/v1/command/mappings` (`GET` also available to `requireQuery` so Command UI renders active bindings).

4. **Active Asset Liveness, Multi-Container Rollup & SQLite Pruning** *(settled engineering call)*:
   - Active asset visibility window: trailing `24h` (`last_seen_ts >= now - 24h`) for services/hosts/datastores/WAFs, and trailing `15m` for ephemeral `container` / ECS task rows during rolling deploys so drained tasks immediately stop skewing service integrity.
   - Multi-container service rollup: aggregate active containers (`last_seen_ts >= now - 15m`) by worst-case drift precedence (`unscanned` > `drifted` > `verified` > `unknown`).
   - `Coordinator.maintenanceLoop` prunes expired SQLite rows on its periodic tick: inactive ephemeral `container` assets older than `7d`, `waf_hourly_stats` older than `30d`, and closed/contained/false-positive `attack_stories` older than `30d`.

5. **Strict Authoritative Image Digest Drift Policy** *(user decision)*:
   - Add `artifact_type TEXT DEFAULT ''` (`container` | `filesystem` | `repo` | `dast` | `cloud`) and index `(tenant_id, service, environment, artifact_type, timestamp DESC)` on `scan_runs`.
   - Authoritative scan lookup filters strictly to `artifact_type = 'container'` (or non-empty `image_digest`) matching the asset's `service` and `environment` (or default branch `main`/`master` when `environment == ""`), ignoring feature/PR branch scans.
   - Verdicts:
     - `verified`: Running `image_digest` matches the latest authoritative container `scan_runs` entry AND `gate_failed == false`.
     - `drifted`: Running `image_digest` either matches a scan with `gate_failed == true`, OR matches an older superseded scan (rolled-back/stale container), OR differs from the latest authoritative passing digest.
     - `unscanned`: Running `image_digest` is present on an active container with zero matching container `scan_runs`.
     - `unknown`: No `image_digest` attribute emitted by telemetry yet.

**Code-to-Runtime LoC Linking**:
- Link `ScanFinding`s to a service/asset by matching `asset_mappings` (`cloud_arn_prefix` / `dast_host`), `service`, `image_digest`, `repo`/`commit_sha`, OR matching runtime span/log `code.filepath` / stacktrace filenames against `scan_findings.file_path` suffix and `EndpointURL` path against OTLP `http.route` / `http.target`.

---

### 5.2 Pillar 2 — Early-Warning Behavioral Anomaly Radar, Automated Attack Stories, Toxic Combinations & Webhooks

#### A. Persistent Behavioral Baselines & Anomaly Radar (`internal/siem/anomaly.go`, `tenant_baselines` table)
SQLite table `tenant_baselines`:
- `(tenant_id, scope_key, kind, value)` primary key, `state TEXT` (`baseline` | `anomalous` | `trusted`), `first_seen_ts`, `last_seen_ts`, `last_alert_ts`, `hit_count`.
- **Scoping** *(settled engineering call)*: `scope_key` is ALWAYS the logical `service` name (falling back to `host` only when `service == ""`), never an ephemeral container ID. `kind` in `{egress_dest, tls_issuer, image_digest}`. For `tls_issuer`, `value` encodes `<upstream_host>|<tls_issuer>` so a rogue CA swap on one upstream cannot hide behind a CA already trusted on another upstream.
- **Warm-up & Post-Warmup Trust Lifecycle** *(user decision)*:
  - A `(scope_key, kind)` enters `learned` mode for `egress_dest` and `tls_issuer` once it has observed `>= 50` events or `>= 10 minutes` since scope creation (configurable via `config.AnomalyWarmupEvents` / `config.AnomalyWarmupDuration`, with instant seeding for tests and `--demo-workspace`). Before warm-up, values record silently as `state = 'baseline'`.
  - **Post-warmup**: novel values record as `state = 'anomalous'` (staying **unblessed** and re-alerting once per 1-hour cooldown via `last_alert_ts` while incrementing `hit_count`) until an operator explicitly clicks **"Trust in Baseline"** (`POST /api/v1/command/baselines/trust`) on the Dossier, or marks the anomaly signal `benign` / parent Attack Story `false_positive`, transitioning `state = 'trusted'`.
  - **`image_digest` warm-up exemption** *(settled engineering call)*: `siembox-anomaly-unscanned-image-drift` bypasses the 50-event/10m silent warm-up so newly deployed unscanned, gate-failed, or rolled-back stale container images alert immediately.
- Four built-in behavioral detectors running inline on normalized logs/spans (zero extra full scans):
  1. **`siembox-anomaly-egress-first-seen`** (`high`, MITRE `TA0011/T1071`, `TA0010/T1048`): Service connects to an external `dst_host` / `net.peer.name` / public `dst_ip` not `baseline`/`trusted` after warm-up (escalates to `critical` if that service has an active WAF/SIEM signal or critical SAST/DAST finding).
  2. **`siembox-anomaly-tls-issuer-change`** (`critical`, MITRE `TA0005/T1553`, `TA0006/T1557`): Service observes an `(upstream_host, tls.issuer)` pair not `baseline`/`trusted` after warm-up (catches unexpected CA switches, MITM, or compromised intermediate cert chains like eMudhra).
  3. **`siembox-anomaly-unscanned-image-drift`** (`high`, MITRE `TA0001/T1195.002`): Active container reports an `image_digest` whose strict drift verdict (Section 5.1.C.5) is `unscanned` or `drifted` (unknown, `gate_failed == true`, or stale rolled-back digest) and not explicitly `trusted`.
  4. **`siembox-anomaly-waf-to-origin-penetration`** (`critical`, MITRE `TA0001/T1190`): Same `src_ip` blocked by WAF (`waf.action == "BLOCK"`) hits an application span (`status_code == "ERROR"` or HTTP `5xx` or auth/admin path) within 10 minutes.
- Every emitted anomaly is stored as a standard `SecuritySignal` with `attrs["signal_origin"] = "behavioral_anomaly"`, `attrs["baseline_scope"]`, `attrs["baseline_kind"]`, and `attrs["baseline_value"]`, and counts toward Sitrep / Toxic Combinations while `status IN ('open', 'triaging', 'escalated')` within the trailing `24h`.

#### B. Automated Live Attack Stories (`internal/siem/stories.go`, `attack_stories` table)
SQLite table `attack_stories`:
- `id TEXT`, `tenant_id TEXT`, `cluster_key TEXT`, `title TEXT`, `severity TEXT`, `status TEXT` (`open` | `investigating` | `contained` | `false_positive`), `suppressed_until INTEGER DEFAULT 0`
- `primary_actor TEXT` (e.g. `ip:198.51.100.88` or `user:usr_compromised_09`)
- `affected_services TEXT` (JSON array), `affected_assets TEXT` (JSON array of container/host/datastore IDs)
- `mitre_tactics TEXT` (JSON array ordered along kill chain), `mitre_techniques TEXT` (JSON array)
- `signal_ids TEXT` (JSON array), `trace_ids TEXT` (JSON array), `finding_ids TEXT` (JSON array of linked SAST/DAST/SCA/Secret/IaC/Misconfig IDs)
- `timeline_json TEXT` (ordered array of compact `StoryEvent` steps: `timestamp`, `kind` (`waf` | `signal` | `anomaly` | `trace` | `finding` | `drift`), `label`, `detail`, `service`, `entity`, `trace_id`, `span_id`, `finding_id`, `file_path`, `start_line`)
- `signal_count INTEGER`, `first_seen_ts INTEGER`, `last_seen_ts INTEGER`, `case_id TEXT` (set when promoted to Case)

**Clustering, Exclusion & Suppression Rules** *(settled engineering call)*:
- **Static CI Scan Exclusion**: Signals with `attrs["activity_name"] == "ci_security_scan"` (e.g., built-in rule #31) are excluded from spawning or escalating live runtime Attack Stories; they surface in `CI scan posture`, `ci_gate_failed` webhooks, and asset dossier enrichment.
- **Clustering Predicate**: For each eligible incoming `SecuritySignal` (`medium+` or behavioral anomaly), find an active (`status IN ('open','investigating')`) story within the last 30 minutes matching ANY of:
  1. **Shared `trace_id`** across services (fuses multi-hop `WAF -> web -> api -> redis/db` attack chains even when actors/tactics change mid-chain), OR
  2. **Same non-empty external actor** (`src_ip` or `user`), OR
  3. **Actor-less host/service anomaly** (e.g., first-seen egress, rogue TLS CA, image drift) targeting a `service`/`host` already in `affected_services`/`affected_assets` of an active story.
  - **Hard Guard**: NEVER merge two signals with **two distinct non-empty external actors** (prevents merging unrelated external scanners hitting the same public endpoint).
- **Merge & Enrichment**: Merging updates `signal_ids`, `trace_ids`, MITRE tactics/techniques, touched downstream datastores (from live topology), matching open `ScanFinding`s on affected services, raises severity to `max(existing, incoming)`, and appends a deduplicated `StoryEvent`. Creating a new story immediately enriches it with recent WAF hits from the same `src_ip`, matching open findings, and container drift state.
- **Triage Suppression**: Marking a story **`false_positive`** sets `suppressed_until = now + 24h` on `cluster_key` (preventing duplicate story creation and webhook spam) and marks its constituent open signals `benign` (also trusting any constituent behavioral anomaly baselines). Marking a story **`contained`** closes the story without suppression so a renewed attack opens a fresh story.
- **1-Click Promote to Case**: `POST /api/v1/command/stories/{id}/promote` idempotently returns the existing `case_id` if already promoted, or creates a `Case` pre-populated with the story's title, markdown kill-chain sitrep description, all `signal_ids`, `trace_ids`, and links `story.case_id = case.id`.

#### C. Toxic-Combination Scorer (`internal/api/handlers_command.go`) *(settled engineering call)*
Computed deterministically per active service (trailing `24h` window) with explicit, human-auditable `factors[]` pills explaining every point:
- `+25` **Internet-Facing**: Direct WAF/edge ingress edge OR entry-point `SpanKind == SERVER` receiving public `client.address` (or reachable within 2 hops from a WAF/edge node, labeled explicitly e.g., `Internet-Facing (via b2b-platform-web)`).
- `+25` **Active Exploit / Attack Story**: Open/investigating critical or high runtime Attack Story targeting this service.
- `+20` **Critical/High Security Finding**: Any open Critical or High finding across `sast | dast | secret | sca | container | iac | misconfig` linked to this service (or a directly mapped datastore).
- `+15` **Behavioral Anomaly or Image Drift**: Unresolved behavioral anomaly within `24h` OR strict container drift verdict `drifted` / `unscanned`.
- `+15` **Sensitive Data Reachability**: Bounded 2-hop BFS edge from this service to any `datastore` node (explicitly showing hop path in `factors[]`, e.g., `Reaches rds-postgres via b2b-platform-api`).
Services scoring `>= 55` surface as **Toxic Combinations** ranked descending by score, each linking directly to the service dossier, findings (`LoC`), container digest, and active story.

#### D. Persisted Tenant Alert Webhooks (`alert_webhooks` table + `internal/siem/webhook.go`) *(settled engineering call)*
SQLite table `alert_webhooks`:
- `id`, `tenant_id`, `name`, `provider` (`generic` | `slack` | `discord` | `pagerduty`), `url`, `secret_enc` (write-only HMAC signing secret or PagerDuty `routing_key` stored in SQLite; never returned on `GET`), `min_severity`, `events` (JSON array: `attack_story`, `behavioral_anomaly`, `ci_gate_failed`, `signal`), `enabled`, `last_status_code`, `last_error`, `last_sent_ts`, `created_at`.
- Provider payload formatters (Slack Block Kit sitrep card, Discord embed, PagerDuty Events v2, Generic HMAC-signed JSON) all dispatched asynchronously via the existing SSRF-hardened `WebhookDispatcher` with bounded worker pool + 5s timeout + non-blocking drop counter.
- **Strict Admin-Only Auth & URL Masking**: All routes enforce `requireMutate` (`ScopeAdmin`-only, matching `/api/v1/admin/keys`, returning `403` for demo/query tokens), and `GET` masks secret path segments of Slack/Discord webhook URLs (e.g., `https://hooks.slack.com/services/T.../B.../***`):
  - `GET /api/v1/admin/webhooks` (`requireMutate` — masks secrets and bearer URL tokens)
  - `POST /api/v1/admin/webhooks` (`requireMutate` — validates URL against SSRF policy)
  - `DELETE /api/v1/admin/webhooks/{id}` (`requireMutate`)
  - `POST /api/v1/admin/webhooks/{id}/test` (`requireMutate` — sends synthetic test sitrep and records status)

---

### 5.3 API & SiQL Contracts

#### New Command Center Endpoints (all tenant-scoped, progressive section-friendly)
1. `GET /api/v1/command/sitrep` — Fast tactical summary + **Toxic Combinations** + **Active Attack Stories** + **7-pillar Posture Counts** (`sast`, `dast`, `sca`, `secret`, `iac`, `misconfig`, `waf_blocks`) + **Drift & Anomaly counts**. Supports optional `?section=summary|stories|graph|toxic` and `?range=1h|24h|7d` (default `24h`).
2. `GET /api/v1/command/graph` — Unified **Code-to-Runtime Tactical Graph** (`?range=1h|24h|7d`, default `24h`) returning layered nodes (`actor`, `waf`, `service`, `datastore`, `egress`) with live RED metrics, posture badge counts, strict drift status, active story count, and directed edges (WAF blocks/allows, OTLP service calls with `p95`/`p99`, and novel egress links).
3. `GET /api/v1/command/assets/{assetType}/*` — Full **Tactical Dossier** (wildcard asset ID supports slash-bearing ARNs/paths) for any service, container, host, datastore, or actor IP: runtime metadata (active containers, ECS task, image digest + strict drift verdict, observed egress & TLS issuers with `NEW` markers + 1-click "Trust in Baseline"), RED metrics, windowed WAF stats, grouped 7-pillar findings (redacted `code_snippet`, `file_path:start_line`, `endpoint_url`, `resource_id`, `remediation`), linked Attack Stories, recent traces, and recent signals.
4. `GET /api/v1/command/stories` & `GET /api/v1/command/stories/{id}` — List/inspect Attack Stories (filterable by `status`, `severity`, `service`, `actor`).
5. `PATCH /api/v1/command/stories/{id}` (`requireMutate`) — Update story status (`open` | `investigating` | `contained` | `false_positive`).
6. `POST /api/v1/command/stories/{id}/promote` (`requireMutate`) — Idempotently promote Attack Story to a full SIEM Case with all signals, traces, and timeline attached.
7. `POST /api/v1/command/baselines/trust` (`requireMutate`) — Explicitly bless an anomalous `(scope_key, kind, value)` into `tenant_baselines` (`state = 'trusted'`) from the Tactical Dossier.
8. `GET /api/v1/command/mappings` (`requireQuery`) & `POST/DELETE /api/v1/command/mappings` (`requireMutate`) — Manage explicit tenant `asset_mappings` bindings (`waf_host`, `waf_webacl`, `dast_host`, `cloud_arn_prefix`, `db_host`).
9. **SiQL Compatibility**: Extend `findings` SiQL fields with `endpoint_url`, `resource_id`, `has_snippet`, and add `stories` SiQL source (`stories | where status == "open" and severity == "critical"`) in `internal/siql` + `<SiqlEditor />` autocomplete.

---

### 5.4 Pillar 3 — Flagship `Command` UI & Tactical Dossier (`web/src/views/CommandView.tsx`)

#### Navigation & Stateful Routing (`web/src/utils/router.ts`, `web/src/App.tsx`) *(settled engineering call)*
- Keep `/` as `Overview` (preserving all existing bookmarks/tests) and add **`Command`** as a first-class primary nav view (`/command`, nav shortcut `1` with `Overview` `2`–`Onboarding` `8`, jump chord `G + V` for Virtual Command to avoid colliding with `G + C` -> `Scans`), with full bidirectional URL state:
  - `/command` (live sitrep + Code-to-Runtime graph + `Asset Mappings` modal/drawer)
  - `/command?asset=service:b2b-platform-api` (opens Tactical Dossier for that asset immediately on load/refresh)
  - `/command?story=<story-id>` (opens Attack Story Kill-Chain Timeline immediately on load/refresh)
  - `/command?focus=toxic|stories|anomalies|drift` & `?range=1h|24h|7d`
- Add **Webhooks** as an admin-gated sub-tab inside **SIEM** (`/siem/webhooks`) so operators configure Slack/Discord/PagerDuty/Generic alert channels and click **Send Test Sitrep**.

#### Visual Craft & Zero-Slop Design (`product-taste-craft`, `ui-motion-craft`, `unslop-ui`)
1. **Band 1 — Asymmetric Command Sitrep Strip** (4 crisp cells, zero decorative chrome, geometry-matched skeletons):
   - **Active Attack Stories** (focal hero count, severity breakdown, clickable jump to story list)
   - **Toxic Combinations** (count of multi-factor exposed services + highest-risk service quick-jump)
   - **Runtime Integrity** (`Image Drift` + `Unscanned` container counts + `Behavioral Anomalies` count — green `ALL VERIFIED` when zero)
   - **7-Pillar Posture** (compact counts across `SAST`, `DAST`, `SCA`, `Secrets`, `IaC`, `Misconfig`, `WAF` — each clickable to filter findings/events)
2. **Band 2 — Interactive Code-to-Runtime Tactical Graph + Pinned Tactical Dossier** (`sbx-command-split`, responsive collapse below `1240px`):
   - **Left Canvas (Tactical Graph)**: Built on our `1:1` pointer-captured SVG drag & obstacle-aware Bezier engine (`TracesView.tsx` architecture extracted into a reusable `web/src/components/TacticalGraph.tsx` or cleanly shared layout helper):
     - Layered columns: `External Actors / Edge` -> `WAF / Perimeter` -> `Services & Containers` -> `Datastores & Outbound Egress`.
     - Service cards show: live status dot, service name, running container/drift indicator (`DRIFT` / `UNSCANNED`), compact `req` & `err %`, and a subtle bottom posture indicator bar (only surfacing non-zero critical/high categories — zero noise on healthy services!).
     - Novel egress / anomaly edges render dashed amber/crimson with clear floating pills (`NEW EGRESS`, `NEW TLS CA`, `142 blocked`).
     - Clicking any node selects it, dims unrelated paths, syncs `?asset=...` in the URL, and opens its **Tactical Dossier** on the right.
   - **Right Pane (Tactical Dossier / Active Attack Story Inspector)**:
     - **When an Asset is selected**:
       - Header: Asset identity + Environment + Running Container/ECS ID + Image Digest verification badge (`sha256:9f2a... DRIFT`) + quick pivots (`Traces`, `Logs`, `Scans`).
       - **Toxic Risk Factors** (transparent score breakdown badges, e.g., `Internet-Facing +25`, `Active Story +25`, `Critical SAST +20`, `Image Drift +15`, `Reaches RDS +15`).
       - **Code-to-Runtime Findings (grouped by SAST / DAST / SCA / Secrets / IaC / Misconfig)**: Clicking a finding expands its **Syntax-Highlighted Source `LoC` Block** (showing file path, commit SHA, highlighted offending line number, masked snippet, remediation, or DAST HTTP endpoint proof!).
       - **Runtime Context**: Observed outbound egress domains (flagging `NEW` ones), observed TLS CA issuers (flagging `NEW` ones), WAF blocks/allows, and recent error spans.
     - **When an Attack Story is selected**:
       - Full **Kill-Chain Timeline** (`WAF -> Trace Span -> Linked LoC/CVE -> Container Anomaly -> Egress`) with status selector (`open` / `investigating` / `contained` / `false_positive`), `Promote to Case` button, and 1-click pivots on every single timeline step (straight to Trace Waterfall `?trace=...&span=...`, Explorer SiQL, or Finding `LoC`).
3. **Band 3 — Live Attack Stories & Toxic Combinations Tables**:
   - Compact, zero-clipping tables (`0px` horizontal overflow from `1024px`–`1920px`) listing active Attack Stories and ranked Toxic Combinations so commanders can scan the entire fleet in 3 seconds without even touching the graph.

---

### 5.5 Expanded Demo Workspace (`internal/demo/generator.go`)

Extend the idempotent `--demo-workspace` seeder with a cohesive, realistic **`twig`-inspired production scenario**:
- **Fleet**: `aws-waf` -> `b2b-platform-web` (Next.js) -> `b2b-platform-api` (NestJS, container `ecs-task-9f2a4c`, running drifted image digest `sha256:deadbeef...` vs scanned `sha256:7f31a92c...`) -> `rds-postgres` + `elasticache-redis` + suspicious first-seen egress `45.155.205.42` + unexpected TLS CA issuer `CN=Rogue-Intermediate-CA`!
- **7-Pillar Findings (with real `LoC` snippets)**:
  - **SAST (Semgrep)**: Raw SQL interpolation in `apps/b2b-platform-api/src/orders/orders.controller.ts:142` with a realistic 5-line TypeScript snippet highlighting line 142.
  - **DAST (Nuclei)**: Live SQLi/middleware bypass match on `POST https://app.acme-b2b.internal/api/v1/orders`.
  - **SCA (Trivy)**: Fixable critical CVE in `next` / `jsonwebtoken`.
  - **Secret (Gitleaks)**: Redacted production token in `.env.production` with masked snippet.
  - **IaC (Trivy/Checkov)**: Public `0.0.0.0/0` PostgreSQL security group in `infra/terraform/rds.tf:28` with HCL snippet.
  - **Cloud Misconfig (Prowler/ASFF)**: Unencrypted/publicly accessible RDS snapshot on `arn:aws:rds:eu-west-1:123456789012:db:twig-prod`.
- **Pre-fused Attack Stories (2)**, **Toxic Combinations (3)**, and **Demo `asset_mappings`** (`arn:aws:rds:eu-west-1:123456789012:db:twig-prod -> datastore:rds-postgres`, `app.acme-b2b.internal -> service:b2b-platform-web`, `api.acme-b2b.internal -> service:b2b-platform-api`) ready immediately on `/command` with a `v1.6.0` idempotent seed marker (upgrading an existing `v1.5.1` demo database cleanly and never duplicating stories, baselines, mappings, or runs across restarts).

---

## 6. Stacked Delivery Plan (3 Worktree Milestones -> `v1.6.0`)

1. **Milestone 1 (`feat/command-posture-assets`)**:
   - `model.ScanFinding` additions (`dast`, `misconfig`, `code_snippet`, `snippet_start_line`, `endpoint_url`, `resource_id`, `remediation`), SQLite migrations, secret masking, Nuclei/ZAP/Checkov/Prowler/ASFF parsers, CLI `--attach-source`.
   - `runtime_assets` table, batched runtime asset/container/egress/TLS/WAF extractor in `Coordinator`, and Image Digest Drift computation.
   - Unit + `-race` + compatibility tests.
2. **Milestone 2 (`feat/command-stories-anomalies-webhooks`)**:
   - `tenant_baselines` + 4 Early-Warning Behavioral Anomaly detectors (`egress_first_seen`, `tls_issuer_change`, `unscanned_image_drift`, `waf_to_origin_penetration`).
   - `attack_stories` table + streaming Kill-Chain Story correlator + 1-click Promote-to-Case + Toxic-Combination scorer + `/api/v1/command/*` endpoints + `stories` SiQL source.
   - `alert_webhooks` CRUD + Slack/Discord/PagerDuty/Generic formatters wired to SSRF-safe `WebhookDispatcher`.
   - Expanded idempotent `--demo-workspace` Virtual Commander scenario + Go `-race` tests.
3. **Milestone 3 (`feat/command-center-ui`)**:
   - `CommandView.tsx` (Sitrep strip, interactive Code-to-Runtime Tactical Graph, pinned Tactical Dossier with syntax-highlighted `LoC` excerpts, Attack Story Kill-Chain Timeline, Toxic Combinations, and Alert Webhooks management UI).
   - Bidirectional URL routing (`/command?asset=...&story=...`), `<SiqlEditor />` `stories` autocomplete, zero-CLS skeletons, `40+` Vitest tests, real headless Chromium multi-viewport visual audit (`1024px`–`1920px`), `site/` landing page refresh, SemVer bump to **`v1.6.0`**, GitHub Release, and deploy.

---

## 7. Left to the Builder

- Exact SVG coordinate tuning, edge curvature spacing, and node pill sizing inside the Code-to-Runtime Tactical Graph (provided `0px` label collision and `1:1` drag parity matching `TracesView.tsx`).
- Exact SQLite index tuning and in-memory debounce intervals for `runtime_assets` and `tenant_baselines` writes (provided ingest throughput benchmarks stay within 5% of `v1.5.1` and `-race` passes cleanly).
- Exact Tailwind/CSS token adjustments and empty-state copy following `unslop-ui` and `product-taste-craft`.
- Minor parser edge cases across tool versions (e.g., Nuclei v2 vs v3 JSON keys, Prowler v3 vs v4 OCSF field nesting) with fixture-backed unit tests for each format.
