# SIEMBOX — v3.2 Engineering Handoff

## Architecture Overview

- **Single-Binary Go Core (`cmd/siemboxd`, `cmd/siembox`, `pkg/sdk`):**
  - **Durability & Hot Path:** CRC32C-framed segmented WAL (`internal/wal`) and sharded, byte-bounded multi-tenant `hotring` (`internal/hotring`) with secondary `traceID -> slots` index.
  - **Tiered Columnar Storage (`internal/storage`):** Parquet V2 segments with lossless CLP template/variable shredding, promoted `attr.*`/`attr_ip.*` columns, L0/L1/L2 background compaction, `.sbidx` v3 XXH3 Bloom + posting sidecars, Local Disk (default) / AWS S3 / Cloudflare R2 backends, and a `256 KiB` aligned LRU Range Cache. Metadata uses split RO/RW SQLite WAL (`internal/store/meta`).
  - **Query Engine (`internal/siql`):** SiQL merges cold Parquet scans with HotRing records (deduplicated by monotonic `seq`), security findings (`findings`), attack stories (`stories`), and authorization-gated audit logs (`audit`).
  - **Ingest, SIEM & Posture (`internal/ingest`, `internal/siem`, `internal/scans`):** OTLP HTTP/gRPC, NDJSON (AWS WAFv2, CloudTrail, Cloudflare Logpush), Splunk HEC (`/services/collector/*`), Syslog/CEF, 40 built-in Sigma & stateful correlation rules (`rules/builtin/*.yml`), and 26 CI/cloud security scan formats across 7 categories plus custom YAML mappers.
  - **MCP & Security (`internal/mcp`, `internal/tenant`):** Streamable HTTP `/mcp` and `siembox mcp` stdio bridge (JSON-RPC 2.0 tools + resources), 5-role RBAC, scoped API keys (`sbx_adm_`, `sbx_ing_`, `sbx_qry_`, `sbx_agt_`), AES-256-GCM secret vault (`SIEMBOX_ENCRYPTION_KEY` or `<DataDir>/master.key`), and an immutable SHA-256 hash-chained audit log.

- **Cloudflare Edge Worker (`edge-worker/`):**
  - Serves `app.siembox.com` (`edge-worker/wrangler.jsonc`) using Cloudflare Workers Static Assets (`../web/dist`) with `SiemboxWorkspace` Durable Object SQLite (`edge-worker/src/workspace.ts`, `workspace-core.ts`) and optional `R2_BUCKET` storage.
  - Implements edge parity for SiQL (`siql.ts`), telemetry & Splunk HEC ingest (`telemetry.ts`), 26-format scan ingestion (`scans.ts`), security posture (`posture.ts`), integrations (`integrations.ts`), and MCP (`mcp.ts`).

- **Unified Console & Shared UI (`packages/ui`, `web/`, `site/`, `docs-site/`):**
  - `@siembox/ui` (`packages/ui`) provides shared design tokens (`tokens.css`), CSS primitives (`primitives.css`), DOM utilities (`./dom`), and `@ui-sdk/react` Top Layer primitives (`./react`: Dialog, Select, Switch, Tooltip, ExpandableSegment, ToastHost, TacticalGraph, SiqlEditor).
  - `@siembox/web` (`web/`) is a code-split Vite 8 / Rolldown React 19 console SPA embedded into `siemboxd` at `internal/api/ui/dist/` and served directly by `edge-worker` from `web/dist/`.
  - `@siembox/site` (`site/`, `siembox.com`) and `@siembox/docs` (`docs-site/`, `docs.siembox.com`) share `@siembox/ui` tokens and deploy to Cloudflare Workers Static Assets.

## Local Build, Test & E2E Commands

```bash
# Go core: vet, plain + race tests, static CGO_ENABLED=0 binaries (bin/siemboxd, bin/siembox)
make lint
make test
make build

# Rebuild embedded console SPA and sync internal/api/ui/dist/
make build-ui

# Workspace JS/TS checks (across @siembox/ui, @siembox/web, @siembox/site, @siembox/docs, @siembox/edge-worker)
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
pnpm build

# Opaque-box E2E suite (Node 24 + headless Chrome CDP, 165 tests across Tiers 1-4)
node e2e/run.mjs --smoke
node e2e/run.mjs --tier all
node e2e/run.mjs --tier 4 --url https://app.siembox.com --read-only
```

## Operational Notes

- **`ingest.siembox.com` DNS / Worker Alignment:** `edge-worker/wrangler.jsonc` routes `app.siembox.com/*` to the Cloudflare Edge Worker, whereas `deploy/cloudflare/tunnel-ingress.json` defines ingress for both `app.siembox.com` and `ingest.siembox.com` pointing to `http://127.0.0.1:8080` on a self-hosted `cloudflared` tunnel. Ensure DNS and Worker routes match your intended topology (either route `ingest.siembox.com` to your self-hosted `siemboxd` tunnel or add a route/origin rule for the Edge Worker).
- **Embedded UI Freshness:** Whenever `web/` or `packages/ui/` is modified, run `make build-ui` and commit `internal/api/ui/dist/` so Go binaries and Docker images never ship stale console assets (enforced by `.github/workflows/ci.yml` and `.github/workflows/release.yml`).
- **Required CI/Release Secrets:** Configure `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN` in repository secrets for release deployments, and `SIEMBOX_INGEST_KEY` for `.github/workflows/self-scan.yml` report uploads.
- **Encryption Master Key:** Set `SIEMBOX_ENCRYPTION_KEY` (64-hex-char AES-256-GCM key) in production (`deploy/docker/docker-compose.yml` or `/etc/siembox/siemboxd.env` for systemd), or back up `<DataDir>/master.key` alongside `meta.db`.
