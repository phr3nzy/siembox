# Contributing to Siembox

## Setup

Requires Go 1.26+, plus Node 22 + pnpm 10 for the pnpm workspace packages and E2E suite.

### Workspace Packages

- `packages/ui` (`@siembox/ui`) — Shared design tokens, CSS primitives, DOM helpers, and React UI primitives
- `web` (`@siembox/web`) — Operator Console React SPA (bundled into `internal/api/ui/dist` and served by `edge-worker`)
- `site` (`@siembox/site`) — Marketing site (`siembox.com`)
- `docs-site` (`@siembox/docs`) — Engineering documentation site (`docs.siembox.com`)
- `edge-worker` (`@siembox/edge-worker`) — Cloudflare Worker + Durable Object SQLite runtime (`app.siembox.com`)
- `e2e/` (`@siembox/e2e`) — Pure Node + headless Chrome CDP 4-tier opaque-box E2E suite (165 tests)

### Common Commands

```bash
# Go core
make build        # static binaries in bin/ (CGO_ENABLED=0)
make test         # CGO_ENABLED=0 tests + -race tests
make lint         # go vet
make build-ui     # rebuild web/ and refresh internal/api/ui/dist (embedded SPA)

# Workspace packages
pnpm install --frozen-lockfile
pnpm typecheck    # typecheck all 5 workspace packages
pnpm test         # Vitest suites (@siembox/web + @siembox/edge-worker)
pnpm build        # build web, site, and docs-site

# Opaque-box E2E suite
node e2e/run.mjs --smoke
node e2e/run.mjs --tier all
```

## Rules

- **Pure Go.** No cgo dependencies. `-race` needs cgo only for the test runtime.
- **TDD.** Write the failing test first; every bug fix ships with a regression test.
- **Multi-tenant everywhere.** Every store/query path takes a tenant; never read across tenants.
- **Bounded resources.** All inputs, buffers, caches and queries must have explicit caps.
- Commit messages: Conventional Commits (`feat(siql): ...`, `fix(tenant): ...`).
- If you change `web/` or `packages/ui/`, run `make build-ui` and commit the updated `internal/api/ui/dist/`.

## Pull requests

CI must be green: `go vet`, Go tests (plain + `-race`), static builds under 40 MiB, workspace `typecheck` / `test` / `build` across all 5 packages, `internal/api/ui/dist` freshness check, and Docker build.
