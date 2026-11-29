# Contributing to Siembox

## Setup

Requires Go 1.26+, Node 22 + pnpm 10 (only for `web/` and `site/`).

```bash
make build        # static binaries in bin/ (CGO_ENABLED=0)
make test         # CGO_ENABLED=0 tests + -race tests
make lint         # go vet
make build-ui     # rebuild web/ and refresh internal/api/ui/dist (embedded SPA)
```

## Rules

- **Pure Go.** No cgo dependencies. `-race` needs cgo only for the test runtime.
- **TDD.** Write the failing test first; every bug fix ships with a regression test.
- **Multi-tenant everywhere.** Every store/query path takes a tenant; never read across tenants.
- **Bounded resources.** All inputs, buffers, caches and queries must have explicit caps.
- Commit messages: Conventional Commits (`feat(siql): ...`, `fix(tenant): ...`).
- If you change `web/`, run `make build-ui` and commit the updated `internal/api/ui/dist`.

## Pull requests

CI must be green: vet, tests (plain + race), static build under 40 MiB, web tests/builds, Docker build.
