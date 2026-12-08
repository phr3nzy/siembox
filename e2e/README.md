# SIEMbox v3.2.1 Opaque-Box E2E Suite

Pure Node 24 (`v24.22.2`) + headless `/usr/bin/google-chrome` Chrome DevTools Protocol (CDP) end-to-end verification suite with zero external npm dependencies.

## Structure
- `run.mjs` — CLI entrypoint, argument parser, Chrome lifecycle, per-tier & per-feature reporter.
- `lib/cdp.mjs` — Headless Chrome launcher and native `WebSocket` CDP client with automatic process/temp-dir cleanup.
- `lib/mockServer.mjs` — Stateful HTTP + RFC-6455 WebSocket (`WS /api/v1/tail`) server serving `../web/dist` with nanosecond payloads across all views, modals, and mutation tracking.
- `lib/checks.mjs` — Reusable assertions for Dark Design System (`console.css`), `320px` Reflow, `640x360` short landscape, `prefers-reduced-motion`, WCAG 2.2 AA contrast & `:focus-visible`, `@ui-sdk/react` Top Layer / `data-slot`, and `window.__SIEMBOX_AGENT__`.
- `tests/tier1.mjs` — **Tier 1 (71 tests)**: Happy-path feature coverage (`>= 5` per feature F1–F14).
- `tests/tier2.mjs` — **Tier 2 (70 tests)**: Boundary, corner, error, and security guard cases (`>= 5` per feature F1–F14).
- `tests/tier3.mjs` — **Tier 3 (18 tests)**: Cross-feature pairwise combination workflows.
- `tests/tier4.mjs` — **Tier 4 (6 tests)**: Full end-to-end analyst scenarios (supporting `--url` live read-only verification).

**Total**: 165 E2E test cases across F1–F14.

## Running
```bash
export PATH="/home/phr3nzy/.local/share/pnpm:/home/phr3nzy/.nvm/versions/node/v24.22.2/bin:$PATH"

# Baseline harness smoke check (mock server + WS + Chrome CDP + baseline routes/320px)
node e2e/run.mjs --smoke

# Individual tiers or full suite against local web/dist + stateful mock API
node e2e/run.mjs --tier 1
node e2e/run.mjs --tier 2
node e2e/run.mjs --tier 3
node e2e/run.mjs --tier 4
node e2e/run.mjs --tier all

# Filter by feature area or output JSON
node e2e/run.mjs --feature F4
node e2e/run.mjs --tier all --json

# Live deployment read-only verification
node e2e/run.mjs --tier 4 --url https://app.siembox.com --read-only
```

## CLI Flags
- `--tier <1|2|3|4|all>`: Select test tier(s) (default `all`).
- `--url <base_url>`: Target a running `siemboxd`, `vite preview`, or live deployment (`https://app.siembox.com`).
- `--dist <path>`: Built UI directory for mock server mode (default `../web/dist`).
- `--read-only`: Skip destructive mock-only write tests while still checking `data-agent-confirm` guard rejection.
- `--feature <F1..F14>`: Run tests matching a specific feature area.
- `--smoke`: Verify mock server, WebSocket tail, CDP, baseline shell/routes, and 320px reflow.
- `--json`: Print JSON summary report.
- `--timeout <ms>`: Per-test timeout in milliseconds (default `15000`).
