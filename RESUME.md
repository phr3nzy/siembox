# SIEMBOX — PROJECT CHECKPOINT STATE

- **Repo Root:** `/home/phr3nzy/go/src/github.com/phr3nzy/siembox` (`main` branch, merged & verified)
- **Binaries:** `bin/siemboxd` (25.21 MiB, `CGO_ENABLED=0`) · `bin/siembox` (16.96 MiB, `CGO_ENABLED=0`)
- **Design Spec:** `docs/superpowers/specs/2026-11-28-siembox-design.md`
- **Implementation Plan:** `docs/superpowers/plans/2026-11-28-siembox-v1.md`
- **Audit Trail:** `decisions.tsv`
- **Status:** v1.0 implementation, adversarial security review + fix wave, scoped re-review, and full-suite post-merge verification complete on `main`.

## Quick Start (Local Host + Demo Workspace)

```bash
./bin/siemboxd --listen-http :8080 --listen-grpc :4317 --data-dir ./data --demo-workspace
```

## Optional Live Cloudflare Free-Tier Cutover ($0/mo)

1. Review & apply tunnel ingress + DNS CNAMEs (`app.siembox.com`, `ingest.siembox.com` -> `http://127.0.0.1:8080` on existing tunnel `c22fa7d0-890d-44bf-b490-9d907a296834`):
   ```bash
   ./deploy/cloudflare/configure-tunnel.sh --apply
   ```
2. Deploy `siembox.com` static marketing/docs site (`site/dist` via Workers Static Assets):
   ```bash
   cd site && pnpm build && npx wrangler deploy
   ```
