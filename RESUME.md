# SIEMBOX — QUOTA-SAFE CHECKPOINT & RESUME STATE

- **Repo Root:** `/home/phr3nzy/go/src/github.com/phr3nzy/siembox`
- **Module:** `github.com/phr3nzy/siembox` (`CGO_ENABLED=0`, Go 1.26)
- **Communication Mode:** `/caveman ultra` + `rtk` CLI compression + file-passed subagent briefs
- **Current Phase:** Checkpoint 1 — Design Spec finalized & builder-checked (`docs/superpowers/specs/2026-11-28-siembox-design.md`). Awaiting user spec approval (`<HARD-GATE>`), then invoking `superpowers:writing-plans` -> `superpowers:subagent-driven-development`.
- **Audit Trail:** `decisions.tsv`

## How to Resume in a Fresh Session (After 5h / Weekly Reset)

Paste this prompt into a new session:
> Resume `siembox` at `/home/phr3nzy/go/src/github.com/phr3nzy/siembox`. Read `RESUME.md`, `decisions.tsv`, `docs/superpowers/specs/2026-11-28-siembox-design.md`, and `.superpowers/sdd/` ledgers if present. Keep `/caveman ultra` active and use `oh-my-pi` superpowers skills.
