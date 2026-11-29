#!/usr/bin/env bash
set -euo pipefail

TUNNEL_ID="c22fa7d0-890d-44bf-b490-9d907a296834"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INGRESS_FILE="${SCRIPT_DIR}/tunnel-ingress.json"
APPLY=false

for arg in "$@"; do
  case "$arg" in
    --apply)
      APPLY=true
      ;;
    -h|--help)
      echo "Usage: $0 [--apply]"
      echo "  Default is dry-run. Pass --apply with CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN set to push tunnel ingress."
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 1
      ;;
  esac
done

PAYLOAD="$(python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(json.dumps({"config": d["config"]}))' "${INGRESS_FILE}" 2>/dev/null || cat "${INGRESS_FILE}")"

echo "Target Cloudflare Tunnel: ${TUNNEL_ID}"
echo "Ingress configuration (${INGRESS_FILE}):"
cat "${INGRESS_FILE}"
echo ""
echo "Required DNS CNAME records (proxied) -> ${TUNNEL_ID}.cfargotunnel.com:"
echo "  - app.siembox.com"
echo "  - ingest.siembox.com"
echo ""
echo "Static marketing site (site/) deployment:"
echo "  pnpm --dir site build && npx wrangler deploy --cwd site"
echo ""

if [ "${APPLY}" != "true" ]; then
  echo "[DRY-RUN] No API calls were made. Re-run with --apply to update Cloudflare Tunnel ${TUNNEL_ID}."
  exit 0
fi

: "${CLOUDFLARE_ACCOUNT_ID:?CLOUDFLARE_ACCOUNT_ID must be set when using --apply}"
: "${CLOUDFLARE_API_TOKEN:?CLOUDFLARE_API_TOKEN must be set when using --apply}"

curl -fsS -X PUT \
  "https://api.cloudflare.com/client/v4/accounts/${CLOUDFLARE_ACCOUNT_ID}/cfd_tunnel/${TUNNEL_ID}/configurations" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  -H "Content-Type: application/json" \
  --data "${PAYLOAD}"
echo ""
echo "Cloudflare Tunnel ${TUNNEL_ID} ingress updated successfully."
