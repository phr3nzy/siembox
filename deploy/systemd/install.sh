#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OWNER_HOME="${SUDO_USER:+$(getent passwd "$SUDO_USER" | cut -d: -f6)}"
OWNER_HOME="${OWNER_HOME:-/home/phr3nzy}"
TOKEN_FILE="${OWNER_HOME}/.cloudflared/siembox.token"

echo "=== 1. Stopping manual background processes (if any) ==="
pkill -f "bin/siemboxd" 2>/dev/null || true
pkill -f "cloudflared tunnel" 2>/dev/null || true
sleep 1

echo "=== 2. Creating system user 'siembox' ==="
if ! id -u siembox >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin siembox
fi

echo "=== 3. Installing binaries to /usr/local/bin ==="
install -m 0755 "${REPO_DIR}/bin/siemboxd" /usr/local/bin/siemboxd
install -m 0755 "${REPO_DIR}/bin/siembox" /usr/local/bin/siembox
if [ -x "${OWNER_HOME}/.local/bin/cloudflared" ]; then
  install -m 0755 "${OWNER_HOME}/.local/bin/cloudflared" /usr/local/bin/cloudflared
fi

echo "=== 4. Installing and enabling siemboxd.service ==="
install -m 0644 "${REPO_DIR}/deploy/systemd/siemboxd.service" /etc/systemd/system/siemboxd.service
systemctl daemon-reload
systemctl enable --now siemboxd

echo "=== 5. Installing and enabling cloudflared.service ==="
if [ ! -f "${TOKEN_FILE}" ]; then
  echo "Missing tunnel token at ${TOKEN_FILE}" >&2
  exit 1
fi
if [ -f /etc/systemd/system/cloudflared.service ]; then
  /usr/local/bin/cloudflared service uninstall || true
fi
/usr/local/bin/cloudflared service install "$(cat "${TOKEN_FILE}")"
systemctl enable --now cloudflared

echo "=== 6. Verifying services ==="
systemctl is-active siemboxd cloudflared
curl -fsS http://127.0.0.1:8080/healthz && echo ""
echo "Done. Both siemboxd and cloudflared will auto-start on WSL boot."
