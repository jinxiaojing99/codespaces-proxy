#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PROXY_HOST="${PROXY_HOST:-0.0.0.0}"
export PROXY_PORT="${PROXY_PORT:-3128}"
export PROXY_USER="${PROXY_USER:-}"
export PROXY_PASS="${PROXY_PASS:-}"
if [ -z "${PROXY_USER:-}" ] || [ -z "${PROXY_PASS:-}" ]; then
  echo "[start-proxy] PROXY_USER/PROXY_PASS not set -- refusing to start an open proxy." >&2
  echo "[start-proxy] Set them in GitHub: Settings > Codespaces > Secrets, then restart the codespace." >&2
  exit 0
fi
exec python3 proxy.py
