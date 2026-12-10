#!/usr/bin/env bash
# Run ON YOUR LAPTOP (not in Codespaces). Opens a SOCKS5 tunnel through the
# codespace over SSH, then tells you the local proxy address to configure.
# Requires: gh CLI logged in (gh auth login), and the codespace running.
set -euo pipefail
CODESPACENAME="${1:?usage: client-tunnel.sh <codespace-name>}"
LOCAL_PORT="${LOCAL_PORT:-1080}"
echo "Opening SOCKS5 tunnel 127.0.0.1:${LOCAL_PORT} -> codespace ${CODESPACENAME}"
echo "Then set your browser / OS proxy to SOCKS5 127.0.0.1:${LOCAL_PORT} (enable remote DNS)."
echo "Press Ctrl+C to stop."
exec gh codespace ssh -c "$CODESPACENAME" -- -N -D "127.0.0.1:${LOCAL_PORT}" -o ServerAliveInterval=30 -o ExitOnForwardFailure=yes
