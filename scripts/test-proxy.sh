#!/usr/bin/env bash
# Local smoke test: starts proxy.py on 127.0.0.1:13128 (open mode, private
# destinations allowed only for the loopback test origin), fetches a
# loopback origin and an external HTTPS site through CONNECT, then cleans up.
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${TEST_PORT:-13128}"
ORIGIN_PORT="${TEST_ORIGIN_PORT:-18099}"
cleanup() { kill "${PROXY_PID:-}" 2>/dev/null || true; kill "${ORIGIN_PID:-}" 2>/dev/null || true; }
trap cleanup EXIT

python3 -m http.server "$ORIGIN_PORT" --bind 127.0.0.1 >/tmp/proxy-test-origin.log 2>&1 &
ORIGIN_PID=$!

PROXY_OPEN=1 ALLOW_PRIVATE=1 PROXY_HOST=127.0.0.1 PROXY_PORT="$PORT" python3 proxy.py >/tmp/proxy-test.log 2>&1 &
PROXY_PID=$!
sleep 1

echo "== plain HTTP via proxy (loopback origin) =="
curl -s -x "http://127.0.0.1:$PORT" "http://127.0.0.1:$ORIGIN_PORT/" | head -3

echo "== HTTPS CONNECT via proxy (example.com) =="
curl -sI -x "http://127.0.0.1:$PORT" "https://example.com/" | head -5

echo "== unauthenticated request must be rejected in authenticated mode =="
PROXY_OPEN= PROXY_USER=test PROXY_PASS=secret123 PROXY_HOST=127.0.0.1 PROXY_PORT=13129 python3 proxy.py >/tmp/proxy-test2.log 2>&1 &
PID2=$!
sleep 1
code=$(curl -s -o /dev/null -w '%{http_code}' -x "http://127.0.0.1:13129" "https://example.com/" || true)
echo "no-auth CONNECT http_code=$code (expect 407)"
kill "$PID2" 2>/dev/null || true
echo "== proxy log =="
cat /tmp/proxy-test.log
