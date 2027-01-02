#!/bin/bash
# Run the browser journeys against a mocked Wazuh API.
#
#   tests/e2e/run.sh
#
# Needs docker for the browser; nothing else is installed on the host. The mock
# server is started here and stopped on the way out, including on failure, so a
# stray process cannot hold the port and make the next run look broken.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PORT=${E2E_PORT:-5178}
IMAGE=${E2E_IMAGE:-zenika/alpine-chrome:with-puppeteer}
LOG=$(mktemp)
MOCKTMP=$(mktemp -d "${TMPDIR:-/tmp}/jtwm-mock-XXXXXX")     # the mock servers' directories, removed on the way out
PY=${PYTHON:-python3}

BOX=jtwm-e2e-$$
cleanup() {
  # every child, also one whose number was not recorded yet; the docker client goes before its container
  kill $(jobs -p) 2>/dev/null || true
  wait 2>/dev/null || true
  docker rm -f "$BOX" >/dev/null 2>&1 || true
  rm -rf "$LOG" "$MOCKTMP"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "starting the mocked API on 127.0.0.1:$PORT"
TMPDIR="$MOCKTMP" E2E_PORT="$PORT" "$PY" "$ROOT/tests/e2e/mock_api.py" >"$LOG" 2>&1 &
SERVER_PID=$!

i=0
until curl -sf -o /dev/null "http://127.0.0.1:$PORT/login"; do
  i=$((i + 1))
  if [ "$i" -gt 30 ]; then
    echo "the server did not come up:"; cat "$LOG"; exit 1
  fi
  sleep 1
done

# A second instance claiming to be Wazuh 5.x. The capability layer decides
# which tabs exist from the server version, and there is no other way to
# exercise that without a 5.x server to point at.
PORT5=$((PORT + 1))
echo "starting a mock 5.x server on 127.0.0.1:$PORT5"
TMPDIR="$MOCKTMP" E2E_PORT="$PORT5" E2E_SERVER_VERSION=5.0.0 "$PY" "$ROOT/tests/e2e/mock_api.py" >>"$LOG" 2>&1 &
SERVER5_PID=$!
i=0
until curl -sf -o /dev/null "http://127.0.0.1:$PORT5/login"; do
  i=$((i + 1))
  if [ "$i" -gt 30 ]; then echo "the 5.x server did not come up:"; cat "$LOG"; exit 1; fi
  sleep 1
done

# The image keeps puppeteer in its own working directory, which is not on the
# module path for a script mounted elsewhere.
# Waits are longer when the host is busy: load per processor, between 1 and 4.
SLOW=${E2E_SLOW:-$(awk -v n="$(nproc)" '{ f = $1 / n; print (f < 1 ? 1 : f > 4 ? 4 : f) }' /proc/loadavg)}

# in the background, so that a signal is handled at once and not when the browser is done
docker run --rm --name "$BOX" --network host \
  -v "$ROOT/tests/e2e:/e2e:ro" \
  -e NODE_PATH=/usr/src/app/node_modules \
  -e E2E_BASE="http://127.0.0.1:$PORT" \
  -e E2E_BASE5="http://127.0.0.1:$PORT5" \
  -e E2E_SLOW="$SLOW" \
  "$IMAGE" node /e2e/journeys.js &
CLIENT_PID=$!
wait $CLIENT_PID
