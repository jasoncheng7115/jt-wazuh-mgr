#!/bin/bash
# The control tests: every screen, button and field of the web console, on Wazuh 4.x and 5.x.
#
#   tests/e2e/controls.sh                 all areas, then the coverage report
#   tests/e2e/controls.sh agents ai       these areas; coverage is not judged
#
# Each area gets its own mock server per version, so areas run side by side and cannot change each
# other's data. Needs docker for the browser. Results stay in $E2E_RESULTS when that is set.
#   E2E_MAJORS="4"  one version      E2E_JOBS=4  areas at a time      E2E_ONLY=regex  only these tests
#   E2E_SHOTS=1     a screenshot of every failed test, beside the results
#   E2E_SLOW=4      wait this many times longer (default: from the load when an area starts)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${E2E_IMAGE:-zenika/alpine-chrome:with-puppeteer}
OUT=${E2E_RESULTS:-$(mktemp -d)}
PORT=${E2E_CONTROLS_PORT:-5190}
JOBS=${E2E_JOBS:-4}
MAJORS=${E2E_MAJORS:-4 5}
mkdir -p "$OUT/shots" && chmod -R a+rwX "$OUT"
AREAS=${*:-$(cd "$ROOT/tests/e2e/controls/areas" && ls ./*.js | sed 's,^./,,;s,\.js$,,')}

run_one() {   # area, major, port
  local area=$1 major=$2 port=$3 name="$1-$2" version='' ext='' code=1
  [ "$major" = 5 ] && version=5.0.0
  [ -f "$ROOT/tests/e2e/mock_ext/$area.py" ] && ext=$area
  local tmp='' server client box=jtwm-e2e-$BASHPID
  # stopped half-way: set before anything is started; the docker client goes before its container
  trap 'kill $(jobs -p) 2>/dev/null; wait; docker rm -f "$box" >/dev/null 2>&1; [ -n "$tmp" ] && rm -rf "$tmp"; exit 143' TERM
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/jtwm-mock-XXXXXX") || return 1      # the mock server's directories (24 MB a run) go with it
  TMPDIR=$tmp E2E_PORT=$port E2E_SERVER_VERSION=$version E2E_MOCK_EXT=$ext "${PYTHON:-python3}" "$ROOT/tests/e2e/mock_api.py" >"$OUT/$name.server.log" 2>&1 &
  server=$!
  for _ in $(seq 180); do
    curl -sf -o /dev/null "http://127.0.0.1:$port/login" && break
    kill -0 $server 2>/dev/null || { echo "FAIL [$name] the mock server did not start (port $port)"; rm -rf "$tmp"; return 1; }
    sleep 1
  done
  # in the background, so that a signal is handled at once and not when the browser is done
  docker run --rm --name "$box" --network host -v "$ROOT/tests/e2e:/e2e:ro" -v "$OUT:/out" -e NODE_PATH=/usr/src/app/node_modules \
    -e E2E_BASE="http://127.0.0.1:$port" -e E2E_OUT="/out/$name.json" -e E2E_ONLY="${E2E_ONLY:-}" \
    -e E2E_SHOTS="${E2E_SHOTS:+/out/shots/$name-}" -e E2E_VERBOSE="${E2E_VERBOSE:-}" \
    -e E2E_SLOW="${E2E_SLOW:-$(awk -v n="$(nproc)" '{ f = $1 / n; print (f < 1 ? 1 : f > 4 ? 4 : f) }' /proc/loadavg)}" \
    "$IMAGE" node /e2e/controls/harness.js "$area" "$major" >"$OUT/$name.log" 2>&1 &
  client=$!
  wait $client && code=0
  kill $server 2>/dev/null; wait $server 2>/dev/null
  rm -rf "$tmp"
  # a mock server that had to answer 500 hides a defect
  grep -n 'Traceback' "$OUT/$name.server.log" >/dev/null && { echo "FAIL [$name] the server raised an exception:"; grep -A40 'Traceback' "$OUT/$name.server.log" | tail -12; code=1; }
  cat "$OUT/$name.log"
  return $code
}

failed=0
pids=()
trap 'kill $(jobs -p) 2>/dev/null; wait; exit 130' INT TERM
for area in $AREAS; do
  for major in $MAJORS; do
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n; done
    # another program may use a port (dev machines are shared): its page must not be tested instead of ours
    while (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; do PORT=$((PORT + 1)); done
    run_one "$area" "$major" "$PORT" & pids+=($!)
    PORT=$((PORT + 1))
  done
done
for p in "${pids[@]}"; do wait "$p" || failed=1; done
echo "results in $OUT"
if [ $# -eq 0 ] && [ -z "${E2E_ONLY:-}" ]; then
  python3 "$ROOT/tests/e2e/controls/coverage.py" "$OUT"/*-[45].json || failed=1
fi
exit $failed
