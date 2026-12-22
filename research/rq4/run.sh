#!/usr/bin/env bash
# RQ4 experiment runner — brings up the stack, wires the API through the fault
# proxy, verifies the injector with the self-test, then runs every phase for
# both limiter variants. The API container is restarted before each phase:
# degrade() never returns to redis mode (shared-store.ts:127-149), so each
# phase needs a clean limiter instance or the measurement is contaminated.
#
# Usage (repo root):  bash research/rq4/run.sh
# Requires: docker compose v2.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RQ4="$REPO/research/rq4"
CTRL="$(mktemp -d /tmp/opencode/rq4-control.XXXXXX 2>/dev/null || mktemp -d)"
OUT="$RQ4/out"
mkdir -p "$OUT"
# The compose API image runs as a non-root user; host-created directories must
# be writable from inside the containers.
chmod 777 "$CTRL" "$OUT"
echo "pass" > "$CTRL/mode"
chmod 666 "$CTRL/mode"

log() { printf '\n=== %s ===\n' "$*"; }

compose() { docker compose -f "$REPO/docker-compose.yml" "$@"; }

cleanup() {
  log "cleanup"
  echo "pass" > "$CTRL/mode" || true
  docker rm -f rq4-variant rq4-proxy rq4-api >/dev/null 2>&1 || true
  compose start api >/dev/null 2>&1 || true
  rm -rf "$CTRL"
}
trap cleanup EXIT

run_phase() { # $1=variant $2=container $3=phase [$4=restart_ms]
  local variant="$1" name="$2" phase="$3" restart_ms="${4:-0}"
  compose run --rm -T \
    -v "$RQ4:/rq4:ro" -v "$CTRL:/control" -v "$OUT:/out" \
    -e API_HOST="$name" -e RQ4_VARIANT="$variant" -e RQ4_PHASE="$phase" \
    -e RQ4_CONTROL=/control/mode -e RQ4_OUT=/out -e RQ4_RESTART_MS="$restart_ms" \
    api node /rq4/run.mjs
}

run_variant() { # $1=variant $2=container
  local variant="$1" name="$2" phase t0 t1
  for phase in baseline stall midwindow refuse; do
    log "$variant / $phase — restarting $name for a clean limiter instance"
    docker restart "$name" >/dev/null
    run_phase "$variant" "$name" "$phase"
  done
  log "$variant / restart-recovery — measuring operational recovery time"
  t0=$(date +%s%3N)
  docker restart "$name" >/dev/null
  t1=$(date +%s%3N)
  run_phase "$variant" "$name" restart $((t1 - t0))
}

log "1/8 starting stack (postgres, redis, ipfs, api)"
compose up -d --build postgres redis ipfs api

log "2/8 waiting for the stock API to be healthy"
for i in $(seq 1 90); do
  if curl -fsS "http://localhost:${API_PORT:-3010}/health" >/dev/null 2>&1; then
    echo "api healthy after ${i}s"
    break
  fi
  [ "$i" -eq 90 ] && { echo "API never healthy"; exit 1; }
  sleep 1
done

log "3/8 stopping the stock API; starting proxy + experiment API"
compose stop api
compose run -d --name rq4-proxy \
  -v "$RQ4:/rq4:ro" -v "$CTRL:/control" \
  -e RQ4_CONTROL=/control/mode \
  api node /rq4/proxy.js
sleep 1
compose run -d --name rq4-api \
  -e REDIS_URL=redis://rq4-proxy:6399 \
  api node dist/src/infrastructure/api/server.js

log "4/8 injector self-test (proxy really produces pass/refuse/stall/midwindow)"
compose run --rm -T \
  -v "$RQ4:/rq4:ro" -v "$CTRL:/control" \
  -e RQ4_CONTROL=/control/mode \
  api node /rq4/selftest.mjs

log "5/8 VARIANT 1/2: production limiter (fails open)"
run_variant prod rq4-api

log "6/8 VARIANT 2/2: fail-closed preload (experiment only)"
mkdir -p "$OUT/logs"
docker logs rq4-api >"$OUT/logs/rq4-api.log" 2>&1 || true
docker rm -f rq4-api
compose run -d --name rq4-variant \
  -v "$RQ4:/rq4:ro" \
  -e REDIS_URL=redis://rq4-proxy:6399 \
  api node -r /rq4/fail-closed.js dist/src/infrastructure/api/server.js
run_variant fail-closed rq4-variant

log "7/8 results"
mkdir -p "$OUT/logs"
docker logs rq4-api >"$OUT/logs/rq4-api.log" 2>&1 || true
docker logs rq4-variant >"$OUT/logs/rq4-variant.log" 2>&1 || true
docker logs rq4-proxy >"$OUT/logs/rq4-proxy.log" 2>&1 || true
ls -la "$OUT"

log "8/8 done — trap will restore the stock API"
