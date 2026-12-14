#!/usr/bin/env bash
# Local detached runner for mesh-voice (no systemd needed).
# Starts mesh_voice.py --speech with the real local engines, detached via
# setsid/nohup, with a pidfile and log so it can be stopped cleanly.
#
#   ./run-service.sh [start]   start (default) if not already running
#   ./run-service.sh stop      stop via pidfile (SIGTERM, then SIGKILL)
#   ./run-service.sh status    report pid + listening line
#
# Configuration by environment (safe loopback default):
#   MESH_VOICE_BIND   bind IP   (default: 127.0.0.1)
#   MESH_VOICE_PORT   port      (default: 10001)
#   MESH_VOICE_BOT    bot id    (default: mesh-voice)
#   MESH_VOICE_LOG    log file  (default: <repo>/mesh-voice.log)
#   MESH_VOICE_PIDFILE pidfile  (default: <repo>/mesh-voice.pid)
#   MESH_VOICE_LAYER2=1         also answer Agent-Mesh-style relay calls
#   MESH_VOICE_SID_ID           SID id this endpoint stands for (sid_...)
#   MESH_VOICE_CARD_ID          CARD id (dna_...)
#   MESH_VOICE_CARD_ACTING_HASH CARD acting_hash (64 hex over the 7 acting keys)
#   MESH_VOICE_REQUIRE_IDENTITY=1  refuse to serve without that SID/CARD binding
#   MESH_VOICE_REQUIRE_CARD=1      refuse callers without a valid Card Genesis
# For the tailnet deployment use mesh-voice.service on the host that
# owns the tailnet IP instead (see SERVICE.md).
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
BIND="${MESH_VOICE_BIND:-127.0.0.1}"
PORT="${MESH_VOICE_PORT:-10001}"
BOT="${MESH_VOICE_BOT:-mesh-voice}"
LOG="${MESH_VOICE_LOG:-$DIR/mesh-voice.log}"
PIDFILE="${MESH_VOICE_PIDFILE:-$DIR/mesh-voice.pid}"
ACTION="${1:-start}"

running_pid() {
    [ -f "$PIDFILE" ] || return 1
    pid="$(cat "$PIDFILE" 2>/dev/null || true)"
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

case "$ACTION" in
  stop)
    if running_pid; then
        pid="$(cat "$PIDFILE")"
        kill "$pid" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.5
        done
        kill -9 "$pid" 2>/dev/null || true
        echo "stopped pid $pid"
    else
        echo "not running (no live pidfile)"
    fi
    rm -f "$PIDFILE"
    ;;
  status)
    if running_pid; then
        echo "running pid $(cat "$PIDFILE") bind=$BIND port=$PORT log=$LOG"
        grep -E "listening|speech pipeline" "$LOG" 2>/dev/null | tail -2 || true
    else
        echo "not running"
        exit 1
    fi
    ;;
  start)
    if running_pid; then
        echo "already running pid $(cat "$PIDFILE") (log: $LOG)"
        exit 0
    fi
    rm -f "$PIDFILE"
    LAYER2_ARGS=""
    if [ "${MESH_VOICE_LAYER2:-}" = "1" ]; then LAYER2_ARGS="--layer2"; fi
    ID_ARGS=()
    [ -n "${MESH_VOICE_SID_ID:-}" ] && ID_ARGS+=(--sid-id "$MESH_VOICE_SID_ID")
    [ -n "${MESH_VOICE_CARD_ID:-}" ] && ID_ARGS+=(--card-id "$MESH_VOICE_CARD_ID")
    [ -n "${MESH_VOICE_CARD_ACTING_HASH:-}" ] && \
        ID_ARGS+=(--card-acting-hash "$MESH_VOICE_CARD_ACTING_HASH")
    [ "${MESH_VOICE_REQUIRE_IDENTITY:-}" = "1" ] && ID_ARGS+=(--require-identity)
    [ "${MESH_VOICE_REQUIRE_CARD:-}" = "1" ] && ID_ARGS+=(--require-card)
    setsid nohup ./venv/bin/python mesh_voice.py \
        --bot "$BOT" --bind "$BIND" --port "$PORT" \
        --greeting greeting.mp3 --speech $LAYER2_ARGS "${ID_ARGS[@]}" \
        >>"$LOG" 2>&1 </dev/null &
    echo $! >"$PIDFILE"
    # Wait up to 15s for the endpoint to announce it is listening
    # (real-engine init can take a few seconds on a cold start).
    started=""
    for _ in $(seq 1 30); do
        if ! running_pid; then break; fi
        if tail -50 "$LOG" 2>/dev/null | grep -q "listening on $BIND:$PORT"; then
            started=1; break
        fi
        sleep 0.5
    done
    if [ -n "$started" ]; then
        echo "started pid $(cat "$PIDFILE") listening on $BIND:$PORT log=$LOG pidfile=$PIDFILE"
    else
        echo "FAILED to start; last log lines:" >&2
        tail -15 "$LOG" >&2 || true
        exit 1
    fi
    ;;
  *)
    echo "usage: $0 [start|stop|status]" >&2
    exit 2
    ;;
esac
