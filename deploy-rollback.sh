#!/usr/bin/env bash
# Single-host deploy / rollback for the mesh-voice loopback service.
#
#   ./deploy-rollback.sh deploy <commit>   checkout <commit>, restart, probe
#   ./deploy-rollback.sh rollback          checkout the recorded previous
#                                          commit, restart, probe, and
#                                          verify identity hashes unchanged
#   ./deploy-rollback.sh probe             listen + loopback test_phone only
#   ./deploy-rollback.sh status
#
# Restart/probe go through run-service.sh, so the identity env must be
# exported exactly as documented in DEPLOY.md (MESH_VOICE_LAYER2,
# MESH_VOICE_SID_ID, MESH_VOICE_CARD_ID, MESH_VOICE_CARD_ACTING_HASH,
# MESH_VOICE_REQUIRE_IDENTITY=1). The Meshenger TCP door and the Layer-2
# door are unchanged; this script only moves the code checkout.
#
# Honest limits: ONE host, restart downtime on every deploy/rollback
# (no zero-downtime, no rolling deploy, no off-host anything), and the
# rollback is code-only: qr/, models/ and the bot key are never touched,
# which is exactly why their hashes must come back byte-identical.
#
# Fail-closed, by name, never guessing: unknown commit, dirty tree,
# deploy target that is not a descendant of HEAD, missing rollback
# state, rollback target missing from the repo or not an ancestor of
# HEAD, a pidfile pointing at a foreign process, the port still bound
# after stop, changed identity hashes, or a failed probe (a failed
# deploy probe rolls back automatically).
set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="${MESH_VOICE_REPO:-$SCRIPT_DIR}"
cd "$REPO" || { echo "deploy-rollback: cannot cd to $REPO" >&2; exit 1; }
BIND="${MESH_VOICE_BIND:-127.0.0.1}"
PORT="${MESH_VOICE_PORT:-10001}"
BOT="${MESH_VOICE_BOT:-mesh-voice}"
PIDFILE="${MESH_VOICE_PIDFILE:-$REPO/mesh-voice.pid}"
STATE="$REPO/.deploy-state"
LOCK="$REPO/.deploy.lock"
ACTION="${1:-status}"

fail() { echo "deploy-rollback: $*" >&2; exit 1; }
note() { echo "deploy-rollback: $*"; }

lock() {
    mkdir "$LOCK" 2>/dev/null || fail "another deploy/rollback holds $LOCK; refusing to interleave"
    echo $$ > "$LOCK/pid"
    trap 'rm -rf "$LOCK"' EXIT
}

listener_pid() {
    ss -ltnpH "sport = :$PORT" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1
}

check_pidfile() {
    [ -f "$PIDFILE" ] || return 0
    local pid
    pid="$(cat "$PIDFILE" 2>/dev/null || true)"
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
        note "stale pidfile $PIDFILE (pid '${pid:-empty}' not alive); clearing it by name"
        rm -f "$PIDFILE"
        return 0
    fi
    local cmd
    cmd="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
    case "$cmd" in
        *mesh_voice.py*) ;;
        *) fail "pidfile pid $pid is not mesh-voice (cmdline: $cmd); refusing to touch it" ;;
    esac
}

hashes() {
    local f
    for f in "qr/$BOT-card.json" "qr/$BOT-binding.json" "qr/$BOT-manifest.json"; do
        [ -f "$f" ] && sha256sum "$f"
    done
}

wait_port_free() {
    local i
    for i in $(seq 1 20); do
        [ -z "$(listener_pid)" ] && return 0
        sleep 0.5
    done
    fail "service still bound on $BIND:$PORT (pid $(listener_pid)) after stop; refusing to continue"
}

stop_service() {
    check_pidfile
    ./run-service.sh stop || true
    rm -f "$PIDFILE"
    wait_port_free
}

start_service() {
    local owner
    owner="$(listener_pid)"
    [ -n "$owner" ] && fail "port $PORT already bound by pid $owner; refusing to start a second listener"
    ./run-service.sh start || fail "run-service.sh start failed; see $REPO/mesh-voice.log"
    # run-service.sh can match a stale "listening" log line from a previous
    # run while speech engines are still loading; wait for the real socket.
    local i
    for i in $(seq 1 60); do
        owner="$(listener_pid)"
        [ -n "$owner" ] && break
        sleep 0.5
    done
    [ -n "$owner" ] || fail "nothing listening on $BIND:$PORT after start; see $REPO/mesh-voice.log"
    local want
    want="$(cat "$PIDFILE" 2>/dev/null || true)"
    [ "$owner" = "$want" ] || fail "listener pid $owner != pidfile pid $want on $BIND:$PORT; refusing to call this healthy"
    note "listening pid $owner on $BIND:$PORT"
}

probe() {
    check_pidfile
    [ -n "$(listener_pid)" ] || fail "probe: nothing listening on $BIND:$PORT"
    local pub logf
    pub="$(./venv/bin/python -c "
from mesh_crypto import public_key_from_seed
import os
seed = open(os.path.expanduser('~/.config/mesh-voice/$BOT.key'), 'rb').read()
print(public_key_from_seed(seed).hex())
")" || fail "probe: cannot load bot key for $BOT from ~/.config/mesh-voice/"
    logf="$(mktemp /tmp/mv-probe.XXXXXX.log)"
    if timeout 60 ./venv/bin/python test_phone.py --bot-pubkey "$pub" \
            --host "$BIND" --port "$PORT" >"$logf" 2>&1 \
            && grep -q "PASS: full call established" "$logf"; then
        note "probe PASS: loopback test_phone call completed on $BIND:$PORT"
        rm -f "$logf"
        return 0
    fi
    echo "deploy-rollback: probe FAILED: loopback test_phone call did not complete on $BIND:$PORT" >&2
    echo "--- probe log ($logf) ---" >&2
    tail -15 "$logf" >&2 || true
    return 1
}

clean_tree() {
    local dirty
    # own deploy artifacts (state/lock) never count as a dirty tree: their
    # .gitignore entries may not exist yet in an older checkout
    dirty="$(git status --porcelain | grep -v -E '\.deploy[-.](state|lock)' || true)"
    if [ -n "$dirty" ]; then
        echo "$dirty" >&2
        fail "working tree is dirty; refusing to $1 with uncommitted changes (commit or stash first)"
    fi
}

resolve_commit() {
    git rev-parse --verify "$1^{commit}" 2>/dev/null
}

verify_hashes() {
    local before after
    before="$(cat "$STATE.hashes" 2>/dev/null || true)"
    after="$(hashes)"
    if [ "$before" != "$after" ]; then
        { echo "before deploy:"; echo "$before"; echo "now:"; echo "$after"; } >&2
        fail "identity hashes changed across deploy/rollback (qr/ must be byte-identical); refusing to call this a clean rollback"
    fi
    note "identity hashes byte-identical: $(echo "$after" | cut -c1-16 | tr '\n' ' ')"
}

do_rollback() {
    local prev target current
    prev="$(sed -n 's/^previous=//p' "$STATE")"
    target="$(sed -n 's/^deployed=//p' "$STATE")"
    [ -n "$prev" ] || fail "rollback state $STATE has no previous= line; refusing to guess"
    git cat-file -e "$prev^{commit}" 2>/dev/null \
        || fail "rollback target tree missing: commit $prev is not in this repo; refusing to guess"
    current="$(git rev-parse HEAD)"
    [ "$current" = "$prev" ] && fail "already at rollback target $prev; nothing to roll back"
    git merge-base --is-ancestor "$prev" "$current" \
        || fail "rollback target $prev is not an ancestor of current HEAD $current; refusing to guess"
    stop_service
    git checkout "$prev" >/dev/null 2>&1 \
        || fail "git checkout $prev failed; tree left stopped, investigate before continuing"
    note "checked out rollback target $prev (was $current)"
    verify_hashes
    start_service
    probe
    rm -f "$STATE" "$STATE.hashes"
    echo "deploy-rollback: ROLLED BACK to $prev; service probing healthy on $BIND:$PORT; identity hashes identical"
}

case "$ACTION" in
  deploy)
    TARGET="${2:-}"
    [ -n "$TARGET" ] || fail "usage: deploy-rollback.sh deploy <commit>"
    FULL="$(resolve_commit "$TARGET")" \
        || fail "commit '$TARGET' not found in this repo; refusing to guess"
    lock
    clean_tree "deploy"
    PREV="$(git rev-parse HEAD)"
    [ "$FULL" = "$PREV" ] && fail "already at $FULL; nothing to deploy"
    git merge-base --is-ancestor "$PREV" "$FULL" \
        || fail "deploy target $FULL is not a descendant of current HEAD $PREV; refusing to guess (use an ancestor target only via rollback)"
    {
        echo "previous=$PREV"
        echo "deployed=$FULL"
    } > "$STATE"
    hashes > "$STATE.hashes"
    stop_service
    git checkout "$FULL" >/dev/null 2>&1 \
        || fail "git checkout $FULL failed; service stopped, state kept in $STATE for rollback"
    note "deployed $FULL (previous known-good $PREV recorded)"
    if ! start_service; then
        echo "deploy-rollback: start failed after deploying $FULL; rolling back to $PREV" >&2
        do_rollback
        fail "deploy of $FULL failed; rolled back to $PREV"
    fi
    if ! probe; then
        echo "deploy-rollback: probe failed for $FULL; rolling back to $PREV" >&2
        do_rollback
        fail "deploy of $FULL failed its probe; rolled back to $PREV"
    fi
    echo "deploy-rollback: DEPLOYED $FULL healthy on $BIND:$PORT; rollback target $PREV in $STATE"
    ;;
  rollback)
    [ -f "$STATE" ] || fail "no deploy state at $STATE; nothing to roll back to (refusing to guess)"
    lock
    clean_tree "roll back"
    do_rollback
    ;;
  probe)
    probe || exit 1
    ;;
  status)
    echo "HEAD $(git rev-parse HEAD) ($(git log -1 --format=%s))"
    if [ -f "$STATE" ]; then
        echo "deploy state $STATE:"; cat "$STATE"
    else
        echo "deploy state: none (no deploy in flight)"
    fi
    _lp="$(listener_pid)"; echo "listener on $BIND:$PORT: pid ${_lp:-none}"
    if [ -f "$PIDFILE" ]; then
        pid="$(cat "$PIDFILE")"
        kill -0 "$pid" 2>/dev/null && echo "pidfile $PIDFILE: pid $pid alive" \
            || echo "pidfile $PIDFILE: STALE (pid $pid not alive; deploy/probe will clear it by name)"
    else
        echo "pidfile $PIDFILE: absent"
    fi
    ;;
  *)
    echo "usage: $0 [deploy <commit>|rollback|probe|status]" >&2
    exit 2
    ;;
esac
