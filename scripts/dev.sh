#!/usr/bin/env bash
# Start/stop a throwaway ShellGate instance for manual testing (data in temp/dev).
# It listens on all interfaces (BIND=127.0.0.1 restricts it to this host) and
# writes the host's primary address into agent tickets (override PUBLIC_HOST).
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=${PORT:-18090}; SSHPORT=${SSHPORT:-18222}; DIR=temp/dev
BIND=${BIND-}   # empty = every IPv4 and IPv6 address
PUBLIC_HOST=${PUBLIC_HOST:-$(ip route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}')}
PUBLIC_HOST=${PUBLIC_HOST:-127.0.0.1}
case "${1:-start}" in
  start)
    mkdir -p "$DIR"
    if [ -f "$DIR/pid" ] && kill -0 "$(cat "$DIR/pid")" 2>/dev/null; then echo "already running (pid $(cat "$DIR/pid"))"; exit 0; fi
    SHELLGATE_LISTEN=$BIND:$PORT SHELLGATE_SSH_LISTEN=$BIND:$SSHPORT SHELLGATE_DATA_DIR=$DIR \
    SHELLGATE_PASSWORD=${SHELLGATE_PASSWORD:-devpass} SHELLGATE_PUBLIC_URL=http://$PUBLIC_HOST:$PORT SHELLGATE_LOG_LEVEL=debug \
      nohup ./bin/shellgate serve > "$DIR/server.log" 2>&1 &
    echo $! > "$DIR/pid"
    expected=$(./bin/shellgate version)
    ready=false
    for _ in $(seq 1 30); do
      kill -0 "$(cat "$DIR/pid")" 2>/dev/null || break
      if out=$(curl -sf "http://127.0.0.1:$PORT/api/health" 2>/dev/null) &&
        python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not (d.get("ok") is True and d.get("version") == sys.argv[1]))' "$expected" <<< "$out" 2>/dev/null; then
        ready=true
        break
      fi
      sleep 0.2
    done
    if [ "$ready" != true ]; then
      echo "service did not become healthy at version $expected; see: $DIR/server.log" >&2
      kill "$(cat "$DIR/pid")" 2>/dev/null || true
      rm -f "$DIR/pid"
      exit 1
    fi
    echo "started pid $(cat "$DIR/pid") on ${BIND:-*}:$PORT (ssh ${BIND:-*}:$SSHPORT), tickets use http://$PUBLIC_HOST:$PORT"
    if [ -z "${SHELLGATE_PASSWORD:-}" ] && [ "$BIND" != 127.0.0.1 ] && [ "$BIND" != localhost ]; then
      echo "warning: reachable from the network with the default password devpass; set SHELLGATE_PASSWORD or BIND=127.0.0.1" >&2
    fi;;
  stop)
    [ -f "$DIR/pid" ] && kill "$(cat "$DIR/pid")" 2>/dev/null && echo stopped; rm -f "$DIR/pid";;
  restart) "$0" stop; sleep 0.5; "$0" start;;
  log) tail -n "${2:-40}" "$DIR/server.log";;
esac
