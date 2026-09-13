#!/usr/bin/env bash
# Start/stop a throwaway ShellGate instance for manual testing (data in temp/dev).
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=${PORT:-18090}; SSHPORT=${SSHPORT:-18222}; DIR=temp/dev
case "${1:-start}" in
  start)
    mkdir -p "$DIR"
    if [ -f "$DIR/pid" ] && kill -0 "$(cat "$DIR/pid")" 2>/dev/null; then echo "already running (pid $(cat "$DIR/pid"))"; exit 0; fi
    SHELLGATE_LISTEN=127.0.0.1:$PORT SHELLGATE_SSH_LISTEN=127.0.0.1:$SSHPORT SHELLGATE_DATA_DIR=$DIR \
    SHELLGATE_PASSWORD=${SHELLGATE_PASSWORD:-devpass} SHELLGATE_PUBLIC_URL=http://127.0.0.1:$PORT SHELLGATE_LOG_LEVEL=debug \
      nohup ./bin/shellgate serve > "$DIR/server.log" 2>&1 &
    echo $! > "$DIR/pid"
    for _ in $(seq 1 30); do curl -sf "http://127.0.0.1:$PORT/api/health" >/dev/null && break; sleep 0.2; done
    echo "started pid $(cat "$DIR/pid") on http://127.0.0.1:$PORT (ssh :$SSHPORT)";;
  stop)
    [ -f "$DIR/pid" ] && kill "$(cat "$DIR/pid")" 2>/dev/null && echo stopped; rm -f "$DIR/pid";;
  restart) "$0" stop; sleep 0.5; "$0" start;;
  log) tail -n "${2:-40}" "$DIR/server.log";;
esac
