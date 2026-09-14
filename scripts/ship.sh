#!/usr/bin/env bash
# One-step delivery: vet + unit tests + UI type-check/build + binaries, then
# commit every change and restart the local instance (scripts/dev.sh).
# Usage: scripts/ship.sh "commit message" [--smoke]
set -euo pipefail
cd "$(dirname "$0")/.."
MSG=${1:-}
[ -n "$MSG" ] || { echo "usage: scripts/ship.sh \"commit message\" [--smoke]"; exit 2; }
SMOKE=${2:-}

echo "== go vet + tests"; go vet ./... && go test ./...
echo "== web build";      (cd web && npm run build >/dev/null)
rm -rf internal/webembed/dist && cp -r web/dist internal/webembed/dist && touch internal/webembed/dist/.gitkeep
echo "== binaries";       make -s server
if [ "$SMOKE" = "--smoke" ]; then echo "== smoke"; ./scripts/smoke.sh | tail -3; fi

echo "== commit"
git add -A
if git diff --cached --name-only | grep -E '^(bin/|data/|temp/)|\.db(-wal|-shm)?$|master\.key|known_hosts' ; then
  echo "refusing to commit runtime data or binaries (fix .gitignore)"; exit 1
fi
if git diff --cached --quiet; then echo "nothing to commit"; else git commit -q -m "$MSG" && git log --oneline -1; fi
# Rebuild so the binaries carry the committed version instead of "<prev>-dirty".
make -s server

echo "== restart local instance"
scripts/dev.sh restart
