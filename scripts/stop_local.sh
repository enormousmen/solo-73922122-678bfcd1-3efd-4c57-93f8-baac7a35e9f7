#!/usr/bin/env bash
# Stop the natively-started drill stack (started by scripts/run_local.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PID_DIR="$ROOT/.drill-state/pids"

for name in drill web; do
  pf="$PID_DIR/$name.pid"
  if [[ -f "$pf" ]]; then
    pid="$(cat "$pf")"
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      for _ in $(seq 1 20); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
      done
      kill -9 "$pid" 2>/dev/null || true
      echo "[stop-local] stopped $name (pid $pid)"
    fi
    rm -f "$pf"
  fi
done
# Fallback: clean up any lingering module processes from this workspace.
pkill -f "web.server" 2>/dev/null || true
pkill -f "uvicorn drill.main:app" 2>/dev/null || true
echo "[stop-local] done."
