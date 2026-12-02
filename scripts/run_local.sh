#!/usr/bin/env bash
# Start the root-rotation drill natively (no Docker required).
#
# Usage:
#   PYTHON=/path/to/venv/bin/python ./scripts/run_local.sh
#
# The Python interpreter must have fastapi, uvicorn[standard], cryptography
# installed (see services/*/requirements.txt).  Logs and pid files live under
# .drill-state/.  Stop with ./scripts/stop_local.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-python3}"
STATE_DIR="$ROOT/.drill-state"
LOG_DIR="$STATE_DIR/logs"
PID_DIR="$STATE_DIR/pids"
mkdir -p "$LOG_DIR" "$PID_DIR"

if ! "$PYTHON" -c "import fastapi, uvicorn, cryptography" 2>/dev/null; then
  echo "[run-local] $PYTHON is missing required packages." >&2
  echo "[run-local] Create a venv and install:" >&2
  echo "    python3 -m venv .venv && .venv/bin/pip install -r services/web/requirements.txt -r services/drill/requirements.txt" >&2
  echo "  then re-run with: PYTHON=\$PWD/.venv/bin/python ./scripts/run_local.sh" >&2
  exit 1
fi

# 1) PKI (generate once; set REGEN_PKI=1 to force regeneration)
if [[ ! -f "$ROOT/pki/out/manifest.json" || "${REGEN_PKI:-0}" == "1" ]]; then
  echo "[run-local] generating PKI into $ROOT/pki/out ..."
  "$PYTHON" "$ROOT/pki/generate_pki.py" --out "$ROOT/pki/out" > "$LOG_DIR/pki.log" 2>&1
fi

# 2) web target (three TLS listeners)
WEB_PID_FILE="$PID_DIR/web.pid"
if [[ -f "$WEB_PID_FILE" ]] && kill -0 "$(cat "$WEB_PID_FILE")" 2>/dev/null; then
  echo "[run-local] web already running (pid $(cat "$WEB_PID_FILE"))"
else
  echo "[run-local] starting web on https://127.0.0.1:{8443,8444,8445} ..."
  PKI_DIR="$ROOT/pki/out" \
  DRILL_ADMIN_TOKEN="${DRILL_ADMIN_TOKEN:-drill-internal-token}" \
  WEB_HOST=127.0.0.1 \
  WEB_CANONICAL_PORT=8443 WEB_CURRENT_PORT=8445 WEB_CANDIDATE_PORT=8444 \
  PYTHONPATH="$ROOT/services/web${PYTHONPATH:+:$PYTHONPATH}" \
  nohup "$PYTHON" -m web.server > "$LOG_DIR/web.log" 2>&1 &
  echo $! > "$WEB_PID_FILE"
fi

# 3) drill control plane
DRILL_PID_FILE="$PID_DIR/drill.pid"
if [[ -f "$DRILL_PID_FILE" ]] && kill -0 "$(cat "$DRILL_PID_FILE")" 2>/dev/null; then
  echo "[run-local] drill already running (pid $(cat "$DRILL_PID_FILE"))"
else
  echo "[run-local] starting drill on http://127.0.0.1:8000 ..."
  PKI_DIR="$ROOT/pki/out" \
  STATE_DIR="$STATE_DIR" \
  DRILL_ADMIN_TOKEN="${DRILL_ADMIN_TOKEN:-drill-internal-token}" \
  WEB_ADMIN_BASE="https://127.0.0.1:8443" \
  TARGET_CURRENT_URL="https://127.0.0.1:8445" \
  TARGET_CANDIDATE_URL="https://127.0.0.1:8444" \
  TARGET_CANONICAL_URL="https://127.0.0.1:8443" \
  TLS_SERVER_NAME="site.local" \
  DRILL_HOST="127.0.0.1" DRILL_PORT="8000" \
  PYTHONPATH="$ROOT/services/drill${PYTHONPATH:+:$PYTHONPATH}" \
  nohup "$PYTHON" -m uvicorn drill.main:app --host 127.0.0.1 --port 8000 \
    > "$LOG_DIR/drill.log" 2>&1 &
  echo $! > "$DRILL_PID_FILE"
fi

# 4) wait for readiness
echo "[run-local] waiting for readiness ..."
for i in $(seq 1 40); do
  if curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1 \
     && curl -kfsS https://127.0.0.1:8443/healthz >/dev/null 2>&1; then
    echo "[run-local] stack is up."
    echo "  drill API : http://127.0.0.1:8000  (docs: /docs)"
    echo "  site      : https://127.0.0.1:8443  (canonical, switchable)"
    echo "  chains    : https://127.0.0.1:8445 current | https://127.0.0.1:8444 candidate"
    echo "  demo      : ./demo/demo.sh"
    echo "  logs      : $LOG_DIR/{web,drill}.log"
    echo "  stop      : ./scripts/stop_local.sh"
    exit 0
  fi
  sleep 0.5
done

echo "[run-local] timed out waiting for readiness; recent logs:" >&2
tail -n 30 "$LOG_DIR/web.log" >&2 || true
tail -n 30 "$LOG_DIR/drill.log" >&2 || true
exit 1
