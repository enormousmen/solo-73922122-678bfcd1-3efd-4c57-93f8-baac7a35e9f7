#!/usr/bin/env bash
# =============================================================================
# Root-rotation drill — guided end-to-end demo.
#
# Runs against the Docker Compose stack (default ports) or a native run
# (scripts/run_local.sh), using only curl + standard shell tools (python3 is
# used only for optional pretty summaries; assertions are grep-based and work
# without jq).
#
#   ./demo/demo.sh                         # http://127.0.0.1:8000 / https://127.0.0.1:8443
#   DRILL_BASE=http://drill:8000 SITE_BASE=https://web:8443 ./demo/demo.sh
#
# The script is idempotent: it calls POST /api/reset first, so the trust groups
# and the canonical chain return to their initial state before the story plays.
# =============================================================================
set -u -o pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DRILL_BASE="${DRILL_BASE:-http://127.0.0.1:8000}"
SITE_BASE="${SITE_BASE:-https://127.0.0.1:8443}"
TRUST_DIR="${TRUST_DIR:-$ROOT/pki/out/trust}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0; FAIL=0
CURL_COMMON=(-sS --max-time 30)

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  say()  { echo -e "\033[36m==>\033[0m $*"; }
  banner() { echo; echo -e "\033[1m\033[36m──────── $* ────────\033[0m"; }
  ok()   { echo -e "  \033[32mPASS\033[0m  $*"; PASS=$((PASS+1)); }
  bad()  { echo -e "  \033[31mFAIL\033[0m  $*"; FAIL=$((FAIL+1)); }
else
  say()  { echo "==> $*"; }
  banner() { echo; echo "-------- $* --------"; }
  ok()   { echo "  PASS  $*"; PASS=$((PASS+1)); }
  bad()  { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
fi

pretty() {
  if command -v python3 >/dev/null 2>&1; then python3 -m json.tool 2>/dev/null || cat; else cat; fi
}

# Body matching is whitespace-insensitive because FastAPI/Starlette emits
# compact JSON (no spaces after ':' / ',').
body_flat() { tr -d ' \t\r\n' < "$TMP/body.json"; }
body_has() { body_flat | grep -Fq -- "${1// /}"; }
body_count() { body_flat | grep -oF -- "${1// /}" | wc -l | tr -d ' '; }

show_summary() {
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$TMP/body.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for c, s in d.get("summary", {}).items():
    print(f"  chain={c:9s} total={s['total']} passed={s['passed']} failed={s['failed']} failed_groups={s['failed_groups']}")
    for f in s.get("failures", []):
        print(f"      x {f['group_id']}: [{f.get('verify_code')}] {f['reason']}")
print("  gate.eligible =", d.get("gate", {}).get("eligible"))
PY
  else
    pretty < "$TMP/body.json" | grep -E '"failed_groups"|"eligible"' | head
  fi
}

show_groups() {
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$TMP/body.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for g in d.get("groups", []):
    print(f"  {g['id']:10s} {g['name']:18s} roots={','.join(g['trusted_roots']):7s} registered={g['registered']}")
PY
  else
    pretty < "$TMP/body.json" | grep -E '"id"|"name"|"trusted_roots"' | head -30
  fi
}

# api METHOD PATH [JSON_BODY] -> body in $TMP/body.json, status in $HTTP_CODE
api() {
  local method="$1" path="$2" data="${3:-}"
  local args=("${CURL_COMMON[@]}" -X "$method" -o "$TMP/body.json" -w '%{http_code}' "$DRILL_BASE$path")
  if [[ -n "$data" ]]; then args+=(-H 'Content-Type: application/json' --data "$data"); fi
  HTTP_CODE="$(curl "${args[@]}" 2>"$TMP/curl.err")" || HTTP_CODE="000"
  if [[ "$HTTP_CODE" == "000" ]]; then
    echo "curl to $DRILL_BASE$path failed: $(cat "$TMP/curl.err")" >&2
  fi
}

# site_get CA_FILE PATH -> prints response body; sets SITE_CODE
site_get() {
  local ca="$1" path="$2"
  local args=("${CURL_COMMON[@]}" -o "$TMP/site.body" -w '%{http_code}')
  if [[ -n "$ca" ]]; then args+=(--cacert "$ca"); else args+=(-k); fi
  SITE_CODE="$(curl "${args[@]}" "$SITE_BASE$path" 2>"$TMP/site.err")" || SITE_CODE="000"
  cat "$TMP/site.body" 2>/dev/null || true
  if [[ "$SITE_CODE" == "000" ]]; then
    echo "  (TLS/HTTP error: $(grep -o 'unable to get local issuer certificate\|certificate has expired\|self.signed certificate[^"]*\|Connection refused[^"]*' "$TMP/site.err" | head -1 || cat "$TMP/site.err"))" >&2
  fi
}

wait_ready() {
  say "waiting for drill control plane at $DRILL_BASE ..."
  for i in $(seq 1 60); do
    if curl -fsS --max-time 3 "$DRILL_BASE/api/health" >/dev/null 2>&1; then
      say "control plane is ready."; return 0
    fi
    sleep 0.5
  done
  echo "drill API not reachable at $DRILL_BASE — start the stack first (docker compose up -d --build or scripts/run_local.sh)" >&2
  exit 2
}

# --------------------------------------------------------------------------- #
banner "0. 就绪检查与演练复位"
wait_ready
if [[ ! -d "$TRUST_DIR" ]]; then
  echo "trust bundles not found at $TRUST_DIR" >&2
  echo "For Compose, pki-init writes them into ./pki/out automatically." >&2
  exit 2
fi
say "POST /api/reset （三组信任恢复初始、正式入口回到现行链，保证演示可重复）"
api POST /api/reset '{}'
echo "HTTP $HTTP_CODE"
[[ "$HTTP_CODE" == "200" ]] && ok "reset returned 200" || bad "reset failed (HTTP $HTTP_CODE)"

banner "1. 初始信任组：只信旧根 / 只信新根 / 两根都信"
api GET /api/groups
echo "HTTP $HTTP_CODE"; show_groups
body_has '"id":"old-only"' && body_has '"id":"new-only"' && body_has '"id":"both"' \
  && ok "three built-in trust groups registered" || bad "expected the three built-in groups"

banner "2. 探测期间现行 HTTPS 照常响应（真实 TLS + 信任 bundle）"
say "curl --cacert $TRUST_DIR/old-only.pem $SITE_BASE/healthz （初始正式入口=现行链）"
site_get "$TRUST_DIR/old-only.pem" /healthz
echo "  -> HTTP $SITE_CODE"
[[ "$SITE_CODE" == "200" ]] && ok "old-root client completes TLS and gets 200 from the live current site" \
  || bad "old-root client should reach the current chain (HTTP $SITE_CODE)"

say "对照：仍只持新根 bundle 的客户端访问现行链应握手失败"
site_get "$TRUST_DIR/new-only.pem" /healthz >/dev/null
echo "  -> HTTP $SITE_CODE (000 = TLS verification failed)"
[[ "$SITE_CODE" != "200" ]] && ok "new-only bundle fails against the current chain as expected" \
  || bad "new-only bundle unexpectedly succeeded on current chain"

banner "3. 首次真实握手核对两条链：分别返回失败的客户端组"
say 'POST /api/probe  {"chains":["current","candidate"]}'
api POST /api/probe '{"chains":["current","candidate"]}'
echo "HTTP $HTTP_CODE"; show_summary
body_has '"failed_groups":["new-only"]' && ok "现行链(current) 失败组 = new-only（只信新根）" \
  || bad "expected current-chain failures [new-only]"
body_has '"failed_groups":["old-only"]' && ok "候选链(candidate) 失败组 = old-only（只信旧根）" \
  || bad "expected candidate-chain failures [old-only]"
body_has '"eligible":false' && ok "闸门判定：两条链未同时通过全部组，不允许换链" \
  || bad "gate should be ineligible initially"

banner "4. 补齐前尝试换链 -> 必须被闸门拦截，现行链继续服务"
say 'POST /api/switch  {}'
api POST /api/switch '{}'
echo "HTTP $HTTP_CODE"
pretty < "$TMP/body.json" | grep -E '"applied"|"reason"|"decision"|"message"' | head -8
[[ "$HTTP_CODE" == "409" ]] && ok "switch rejected with 409" || bad "expected 409 gate refusal (got $HTTP_CODE)"
body_has '"reason":"gate_failed"' && ok "response reason=gate_failed" || bad "missing gate_failed reason"
api GET /api/state
body_has '"active_chain":"current"' && ok "state shows canonical still on current chain" \
  || bad "canonical chain should remain current"
site_get "$TRUST_DIR/old-only.pem" /healthz >/dev/null
[[ "$SITE_CODE" == "200" ]] && ok "blocked cutover did not affect live current HTTPS (old-root client still 200)" \
  || bad "live site changed after blocked switch"

banner "5. 探测期间修改信任：先给 old-only 组补上新根"
say 'PUT /api/groups/old-only/trust  {"roots":["old","new"]}'
api PUT /api/groups/old-only/trust '{"roots":["old","new"]}'
echo "HTTP $HTTP_CODE"
pretty < "$TMP/body.json" | grep -E '"id"|"trusted_roots"|"message"' | head -6
body_has '"trusted_roots":["old","new"]' && ok "old-only group now trusts both roots" \
  || bad "old-only trust update not reflected"

say "重新探测：候选链应全部通过；但现行链仍被 new-only 卡住"
api POST /api/probe '{"chains":["current","candidate"]}'
show_summary
[[ "$(body_count '"failed":0')" -ge 1 ]] && ok "candidate chain now has 0 failures after old-only remediation" \
  || bad "candidate should have 0 failures after old-only fix"
body_has '"failed_groups":["new-only"]' && ok "current chain still fails [new-only] (needs old root too)" \
  || bad "current should still fail new-only"

say "再次尝试换链 -> 仍被拦截，阻塞项明确指向 current/new-only"
api POST /api/switch '{}'
echo "HTTP $HTTP_CODE"
[[ "$HTTP_CODE" == "409" ]] && ok "second switch still blocked (409)" || bad "expected second 409"
body_has '"chain":"current"' && body_has '"group_id":"new-only"' \
  && ok "blocking list names current x new-only" || bad "blocking list should name current/new-only"

banner "6. 补齐 new-only 组（也加上旧根，保证切换/回退都不断连）"
say 'PUT /api/groups/new-only/trust  {"roots":["old","new"]}'
api PUT /api/groups/new-only/trust '{"roots":["old","new"]}'
body_has '"trusted_roots":["old","new"]' && ok "new-only group now trusts both roots" \
  || bad "new-only trust update not reflected"

say "最终核对：两条链 × 全部已登记组"
api POST /api/probe '{"chains":["current","candidate"]}'
echo "HTTP $HTTP_CODE"; show_summary
[[ "$(body_count '"failed":0')" -ge 2 ]] && ok "both chains report 0 failures (6/6 handshakes green)" \
  || bad "both chains should be fully green"
body_has '"eligible":true' && ok "gate eligible" || bad "gate should be eligible after full remediation"

banner "7. 闸门通过，启用候选链"
say 'POST /api/switch  {}'
api POST /api/switch '{}'
echo "HTTP $HTTP_CODE"
pretty < "$TMP/body.json" | grep -E '"applied"|"action"|"active_chain"|"message"' | head -8
[[ "$HTTP_CODE" == "200" ]] && ok "switch applied (200)" || bad "switch failed (HTTP $HTTP_CODE)"
body_has '"applied":true' && body_has '"active_chain":"candidate"' && ok "canonical listener now presents the candidate chain" \
  || bad "response did not confirm candidate active"

banner "8. 换链后用真实 TLS 复核正式入口"
say "curl --cacert $TRUST_DIR/both.pem $SITE_BASE/ （应报告 active_chain=candidate，签发者=新中间 CA I2）"
site_get "$TRUST_DIR/both.pem" /
echo "  -> HTTP $SITE_CODE"
[[ "$SITE_CODE" == "200" ]] && ok "dual-trust client reaches switched canonical site" || bad "both bundle should work post-switch"
grep -q 'Drill New Intermediate CA I2' "$TMP/site.body" \
  && ok "canonical certificate issuer is the NEW intermediate I2" || bad "canonical is not presenting the candidate chain"

say "已补齐的新根客户端（new-only.pem）访问正式入口 -> 200"
site_get "$TRUST_DIR/new-only.pem" /healthz >/dev/null
[[ "$SITE_CODE" == "200" ]] && ok "new-root-only client works after cutover" || bad "new-only bundle should work on candidate"

say "未补齐的旧根客户端（仍是初始 old-only.pem）访问正式入口 -> 握手失败（这就是必须提前补信任的原因）"
site_get "$TRUST_DIR/old-only.pem" /healthz >/dev/null
echo "  -> HTTP $SITE_CODE (000 = 证书校验失败)"
[[ "$SITE_CODE" != "200" ]] && ok "un-remediated old-root client is locked out after switch (demonstrates the risk)" \
  || bad "old-only bundle should fail on candidate chain"

say 'POST /api/probe  {"chains":["canonical"]} （演练组当前配置均为双根，应全绿）'
api POST /api/probe '{"chains":["canonical"]}'
show_summary
body_has '"eligible":true' && ok "canonical endpoint probe green for all remediated groups" || bad "canonical probe not green"

banner "9. 回退演示：POST /api/rollback"
api POST /api/rollback '{}'
echo "HTTP $HTTP_CODE"
pretty < "$TMP/body.json" | grep -E '"applied"|"action"|"active_chain"|"message"' | head -8
[[ "$HTTP_CODE" == "200" ]] && ok "rollback applied" || bad "rollback failed (HTTP $HTTP_CODE)"
site_get "$TRUST_DIR/old-only.pem" /healthz >/dev/null
[[ "$SITE_CODE" == "200" ]] && ok "after rollback, old-root client reaches the current chain again" \
  || bad "old-root client should work after rollback"

banner "10. 审计轨迹"
api GET '/api/audit?limit=20'
pretty < "$TMP/body.json" | grep -E '"event"|"ts"' | head -30
body_has 'cutover.blocked' && body_has 'trust.updated' && body_has 'cutover.applied' && body_has 'rollback.applied' \
  && ok "audit trail contains trust updates, blocked/applied cutover and rollback" \
  || bad "audit trail missing expected events"

banner "结果汇总"
echo "  assertions passed: $PASS"
echo "  assertions failed: $FAIL"
if [[ "$FAIL" -gt 0 ]]; then
  echo "DEMO CHECKS FAILED" >&2
  exit 1
fi
echo "DEMO OK — 两条链均通过全部已登记信任组后才换链；探测期间改信任与补齐后换链的流程已验证。"
