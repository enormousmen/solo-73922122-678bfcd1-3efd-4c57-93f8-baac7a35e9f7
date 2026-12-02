#!/usr/bin/env bash
# =============================================================================
# Root-rotation drill — OCSP revocation demo.
#
# Exercises the OCSP responder added to the drill control plane:
#   1. build a real single-cert SHA-1 / no-nonce OCSP request with OpenSSL
#   2. POST the raw DER to POST /ocsp (curl) and verify the response signature
#      with `openssl ocsp -respin` (responder cert is chained to the matching
#      intermediate/root)
#   3. repeat queries reuse the exact cached response DER (sha256 identical)
#   4. operator revokes the current-chain leaf via /api/ocsp/revoke; repeating
#      the revocation keeps the first revoked_at
#   5. queries after revocation return `revoked` (verified by OpenSSL); the
#      candidate chain (other intermediate/responder) stays `good`
#   6. an unknown certificate gets OCSP status unauthorized (6)
#   7. injected signing fault makes the affected chain return tryLater (3),
#      while the other chain keeps answering; after clearing the fault the
#      persisted revoked state is served again
#
# Only curl + openssl + python3 (JSON field extraction) are required.
#
#   ./demo/ocsp_demo.sh
#   DRILL_BASE=http://127.0.0.1:18000 PKI_DIR=/tmp/.../pki/out ./demo/ocsp_demo.sh
#
# The script calls POST /api/ocsp/reset first, so it is repeatable and does
# not touch the trust-group/cutover story played by demo/demo.sh.
# =============================================================================
set -u -o pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DRILL_BASE="${DRILL_BASE:-http://127.0.0.1:8000}"
PKI_DIR="${PKI_DIR:-$ROOT/pki/out}"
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

# json_get FILE dotted.path
json_get() {
  python3 - "$1" "$2" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    print(""); raise SystemExit(0)
for key in sys.argv[2].split("."):
    if isinstance(d, dict):
        d = d.get(key)
    else:
        d = None; break
print("" if d is None else d)
PY
}

# api_json METHOD PATH JSON_BODY -> $TMP/api.json, HTTP_CODE
api_json() {
  local method="$1" path="$2" data="$3"
  HTTP_CODE="$(curl "${CURL_COMMON[@]}" -X "$method" -o "$TMP/api.json" \
    -w '%{http_code}' -H 'Content-Type: application/json' \
    --data "$data" "$DRILL_BASE$path" 2>"$TMP/curl.err")" || HTTP_CODE="000"
  if [[ "$HTTP_CODE" == "000" ]]; then
    echo "curl to $DRILL_BASE$path failed: $(cat "$TMP/curl.err")" >&2
  fi
}

# ocsp_post REQ_DER OUT_DER -> OCSP_HTTP / OCSP_CTYPE
ocsp_post() {
  local req="$1" out="$2" meta
  meta="$(curl "${CURL_COMMON[@]}" -X POST "$DRILL_BASE/ocsp" \
      -H 'Content-Type: application/ocsp-request' \
      --data-binary "@$req" -o "$out" \
      -w '%{http_code} %{content_type}' 2>"$TMP/curl-ocsp.err")" || meta="000 "
  OCSP_HTTP="${meta%% *}"
  OCSP_CTYPE="${meta#* }"
  [[ "$OCSP_HTTP" == "000" ]] && echo "OCSP POST failed: $(cat "$TMP/curl-ocsp.err")" >&2
}

# ocsp_verify RESP_DER ISSUER LEAF CA VERIFY_OTHER -> VERIFY_RC, output in $TMP/verify.txt
ocsp_verify() {
  local resp="$1" iss="$2" cert="$3" ca="$4" other="$5"
  openssl ocsp -respin "$resp" -issuer "$iss" -cert "$cert" \
      -CAfile "$ca" -verify_other "$other" >"$TMP/verify.txt" 2>&1
  VERIFY_RC=$?
}

wait_ready() {
  say "waiting for drill control plane at $DRILL_BASE ..."
  for _ in $(seq 1 60); do
    if curl -fsS --max-time 3 "$DRILL_BASE/api/health" >/dev/null 2>&1; then
      say "control plane is ready."; return 0
    fi
    sleep 0.5
  done
  echo "drill API not reachable at $DRILL_BASE — start the stack first (docker compose up -d --build or scripts/run_local.sh)" >&2
  exit 2
}

# --------------------------------------------------------------------------- #
OLD_ISSUER="$PKI_DIR/intermediates/old-intermediate.crt.pem"
OLD_CERT="$PKI_DIR/leaf/site-current.crt.pem"
OLD_CA="$PKI_DIR/roots/old-root.crt.pem"
OLD_OCSP_CHAIN="$PKI_DIR/ocsp/ocsp-old-chain.pem"
NEW_ISSUER="$PKI_DIR/intermediates/new-intermediate.crt.pem"
NEW_CERT="$PKI_DIR/leaf/site-candidate.crt.pem"
NEW_CA="$PKI_DIR/roots/new-root.crt.pem"
NEW_OCSP_CHAIN="$PKI_DIR/ocsp/ocsp-new-chain.pem"

banner "0. 就绪检查与 OCSP 状态复位"
wait_ready
for f in "$OLD_ISSUER" "$OLD_CERT" "$OLD_CA" "$OLD_OCSP_CHAIN" \
         "$NEW_ISSUER" "$NEW_CERT" "$NEW_CA" "$NEW_OCSP_CHAIN"; do
  [[ -f "$f" ]] || { echo "missing PKI material: $f" >&2; echo "regenerate with: python3 pki/generate_pki.py --out $PKI_DIR (or docker compose up --build pki-init)" >&2; exit 2; }
done
ok "PKI 含两条链的叶证书、根/中间与各自 OCSP 应答证书（$PKI_DIR）"

api_json POST /api/ocsp/reset '{}'
[[ "$HTTP_CODE" == "200" ]] && ok "POST /api/ocsp/reset -> 200（清空吊销记录与 DER 缓存）" \
  || bad "ocsp reset failed (HTTP $HTTP_CODE)"

banner "1. 用 OpenSSL 构造无 nonce、CertID=SHA-1 的单证书 DER 请求"
say "openssl ocsp -no_nonce -sha1 -reqout req-current.der -issuer I1 -cert site-current"
openssl ocsp -no_nonce -sha1 -reqout "$TMP/req-current.der" \
  -issuer "$OLD_ISSUER" -cert "$OLD_CERT" >"$TMP/req-current.log" 2>&1 \
  && ok "current 链 OCSP 请求 DER 生成（87 字节量级，单 CertID）" || { bad "current req generation"; cat "$TMP/req-current.log"; }
openssl ocsp -no_nonce -sha1 -reqout "$TMP/req-candidate.der" \
  -issuer "$NEW_ISSUER" -cert "$NEW_CERT" >"$TMP/req-candidate.log" 2>&1 \
  && ok "candidate 链 OCSP 请求 DER 生成" || { bad "candidate req generation"; cat "$TMP/req-candidate.log"; }

# Pin the request shape: SHA-1 CertID OID present in the DER (plain stdlib
# byte check, so the demo needs no Python crypto packages).
python3 - "$TMP/req-current.der" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
# SHA-1 algorithm OID 1.3.14.3.2.26 encodes as 06 05 2b 0e 03 02 1a.
assert bytes.fromhex("06052b0e03021a") in data, "SHA-1 algorithm OID not found in request"
print("  request DER contains SHA-1 CertID OID and has", len(data), "bytes")
PY
if openssl ocsp -reqin "$TMP/req-current.der" -req_text 2>/dev/null | grep -q 'OCSP Nonce'; then
  bad "request unexpectedly carries a nonce"
else
  ok "请求不含 nonce 扩展（-no_nonce）"
fi

banner "2. 吊销前：curl POST 原始 DER 到 /ocsp，OpenSSL 验签并读状态"
ocsp_post "$TMP/req-current.der" "$TMP/resp-before.der"
echo "  HTTP $OCSP_HTTP  Content-Type: $OCSP_CTYPE  DER=$(wc -c < "$TMP/resp-before.der") bytes"
[[ "$OCSP_HTTP" == "200" && "$OCSP_CTYPE" == *application/ocsp-response* ]] \
  && ok "POST /ocsp 返回 200 application/ocsp-response" || bad "unexpected OCSP POST response: $OCSP_HTTP $OCSP_CTYPE"

ocsp_verify "$TMP/resp-before.der" "$OLD_ISSUER" "$OLD_CERT" "$OLD_CA" "$OLD_OCSP_CHAIN"
grep -q "Response verify OK" "$TMP/verify.txt" && ok "OpenSSL 验签通过：应答由 I1 授权的 O1 应答证书签署（链到 R1）" \
  || { bad "response signature verification failed"; cat "$TMP/verify.txt"; }
grep -Eq "site-current\.crt\.pem: good" "$TMP/verify.txt" && ok "吊销前 current 叶证书状态 = good" \
  || { bad "expected good status before revocation"; cat "$TMP/verify.txt"; }
grep -q "Next Update" "$TMP/verify.txt" && ok "应答携带 thisUpdate / nextUpdate" || bad "missing nextUpdate"

say "对照：直接用 OpenSSL 客户端走 URL 发起完整 OCSP 查询（内部同样 POST DER）"
openssl ocsp -no_nonce -text -url "$DRILL_BASE/ocsp" \
  -issuer "$OLD_ISSUER" -cert "$OLD_CERT" -CAfile "$OLD_CA" -verify_other "$OLD_OCSP_CHAIN" \
  -respout "$TMP/resp-url-before.der" >"$TMP/live-before.txt" 2>&1
LIVE_RC=$?
grep -q "Response verify OK" "$TMP/live-before.txt" && ok "openssl ocsp -url 在线查询验签 OK" \
  || { bad "live openssl query verify failed (rc=$LIVE_RC)"; tail -20 "$TMP/live-before.txt"; }
grep -q "Cert Status: good" "$TMP/live-before.txt" && ok "OpenSSL 在线读数：Cert Status: good" \
  || { bad "live query did not report good"; grep -E "Cert Status|Responder Error" "$TMP/live-before.txt"; }

banner "3. 缓存复用：状态未变且应答未到期 -> 两次返回完全相同的原 DER"
ocsp_post "$TMP/req-current.der" "$TMP/resp-cache-a.der"
ocsp_post "$TMP/req-current.der" "$TMP/resp-cache-b.der"
SHA_A="$(sha256sum "$TMP/resp-cache-a.der" | awk '{print $1}')"
SHA_B="$(sha256sum "$TMP/resp-cache-b.der" | awk '{print $1}')"
echo "  sha256(a)=$SHA_A"; echo "  sha256(b)=$SHA_B"
[[ "$SHA_A" == "$SHA_B" ]] && ok "连续两次 OCSP 应答 DER 字节级一致（复用原 DER）" || bad "cached DERs differ"
api_json GET /api/ocsp/status ''
HITS="$(json_get "$TMP/api.json" 'stats.cache_hits')"
[[ -n "$HITS" && "$HITS" -ge 1 ]] && ok "/api/ocsp/status 报告 cache_hits=$HITS" || bad "cache hit counter missing"

banner "4. 值班员吊销 current 链叶证书（POST /api/ocsp/revoke）"
api_json POST /api/ocsp/revoke '{"cert":"current","reason":"key-compromise","note":"ocsp_demo 吊销演示"}'
echo "HTTP $HTTP_CODE"; python3 -m json.tool "$TMP/api.json" 2>/dev/null | sed 's/^/    /' | head -40
[[ "$HTTP_CODE" == "200" ]] && ok "吊销 API 返回 200" || bad "revoke API failed (HTTP $HTTP_CODE)"
ALREADY="$(json_get "$TMP/api.json" 'already_revoked')"
FIRST_TS="$(json_get "$TMP/api.json" 'revocation.revoked_at')"
[[ "$ALREADY" == "False" && -n "$FIRST_TS" ]] && ok "首次吊销已记录 revoked_at=$FIRST_TS" \
  || bad "first revocation response unexpected (already=$ALREADY)"

say "重复吊销同一证书 -> 沿用首次时间"
api_json POST /api/ocsp/revoke '{"cert":"current","reason":"superseded"}'
ALREADY2="$(json_get "$TMP/api.json" 'already_revoked')"
SECOND_TS="$(json_get "$TMP/api.json" 'revocation.revoked_at')"
echo "  first=$FIRST_TS"; echo "  repeat=$SECOND_TS (already_revoked=$ALREADY2)"
[[ "$ALREADY2" == "True" && "$SECOND_TS" == "$FIRST_TS" ]] \
  && ok "重复吊销幂等：already_revoked=true 且 revoked_at 仍为首次时间（原因也不覆盖）" \
  || bad "repeat revocation did not preserve first timestamp"
REASON_KEPT="$(json_get "$TMP/api.json" 'revocation.reason')"
[[ "$REASON_KEPT" == "key-compromise" ]] && ok "首次吊销原因 key-compromise 保持不变" || bad "first reason was overwritten: $REASON_KEPT"

banner "5. 吊销后的查询必须得到 revoked 应答（OpenSSL 验签 + 状态）"
ocsp_post "$TMP/req-current.der" "$TMP/resp-after.der"
ocsp_verify "$TMP/resp-after.der" "$OLD_ISSUER" "$OLD_CERT" "$OLD_CA" "$OLD_OCSP_CHAIN"
grep -q "Response verify OK" "$TMP/verify.txt" && ok "吊销应答签名仍由 O1 有效签署并验签通过" \
  || { bad "revoked response verify failed"; cat "$TMP/verify.txt"; }
grep -Eq "site-current\.crt\.pem: revoked" "$TMP/verify.txt" && ok "OpenSSL 读数：current 叶证书 = revoked" \
  || { bad "expected revoked"; cat "$TMP/verify.txt"; }
grep -q "Revocation Time:" "$TMP/verify.txt" && grep -q "keyCompromise" "$TMP/verify.txt" \
  && ok "应答含 Revocation Time 与 Reason: keyCompromise" || bad "missing revocation time/reason"

say "OpenSSL 客户端在线查询吊销后状态"
openssl ocsp -no_nonce -text -url "$DRILL_BASE/ocsp" \
  -issuer "$OLD_ISSUER" -cert "$OLD_CERT" -CAfile "$OLD_CA" -verify_other "$OLD_OCSP_CHAIN" \
  -respout "$TMP/resp-url-after.der" >"$TMP/live-after.txt" 2>&1
grep -q "Cert Status: revoked" "$TMP/live-after.txt" && ok "openssl ocsp -url 吊销后读数 = revoked" \
  || { bad "live post-revoke query not revoked"; grep -E "Cert Status|Responder Error" "$TMP/live-after.txt"; }

banner "6. 另一条链（candidate / I2 / O2）照常查询，仍为 good"
ocsp_post "$TMP/req-candidate.der" "$TMP/resp-cand.der"
ocsp_verify "$TMP/resp-cand.der" "$NEW_ISSUER" "$NEW_CERT" "$NEW_CA" "$NEW_OCSP_CHAIN"
grep -q "Response verify OK" "$TMP/verify.txt" && ok "candidate 应答由 I2 授权的 O2 签署并验签通过" \
  || { bad "candidate response verify failed"; cat "$TMP/verify.txt"; }
grep -Eq "site-candidate\.crt\.pem: good" "$TMP/verify.txt" && ok "candidate 叶证书不受 current 吊销影响 = good" \
  || { bad "candidate should remain good"; cat "$TMP/verify.txt"; }
openssl ocsp -no_nonce -text -url "$DRILL_BASE/ocsp" \
  -issuer "$NEW_ISSUER" -cert "$NEW_CERT" -CAfile "$NEW_CA" -verify_other "$NEW_OCSP_CHAIN" \
  >"$TMP/live-cand.txt" 2>&1
grep -q "Cert Status: good" "$TMP/live-cand.txt" && ok "OpenSSL 在线查询 candidate = good（双链隔离）" \
  || { bad "live candidate query not good"; grep -E "Cert Status|Responder Error" "$TMP/live-cand.txt"; }

banner "7. 未知证书 -> OCSP unauthorized (6)"
openssl req -x509 -newkey rsa:2048 -keyout "$TMP/unknown.key" -out "$TMP/unknown.crt" \
  -days 2 -nodes -subj '/CN=unknown.example' >/dev/null 2>&1
openssl ocsp -no_nonce -sha1 -reqout "$TMP/req-unknown.der" \
  -issuer "$TMP/unknown.crt" -cert "$TMP/unknown.crt" >/dev/null 2>&1
ocsp_post "$TMP/req-unknown.der" "$TMP/resp-unknown.der"
echo "  unknown response DER hex: $(od -An -tx1 "$TMP/resp-unknown.der" | tr -d ' \n')"
openssl ocsp -respin "$TMP/resp-unknown.der" -text >"$TMP/unknown.txt" 2>&1
if grep -q "Responder Error: unauthorized (6)" "$TMP/unknown.txt"; then
  ok "未知 CertID 返回 OCSP unauthorized (6)"
else
  bad "expected unauthorized (6)"; cat "$TMP/unknown.txt"
fi

banner "8. 签发失败 -> tryLater (3)，另一条链照常；清除后恢复"
api_json POST /api/ocsp/fault '{"chain":"current","fault":"sign_error"}'
[[ "$HTTP_CODE" == "200" ]] && ok "故障注入 API 已对 current 链开启 sign_error" || bad "fault injection failed (HTTP $HTTP_CODE)"
ocsp_post "$TMP/req-current.der" "$TMP/resp-fault.der"
echo "  fault response DER hex: $(od -An -tx1 "$TMP/resp-fault.der" | tr -d ' \n')"
openssl ocsp -respin "$TMP/resp-fault.der" -text >"$TMP/fault.txt" 2>&1
grep -q "Responder Error: trylater (3)" "$TMP/fault.txt" && ok "current 链签发失败时返回 OCSP tryLater (3)" \
  || { bad "expected trylater (3)"; cat "$TMP/fault.txt"; }

ocsp_post "$TMP/req-candidate.der" "$TMP/resp-cand-fault.der"
ocsp_verify "$TMP/resp-cand-fault.der" "$NEW_ISSUER" "$NEW_CERT" "$NEW_CA" "$NEW_OCSP_CHAIN"
grep -Eq "site-candidate\.crt\.pem: good" "$TMP/verify.txt" && ok "故障期间 candidate 链仍返回并验签 good（链间隔离）" \
  || { bad "candidate should still answer during current fault"; cat "$TMP/verify.txt"; }

api_json POST /api/ocsp/fault '{"chain":"current","fault":"none"}'
[[ "$HTTP_CODE" == "200" ]] && ok "已清除 current 链故障注入" || bad "fault clear failed"
ocsp_post "$TMP/req-current.der" "$TMP/resp-recovered.der"
ocsp_verify "$TMP/resp-recovered.der" "$OLD_ISSUER" "$OLD_CERT" "$OLD_CA" "$OLD_OCSP_CHAIN"
grep -Eq "site-current\.crt\.pem: revoked" "$TMP/verify.txt" \
  && ok "故障清除后重新签发：持久化的 revoked 状态照常返回" || { bad "post-fault recovery did not return revoked"; cat "$TMP/verify.txt"; }

banner "9. 审计与持久化记录"
api_json GET '/api/audit?limit=30' ''
grep -q 'ocsp.revoke' "$TMP/api.json" && grep -q 'ocsp.revoke_repeat' "$TMP/api.json" \
  && ok "审计轨迹包含 ocsp.revoke 与 ocsp.revoke_repeat" || bad "audit missing OCSP revoke events"
api_json GET /api/ocsp/revocations ''
RC_COUNT="$(json_get "$TMP/api.json" 'count')"
[[ "$RC_COUNT" == "1" ]] && ok "/api/ocsp/revocations 显示 1 条持久化吊销记录（current）" \
  || bad "expected 1 revocation record, got $RC_COUNT"
NATIVE_STATE="$ROOT/.drill-state/ocsp-revocations.json"
if [[ -f "$NATIVE_STATE" ]]; then
  grep -q "$FIRST_TS" "$NATIVE_STATE" && ok "原生运行状态文件 $NATIVE_STATE 含首次吊销时间（重启可查）" \
    || bad "state file does not contain first revoked_at"
else
  say "Compose 运行时吊销状态位于 drill-state 卷内 /data/ocsp-revocations.json（重启 drill 容器后仍在）"
fi

banner "结果汇总"
echo "  assertions passed: $PASS"
echo "  assertions failed: $FAIL"
if [[ "$FAIL" -gt 0 ]]; then
  echo "OCSP DEMO CHECKS FAILED" >&2
  exit 1
fi
echo "OCSP DEMO OK — OpenSSL 验签通过；吊销前 good、吊销后 revoked（首次时间幂等保留）；"
echo "           另一链 good；未知证书 unauthorized；签发失败 tryLater 且双链隔离；缓存 DER 字节复用。"
