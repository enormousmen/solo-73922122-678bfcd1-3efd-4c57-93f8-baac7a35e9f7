#!/usr/bin/env python3
"""End-to-end assertion check for the root-rotation drill against a LIVE stack.

Works against the native run (scripts/run_local.sh) or the Docker Compose
stack (published 127.0.0.1 ports).  Uses only the Python standard library.

Run:
    /tmp/drill-venv/bin/python -I tests/e2e_check.py
or:
    DRILL_BASE=http://127.0.0.1:8000 SITE_BASE=https://127.0.0.1:8443 python tests/e2e_check.py

It replays the full operator story and fails (exit 1) on any broken invariant.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Tuple

ROOT = Path(__file__).resolve().parents[1]
DRILL_BASE = os.getenv("DRILL_BASE", "http://127.0.0.1:8000").rstrip("/")
SITE_BASE = os.getenv("SITE_BASE", "https://127.0.0.1:8443").rstrip("/")
TRUST_DIR = Path(os.getenv("TRUST_DIR", str(ROOT / "pki" / "out" / "trust")))

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(condition), detail))
    mark = "PASS" if condition else "FAIL"
    print(f"  [{mark}] {name}" + (f"  -- {detail}" if detail and not condition else ""))


# --------------------------------------------------------------------------- #
# HTTP helpers
# --------------------------------------------------------------------------- #
def api(method: str, path: str, body: dict | None = None) -> Tuple[int, dict]:
    url = DRILL_BASE + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"_raw": raw}


def tls_get(url: str, ca_file: Path | None = None) -> Tuple[int, str, str]:
    """Return (http_status_or_0, body, tls_error)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca_file is not None:
        ctx.load_verify_locations(cafile=str(ca_file))
    req = urllib.request.Request(url, headers={"User-Agent": "e2e-check/1.0"})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            return resp.status, resp.read().decode(), ""
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(), ""
    except urllib.error.URLError as exc:
        reason = exc.reason
        msg = getattr(reason, "verify_message", None) or str(reason)
        return 0, "", msg
    except ssl.SSLError as exc:
        return 0, "", str(exc)


def handshake_issuer(host: str, port: int, ca_file: Path, server_name: str = "site.local") -> Tuple[str | None, str]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(ca_file))
    raw = socket.create_connection((host, port), timeout=8)
    try:
        tls = ctx.wrap_socket(raw, server_hostname=server_name)
        cert = tls.getpeercert()
        issuer_cn = None
        for rdn in cert.get("issuer", ()):
            for attr in rdn:
                if attr[0] == "commonName":
                    issuer_cn = attr[1]
        proto = tls.version()
        tls.close()
        return issuer_cn, f"{proto}"
    except ssl.SSLCertVerificationError as exc:
        return None, f"verify_code={exc.verify_code} {exc.verify_message}"
    finally:
        raw.close()


# --------------------------------------------------------------------------- #
# scenario
# --------------------------------------------------------------------------- #
def main() -> int:
    print(f"== e2e against drill={DRILL_BASE} site={SITE_BASE} trust={TRUST_DIR}")
    if not TRUST_DIR.is_dir():
        print(f"TRUST_DIR missing: {TRUST_DIR}")
        return 2

    # wait for drill
    for _ in range(60):
        code, _ = api("GET", "/api/health")
        if code == 200:
            break
        import time
        time.sleep(0.5)
    else:
        print("drill API unreachable")
        return 2

    old_ca = TRUST_DIR / "old-only.pem"
    new_ca = TRUST_DIR / "new-only.pem"
    both_ca = TRUST_DIR / "both.pem"
    site_host = SITE_BASE.split("//", 1)[1].split(":", 1)[0]
    site_port = int(SITE_BASE.rsplit(":", 1)[1].split("/")[0])

    print("\n-- 0. reset --")
    code, reset = api("POST", "/api/reset", {})
    check("reset 200", code == 200, f"code={code}")
    check("reset moves web to current", reset.get("web", {}).get("status_code") == 200, json.dumps(reset.get("web"), ensure_ascii=False)[:200])

    print("\n-- 1. group registry --")
    code, groups_resp = api("GET", "/api/groups")
    ids = {g["id"]: g for g in groups_resp.get("groups", [])}
    check("three built-in groups exist", {"old-only", "new-only", "both"} <= set(ids), str(sorted(ids)))
    check("old-only defaults to [old]", ids["old-only"]["trusted_roots"] == ["old"])
    check("new-only defaults to [new]", ids["new-only"]["trusted_roots"] == ["new"])
    check("both defaults to [old,new]", ids["both"]["trusted_roots"] == ["old", "new"])
    check("all registered by default", all(g["registered"] for g in ids.values()))

    print("\n-- 2. live current HTTPS responds with real trust bundles --")
    status, body, err = tls_get(f"{SITE_BASE}/healthz", old_ca)
    check("old-root bundle -> 200 on live current site", status == 200 and '"active_chain":"current"' in body.replace(" ", ""), f"status={status} err={err} body={body[:120]}")
    status_new, _body_new, err_new = tls_get(f"{SITE_BASE}/healthz", new_ca)
    check("new-root bundle fails on current chain", status_new == 0 and "issuer" in err_new or "certificate" in err_new.lower(), f"status={status_new} err={err_new}")
    issuer, proto = handshake_issuer(site_host, site_port, old_ca)
    check("canonical presents OLD intermediate pre-switch", issuer == "Drill Old Intermediate CA I1", f"issuer={issuer} proto={proto}")

    print("\n-- 3. initial two-chain probe matrix --")
    code, probe1 = api("POST", "/api/probe", {"chains": ["current", "candidate"]})
    check("probe HTTP 200", code == 200, f"code={code}")
    s1 = probe1.get("summary", {})
    check("current failures exactly [new-only]", s1.get("current", {}).get("failed_groups") == ["new-only"], json.dumps(s1.get("current", {}), ensure_ascii=False))
    check("candidate failures exactly [old-only]", s1.get("candidate", {}).get("failed_groups") == ["old-only"], json.dumps(s1.get("candidate", {}), ensure_ascii=False))
    check("gate ineligible initially", probe1.get("gate", {}).get("eligible") is False)
    # Verify the failure reason is a real chain-verification error.
    fail_rows = [r for r in probe1["results"] if not r["ok"]]
    reasons = {f"{r['chain']}/{r['group_id']}": (r.get("error") or {}).get("message") for r in fail_rows}
    check("failure reason is unknown-issuer verification error",
          all("local issuer" in (m or "") or "self-signed" in (m or "") for m in reasons.values()),
          json.dumps(reasons, ensure_ascii=False))
    # Every result carried an independent presented-leaf observation.
    check("probe captured presented chain for every pair", all(r.get("presented", {}).get("leaf") for r in probe1["results"]))

    print("\n-- 4. switch blocked before remediation --")
    code, sw1 = api("POST", "/api/switch", {})
    check("switch returns 409", code == 409, f"code={code}")
    check("blocked response applied=false / gate_failed", sw1.get("applied") is False and sw1.get("reason") == "gate_failed")
    code, state = api("GET", "/api/state")
    check("canonical still current after block", state.get("target", {}).get("active_chain") == "current", str(state.get("target", {}).get("active_chain")))
    status, _b, err = tls_get(f"{SITE_BASE}/healthz", old_ca)
    check("live site still serves old-root clients after block", status == 200, f"status={status} err={err}")

    print("\n-- 5. mutate trust during probing: old-only -> both --")
    code, upd1 = api("PUT", "/api/groups/old-only/trust", {"roots": ["old", "new"]})
    check("trust update 200", code == 200, f"code={code} body={upd1}")
    check("old-only now [old,new]", upd1.get("group", {}).get("trusted_roots") == ["old", "new"])
    code, probe2 = api("POST", "/api/probe", {"chains": ["current", "candidate"]})
    s2 = probe2["summary"]
    check("candidate fully green after old-only fix", s2["candidate"]["failed"] == 0 and s2["candidate"]["passed"] == 3, json.dumps(s2["candidate"], ensure_ascii=False))
    check("current still fails [new-only]", s2["current"]["failed_groups"] == ["new-only"])
    code, sw2 = api("POST", "/api/switch", {})
    check("second switch still 409", code == 409)
    blocking = sw2.get("report", {}).get("gate", {}).get("blocking", [])
    check("blocking names current x new-only", any(b["chain"] == "current" and b["group_id"] == "new-only" for b in blocking), json.dumps(blocking, ensure_ascii=False)[:300])

    print("\n-- 6. remediate new-only -> both; final probe green --")
    code, upd2 = api("PUT", "/api/groups/new-only/trust", {"roots": ["old", "new"]})
    check("new-only now [old,new]", code == 200 and upd2.get("group", {}).get("trusted_roots") == ["old", "new"])
    code, probe3 = api("POST", "/api/probe", {"chains": ["current", "candidate"]})
    s3 = probe3["summary"]
    check("current all pass (3/3)", s3["current"]["failed"] == 0 and s3["current"]["passed"] == 3)
    check("candidate all pass (3/3)", s3["candidate"]["failed"] == 0 and s3["candidate"]["passed"] == 3)
    check("gate eligible", probe3["gate"]["eligible"] is True)
    check("probe report persisted", bool(probe3.get("probe_id")))

    print("\n-- 7. cutover succeeds --")
    code, sw3 = api("POST", "/api/switch", {})
    check("switch 200", code == 200, f"code={code} body={json.dumps(sw3, ensure_ascii=False)[:300]}")
    check("applied + active candidate", sw3.get("applied") is True and sw3.get("active_chain") == "candidate")
    code, state2 = api("GET", "/api/state")
    check("state reports candidate", state2.get("target", {}).get("active_chain") == "candidate")

    print("\n-- 8. real TLS against switched canonical --")
    issuer_new, proto = handshake_issuer(site_host, site_port, both_ca)
    check("canonical presents NEW intermediate post-switch", issuer_new == "Drill New Intermediate CA I2", f"issuer={issuer_new} proto={proto}")
    status, body, err = tls_get(f"{SITE_BASE}/", both_ca)
    check("both bundle GET / -> 200 and active_chain candidate", status == 200 and '"active_chain":"candidate"' in body.replace(" ", ""), f"status={status} err={err}")
    status_new, _b, err_new = tls_get(f"{SITE_BASE}/healthz", new_ca)
    check("new-only bundle works after cutover", status_new == 200, f"status={status_new} err={err_new}")
    status_old, _b, err_old = tls_get(f"{SITE_BASE}/healthz", old_ca)
    check("stale old-only bundle FAILS after cutover (risk demonstrated)", status_old == 0 and err_old, f"status={status_old} err={err_old}")
    code, canon_probe = api("POST", "/api/probe", {"chains": ["canonical"]})
    check("canonical probe green for remediated groups", canon_probe.get("gate", {}).get("eligible") is True, json.dumps(canon_probe.get("summary"), ensure_ascii=False)[:300])

    print("\n-- 9. rollback --")
    code, rb = api("POST", "/api/rollback", {})
    check("rollback 200", code == 200, f"code={code}")
    check("rollback active current", rb.get("applied") is True and rb.get("active_chain") == "current")
    issuer_back, _ = handshake_issuer(site_host, site_port, old_ca)
    check("canonical presents OLD intermediate after rollback", issuer_back == "Drill Old Intermediate CA I1", f"issuer={issuer_back}")
    status, _b, err = tls_get(f"{SITE_BASE}/healthz", old_ca)
    check("old-root client 200 after rollback", status == 200, f"status={status} err={err}")

    print("\n-- 10. registry extension + audit + history --")
    code, gc = api("POST", "/api/groups", {"id": "e2e-pos", "name": "E2E POS", "roots": ["old", "new"]})
    check("custom group registered 201", code == 201 and gc.get("group", {}).get("id") == "e2e-pos", f"code={code}")
    code, _ = api("PATCH", "/api/groups/e2e-pos", {"registered": False})
    check("custom group can be unregistered", code == 200)
    code, audit_resp = api("GET", "/api/audit?limit=100")
    events = {e["event"] for e in audit_resp.get("events", [])}
    for expected in ["trust.updated", "cutover.blocked", "cutover.applied", "rollback.applied", "drill.reset", "group.registered"]:
        check(f"audit contains {expected}", expected in events, str(sorted(events)))
    code, plist = api("GET", "/api/probes")
    check("probe history lists reports", len(plist.get("probes", [])) >= 3)

    print("\n-- 11. gate includes newly registered groups at switch time --")
    api("PATCH", "/api/groups/e2e-pos", {"registered": True})
    # Give e2e-pos a trust set that cannot pass candidate; switch must block.
    api("PUT", "/api/groups/e2e-pos/trust", {"roots": ["old"]})
    code, sw_block = api("POST", "/api/switch", {})
    check("switch blocked when a freshly registered group lacks new root", code == 409)
    blocking_ids = {(b["chain"], b["group_id"]) for b in sw_block.get("report", {}).get("gate", {}).get("blocking", [])}
    check("blocking includes candidate x e2e-pos", ("candidate", "e2e-pos") in blocking_ids, str(sorted(blocking_ids)))
    # Cleanup: remove custom group and reset for a tidy state.
    api("DELETE", "/api/groups/e2e-pos")
    api("POST", "/api/reset", {})

    failed = [c for c in CHECKS if not c[1]]
    print(f"\n== e2e summary: {len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    if failed:
        print("FAILED CHECKS:")
        for name, _ok, detail in failed:
            print(f"  - {name} {detail}")
        return 1
    print("E2E OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
