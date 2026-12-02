"""FastAPI control plane for the HTTPS root-rotation drill.

Operator surface:

* ``GET  /api/health``                — control-plane liveness
* ``GET  /api/state``                 — combined drill + target state
* ``GET  /api/groups``               — registered client trust groups
* ``POST /api/groups``               — register an additional group
* ``GET  /api/groups/{gid}``
* ``PUT  /api/groups/{gid}/trust``    — change a group's trusted roots during probing
* ``POST /api/groups/{gid}/trust/reset``
* ``PATCH /api/groups/{gid}``        — include/exclude from the cutover registry
* ``DELETE /api/groups/{gid}``
* ``POST /api/probe``                — run real TLS handshakes for chains/groups
* ``GET  /api/probes`` / ``/api/probes/{pid}`` — persisted reports
* ``POST /api/switch`` (alias ``/api/cutover``) — gated candidate-chain enable
* ``POST /api/rollback``             — gated return to the current chain
* ``POST /api/reset``                — restore seed trust + current chain (demo repeatability)
* ``GET  /api/audit``                — audit trail
* ``POST /ocsp`` (``/api/ocsp``)     — raw DER OCSP request (single cert, SHA-1 CertID) -> DER response
* ``POST /api/ocsp/revoke``          — operator revokes one of the two drill leaves (persisted)
* ``GET  /api/ocsp/status``           — OCSP targets, revocations, cache and counters
* ``GET  /api/ocsp/revocations``     — persisted revocation records
* ``POST /api/ocsp/reset``           — clear OCSP revocations + response cache
* ``POST /api/ocsp/fault``           — drill fault injection (signing failure -> tryLater)
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response

from . import audit as audit_mod
from .config import settings
from .models import (
    GroupCreate,
    OcspFaultRequest,
    OcspRevokeRequest,
    ProbeRequest,
    RollbackRequest,
    SwitchRequest,
    TrustUpdate,
    validate_chains,
)
from .ocsp import (
    OcspConfigError,
    OcspNotFound,
    OcspService,
    error_response_der,
    normalize_reason,
    STATUS_TRY_LATER,
)
from .pkiman import PkiError, PkiManifest
from .probe import run_probe
from .trust import TrustRegistry, _normalize_roots
from .webadmin import WebAdminClient

# --------------------------------------------------------------------------- #
# shared components
# --------------------------------------------------------------------------- #
try:
    pki: PkiManifest | None = PkiManifest(settings.pki_dir)
    pki_error: str | None = None
except PkiError as exc:  # pragma: no cover - depends on deployment ordering
    pki = None
    pki_error = str(exc)

registry = TrustRegistry(settings.state_dir)
audit_log = audit_mod.AuditLog(settings.state_dir)
probe_store = audit_mod.ProbeStore(settings.state_dir)
web_admin = WebAdminClient(settings, pki) if pki is not None else None

# OCSP responder.  Its PKI material (per-intermediate responder certs/keys) is
# produced by pki/generate_pki.py; an older PKI directory without that material
# leaves the service unavailable and the /ocsp endpoint answers tryLater.
try:
    ocsp_service: OcspService | None = (
        OcspService(pki, settings.state_dir, ttl_seconds=settings.ocsp_ttl_seconds)
        if pki is not None
        else None
    )
    ocsp_error: str | None = None
except (OcspConfigError, PkiError, OSError, ValueError) as exc:  # pragma: no cover - ordering
    ocsp_service = None
    ocsp_error = f"{type(exc).__name__}: {exc}"

app = FastAPI(
    title="Root Rotation Drill — Control Plane",
    version="1.0.0",
    description=(
        "本地 HTTPS 换根演练控制面：真实 TLS 握手核对现行链/候选链，"
        "管理客户端信任组，按“两条链 × 全部已登记信任组”闸门执行换链。"
    ),
)


def _require_pki() -> PkiManifest:
    if pki is None:
        raise HTTPException(status_code=503, detail=f"PKI unavailable: {pki_error}")
    return pki


def _require_ocsp() -> OcspService:
    if ocsp_service is None:
        raise HTTPException(
            status_code=503,
            detail=f"OCSP responder unavailable: {ocsp_error or 'OCSP PKI material missing'}",
        )
    return ocsp_service


def _group_or_404(gid: str) -> Dict[str, Any]:
    try:
        return registry.get(gid)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"trust group {gid!r} not found") from None


def _run_gate_probe() -> Dict[str, Any]:
    """The switch-time evaluation: BOTH chains against ALL registered groups,
    using their current trust configuration."""
    manifest = _require_pki()
    groups = registry.registered_groups()
    if not groups:
        raise HTTPException(status_code=409, detail="no registered trust groups; register at least one group first")
    return run_probe(groups, ["current", "candidate"], settings, manifest)


# --------------------------------------------------------------------------- #
# basic endpoints
# --------------------------------------------------------------------------- #
@app.get("/", tags=["meta"])
def index() -> Dict[str, Any]:
    return {
        "service": "root-rotation-drill-control-plane",
        "docs": "/docs",
        "endpoints": [
            "GET /api/health",
            "GET /api/state",
            "GET /api/groups",
            "PUT /api/groups/{gid}/trust",
            "POST /api/probe",
            "POST /api/switch",
            "POST /api/rollback",
            "POST /api/reset",
            "GET /api/audit",
            "POST /ocsp (raw DER OCSP request; alias /api/ocsp)",
            "POST /api/ocsp/revoke",
            "GET /api/ocsp/status",
            "GET /api/ocsp/revocations",
            "POST /api/ocsp/reset",
            "POST /api/ocsp/fault",
        ],
        "pki_available": pki is not None,
        "ocsp_available": ocsp_service is not None,
        "ocsp_error": ocsp_error,
    }


@app.get("/api/health", tags=["meta"])
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "root-rotation-drill",
        "pki_available": pki is not None,
        "ocsp_available": ocsp_service is not None,
        "ocsp_error": ocsp_error,
    }


@app.get("/api/state", tags=["state"])
def state() -> Dict[str, Any]:
    web_status_code, web_status = (
        web_admin.status() if web_admin is not None else (0, {"error": "pki unavailable"})
    )
    groups = registry.list_groups()
    return {
        "drill": {"status": "ok", "pki_available": pki is not None, "pki_error": pki_error},
        "target": {
            "admin_base": settings.admin_base,
            "reachable": web_status_code == 200,
            "admin_status_code": web_status_code,
            "active_chain": web_status.get("active_chain") if isinstance(web_status, dict) else None,
            "detail": web_status,
        },
        "tls": {
            "server_name": settings.server_name,
            "targets": settings.target_urls(),
            "handshake_timeout_s": settings.handshake_timeout,
        },
        "groups": groups,
        "registered_group_ids": [g["id"] for g in groups if g["registered"]],
        "audit_tail": audit_log.tail(limit=10),
        "ocsp": ocsp_service.status() if ocsp_service is not None else {"available": False, "error": ocsp_error},
    }


# --------------------------------------------------------------------------- #
# trust group registry
# --------------------------------------------------------------------------- #
@app.get("/api/groups", tags=["groups"])
def list_groups() -> Dict[str, Any]:
    groups = registry.list_groups()
    return {"groups": groups, "count": len(groups), "registered_count": sum(1 for g in groups if g["registered"])}


@app.post("/api/groups", tags=["groups"], status_code=201)
def create_group(body: GroupCreate) -> Dict[str, Any]:
    try:
        roots = _normalize_roots(body.roots)
        group = registry.add_group(
            name=body.name, roots=roots, description=body.description, gid=body.id
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    audit_log.append("group.registered", {"group_id": group["id"], "name": group["name"], "trusted_roots": roots})
    return {"group": group, "message": "trust group registered; it is included in the cutover gate"}


@app.get("/api/groups/{gid}", tags=["groups"])
def get_group(gid: str) -> Dict[str, Any]:
    return {"group": _group_or_404(gid)}


@app.put("/api/groups/{gid}/trust", tags=["groups"])
def update_trust(gid: str, body: TrustUpdate) -> Dict[str, Any]:
    _group_or_404(gid)
    try:
        roots = _normalize_roots(body.roots)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    group = registry.update_trust(gid, roots)
    audit_log.append(
        "trust.updated",
        {"group_id": gid, "trusted_roots": roots, "at_probe_time": True},
    )
    return {
        "group": group,
        "message": f"group {gid} now trusts roots {roots}; the next /api/probe uses this configuration",
    }


@app.post("/api/groups/{gid}/trust/reset", tags=["groups"])
def reset_group_trust(gid: str) -> Dict[str, Any]:
    _group_or_404(gid)
    group = registry.reset_group_trust(gid)
    audit_log.append("trust.reset", {"group_id": gid, "trusted_roots": group["trusted_roots"]})
    return {"group": group, "message": f"group {gid} trust restored to its default"}


@app.patch("/api/groups/{gid}", tags=["groups"])
def update_registration(gid: str, body: Dict[str, Any]) -> Dict[str, Any]:
    _group_or_404(gid)
    if "registered" not in body or not isinstance(body["registered"], bool):
        raise HTTPException(status_code=400, detail="body must be {'registered': true|false}")
    group = registry.set_registered(gid, body["registered"])
    audit_log.append("group.registration_changed", {"group_id": gid, "registered": body["registered"]})
    return {"group": group}


@app.delete("/api/groups/{gid}", tags=["groups"])
def delete_group(gid: str) -> Dict[str, Any]:
    _group_or_404(gid)
    try:
        registry.delete_group(gid)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    audit_log.append("group.deleted", {"group_id": gid})
    return {"deleted": gid}


# --------------------------------------------------------------------------- #
# probing
# --------------------------------------------------------------------------- #
@app.post("/api/probe", tags=["probe"])
def probe(body: ProbeRequest = ProbeRequest()) -> Dict[str, Any]:
    manifest = _require_pki()
    try:
        chains = validate_chains(body.chains)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    if body.group_ids:
        groups = [_group_or_404(gid) for gid in body.group_ids]
    else:
        groups = registry.list_groups()

    report = run_probe(groups, chains, settings, manifest)
    if body.save:
        probe_store.save(report)
    audit_log.append(
        "probe.run",
        {
            "probe_id": report["probe_id"],
            "chains": chains,
            "group_count": len(groups),
            "gate_eligible": report["gate"]["eligible"],
            "failed": {c: report["summary"][c]["failed_groups"] for c in chains},
            "duration_ms": report["duration_ms"],
        },
    )
    return report


@app.get("/api/probes", tags=["probe"])
def list_probes(limit: int = 20) -> Dict[str, Any]:
    return {"probes": probe_store.list_reports(limit)}


@app.get("/api/probes/{probe_id}", tags=["probe"])
def get_probe(probe_id: str) -> Dict[str, Any]:
    report = probe_store.get(probe_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"probe report {probe_id!r} not found")
    return report


# --------------------------------------------------------------------------- #
# cutover / rollback / reset
# --------------------------------------------------------------------------- #
@app.post("/api/switch", tags=["cutover"])
@app.post("/api/cutover", tags=["cutover"])
def switch_chain(body: SwitchRequest = SwitchRequest()) -> Any:
    """Gate-driven cutover.

    The gate runs RIGHT NOW against the current trust configuration of every
    registered group and both chains.  Only when every check succeeds do we
    ask the web target to switch its canonical listener to the candidate chain.
    Otherwise the canonical site keeps serving the current chain and HTTP 409
    returns the failing groups.
    """
    if body.target not in ("candidate", "current"):
        raise HTTPException(status_code=400, detail="target must be 'candidate' or 'current'")

    report = _run_gate_probe()
    probe_store.save(report)

    if body.target == "candidate":
        if not report["gate"]["eligible"]:
            audit_log.append(
                "cutover.blocked",
                {
                    "probe_id": report["probe_id"],
                    "blocking": report["gate"]["blocking"],
                    "decision": "keep-current",
                },
            )
            return JSONResponse(
                status_code=409,
                content={
                    "applied": False,
                    "reason": "gate_failed",
                    "decision": "continue-current-chain",
                    "message": (
                        "两条链未能同时通过切换时登记的全部信任组；"
                        "已保持现行链，未改动 HTTPS 服务。"
                    ),
                    "report": report,
                },
            )

        assert web_admin is not None
        code, web_resp = web_admin.set_chain("candidate")
        if code != 200:
            audit_log.append("cutover.error", {"probe_id": report["probe_id"], "http_status": code, "web": web_resp})
            return JSONResponse(
                status_code=502,
                content={
                    "applied": False,
                    "reason": "web_admin_failed",
                    "http_status": code,
                    "web": web_resp,
                    "report": report,
                },
            )
        audit_log.append(
            "cutover.applied",
            {"probe_id": report["probe_id"], "active_chain": "candidate", "web": web_resp},
        )
        return {
            "applied": True,
            "action": "enable-candidate-chain",
            "active_chain": "candidate",
            "message": "闸门通过：候选链已在正式入口启用。",
            "web": web_resp,
            "report": report,
        }

    # Explicit switch back to current through the same gated path.
    groups = registry.registered_groups()
    rollback_report = run_probe(groups, ["current"], settings, _require_pki())
    probe_store.save(rollback_report)
    if not rollback_report["gate"]["eligible"]:
        audit_log.append("switch.current.blocked", {"probe_id": rollback_report["probe_id"]})
        return JSONResponse(
            status_code=409,
            content={"applied": False, "reason": "gate_failed", "report": rollback_report},
        )
    code, web_resp = web_admin.set_chain("current") if web_admin else (0, {"error": "no web client"})
    audit_log.append("switch.current.applied", {"probe_id": rollback_report["probe_id"], "web": web_resp})
    return {"applied": code == 200, "action": "enable-current-chain", "active_chain": "current", "web": web_resp, "report": rollback_report}


@app.post("/api/rollback", tags=["cutover"])
def rollback(body: RollbackRequest = RollbackRequest()) -> Any:
    """Return the canonical listener to the current chain.

    By default the current chain must pass every registered group first (so a
    rollback never silently re-breaks clients).  ``force=true`` performs an
    emergency rollback and records the forced decision in the audit log.
    """
    manifest = _require_pki()
    groups = registry.registered_groups()
    report = run_probe(groups, ["current"], settings, manifest)
    probe_store.save(report)

    if not report["gate"]["eligible"] and not body.force:
        audit_log.append("rollback.blocked", {"probe_id": report["probe_id"], "blocking": report["gate"]["blocking"]})
        return JSONResponse(
            status_code=409,
            content={
                "applied": False,
                "reason": "gate_failed",
                "decision": "stay-on-candidate",
                "message": "回退闸门未通过：现行链仍有登记组握手失败；如确需紧急回退请使用 force=true。",
                "report": report,
            },
        )

    code, web_resp = web_admin.set_chain("current") if web_admin is not None else (0, {"error": "web client unavailable"})
    event = "rollback.forced" if body.force and not report["gate"]["eligible"] else "rollback.applied"
    audit_log.append(event, {"probe_id": report["probe_id"], "forced": bool(body.force), "web": web_resp})
    if code != 200:
        return JSONResponse(status_code=502, content={"applied": False, "reason": "web_admin_failed", "http_status": code, "web": web_resp, "report": report})
    return {
        "applied": True,
        "action": "rollback-to-current-chain",
        "active_chain": "current",
        "forced": bool(body.force),
        "message": "已回退到现行链。",
        "web": web_resp,
        "report": report,
    }


@app.post("/api/reset", tags=["meta"])
def reset_drill() -> Dict[str, Any]:
    """Restore the three built-in groups to their seed trust sets and move the
    canonical listener back to the current chain. Makes the demo repeatable.
    Also clears OCSP revocations, the OCSP DER cache and any injected faults."""
    groups = registry.reset_all()
    code, web_resp = web_admin.set_chain("current") if web_admin is not None else (0, {"error": "web client unavailable"})
    ocsp_cleared = ocsp_service.reset_revocations() if ocsp_service is not None else 0
    audit_log.append(
        "drill.reset",
        {
            "groups": [g["id"] for g in groups],
            "web_status_code": code,
            "ocsp_revocations_cleared": ocsp_cleared,
        },
    )
    return {
        "reset": True,
        "groups": groups,
        "web": {"status_code": code, "response": web_resp},
        "ocsp": {"revocations_cleared": ocsp_cleared},
        "message": "演练已复位：三组信任回到初始状态，正式入口回到现行链，OCSP 吊销状态与应答缓存已清空。",
    }


@app.get("/api/audit", tags=["audit"])
def get_audit(limit: int = 100) -> Dict[str, Any]:
    return {"events": audit_log.tail(limit), "count": len(audit_log.tail(limit))}


# --------------------------------------------------------------------------- #
# OCSP responder + operator revocation
# --------------------------------------------------------------------------- #
@app.post("/ocsp", tags=["ocsp"])
@app.post("/api/ocsp", tags=["ocsp"])
async def ocsp_respond(request: Request) -> Response:
    """Raw DER OCSP request in -> DER OCSP response out.

    The body is the exact ``OCSPRequest`` DER produced by e.g.
    ``openssl ocsp -no_nonce -reqout`` (single CertID, SHA-1).  OCSP-level
    errors (malformedRequest / unauthorized / tryLater) are returned as DER
    with HTTP 200, per the OCSP-over-HTTP convention; only a completely
    unavailable responder degrades to a tryLater body as well.
    """
    body = await request.body()
    if ocsp_service is None:
        return Response(
            content=error_response_der(STATUS_TRY_LATER),
            media_type="application/ocsp-response",
            headers={"X-OCSP-Responder-Error": ocsp_error or "unavailable"},
        )
    der = ocsp_service.handle_request(body)
    return Response(content=der, media_type="application/ocsp-response")


@app.post("/api/ocsp/revoke", tags=["ocsp"])
def ocsp_revoke(body: OcspRevokeRequest) -> Dict[str, Any]:
    """Revoke one of the two drill leaf certificates.

    Select the certificate with ``cert`` (``current``/``candidate`` chain id or
    a leaf serial) or ``serial``.  Revocation is persisted; repeating the same
    revocation returns the original ``revoked_at`` (first-revocation wins).
    """
    svc = _require_ocsp()
    try:
        reason = normalize_reason(body.reason)
        target, record, already = svc.revoke(
            cert=body.cert,
            serial=body.serial,
            reason=reason,
            note=body.note,
            actor="operator",
        )
    except OcspNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    audit_log.append(
        "ocsp.revoke_repeat" if already else "ocsp.revoke",
        {
            "chain_id": target.chain_id,
            "leaf_serial": target.leaf.serial_number,
            "reason": record["reason"],
            "revoked_at": record["revoked_at"],
            "already_revoked": already,
            "note": body.note,
        },
    )
    return {
        "revoked": True,
        "already_revoked": already,
        "message": (
            f"证书 {target.chain_id}（serial={target.leaf.serial_number}）此前已吊销，沿用首次吊销时间 "
            f"{record['revoked_at']}"
            if already
            else f"已吊销 {target.chain_id} 链叶证书（serial={target.leaf.serial_number}）；"
            "下一次 OCSP 查询将返回 revoked 应答。"
        ),
        "certificate": target.public(),
        "revocation": record,
        "ocsp_cache": svc.status()["cache"].get(str(target.leaf.serial_number), {"cached": False}),
    }


@app.get("/api/ocsp/status", tags=["ocsp"])
def ocsp_status() -> Dict[str, Any]:
    """OCSP responder configuration, known certificates, revocations, cache."""
    svc = _require_ocsp()
    return svc.status()


@app.get("/api/ocsp/revocations", tags=["ocsp"])
def ocsp_list_revocations() -> Dict[str, Any]:
    svc = _require_ocsp()
    records = svc.revocations.list()
    return {"revocations": records, "count": len(records)}


@app.post("/api/ocsp/reset", tags=["ocsp"])
def ocsp_reset() -> Dict[str, Any]:
    """Clear all persisted OCSP revocations, the DER cache and fault switches."""
    svc = _require_ocsp()
    cleared = svc.reset_revocations()
    audit_log.append("ocsp.reset", {"revocations_cleared": cleared})
    return {"reset": True, "revocations_cleared": cleared, "message": "OCSP 吊销状态、应答缓存与故障注入已清空。"}


@app.post("/api/ocsp/fault", tags=["ocsp"])
def ocsp_fault(body: OcspFaultRequest) -> Dict[str, Any]:
    """In-memory drill fault injection: force one chain's signing to fail.

    With ``fault="sign_error"`` the affected chain answers OCSP ``tryLater``
    while the other chain continues normally.  Use ``fault="none"`` to clear.
    The switch is process-local and disappears on restart; it is a drill
    control, not part of the OCSP protocol.
    """
    svc = _require_ocsp()
    try:
        svc.set_fault(body.chain, body.fault)
    except OcspNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    active = body.fault not in ("none", "off", "clear", "")
    audit_log.append(
        "ocsp.fault_injected" if active else "ocsp.fault_cleared",
        {"chain_id": body.chain, "fault": body.fault},
    )
    return {
        "ok": True,
        "chain_id": body.chain,
        "fault": body.fault if active else None,
        "faults": dict(svc._faults),
        "message": (
            f"已对 {body.chain} 链注入签发故障：该链 OCSP 查询将返回 tryLater，另一链不受影响。"
            if active
            else f"已清除 {body.chain} 链的故障注入。"
        ),
    }
