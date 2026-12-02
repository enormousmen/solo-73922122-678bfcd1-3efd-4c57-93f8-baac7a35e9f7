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
"""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

from . import audit as audit_mod
from .config import settings
from .models import GroupCreate, ProbeRequest, RollbackRequest, SwitchRequest, TrustUpdate, validate_chains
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
        ],
        "pki_available": pki is not None,
    }


@app.get("/api/health", tags=["meta"])
def health() -> Dict[str, Any]:
    return {"status": "ok", "service": "root-rotation-drill", "pki_available": pki is not None}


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
    canonical listener back to the current chain. Makes the demo repeatable."""
    groups = registry.reset_all()
    code, web_resp = web_admin.set_chain("current") if web_admin is not None else (0, {"error": "web client unavailable"})
    audit_log.append("drill.reset", {"groups": [g["id"] for g in groups], "web_status_code": code})
    return {
        "reset": True,
        "groups": groups,
        "web": {"status_code": code, "response": web_resp},
        "message": "演练已复位：三组信任回到初始状态，正式入口回到现行链。",
    }


@app.get("/api/audit", tags=["audit"])
def get_audit(limit: int = 100) -> Dict[str, Any]:
    return {"events": audit_log.tail(limit), "count": len(audit_log.tail(limit))}
