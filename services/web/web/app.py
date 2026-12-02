"""FastAPI application for the target HTTPS site.

The same ASGI app is served by all three TLS listeners in ``web.server``.
Operator/control calls to ``/admin/chain`` are authenticated with a shared
token (``X-Drill-Token``); the drill control plane is the only caller.
"""

from __future__ import annotations

import hmac
import os
from typing import Optional

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from .chain_manager import ChainError, ChainManager


class ChainSwitchRequest(BaseModel):
    chain: str


def _expected_token() -> str:
    return os.getenv("DRILL_ADMIN_TOKEN", "drill-internal-token")


def create_app(manager: Optional[ChainManager] = None) -> FastAPI:
    manager = manager or ChainManager(os.getenv("PKI_DIR", "/pki"))
    token = _expected_token()

    app = FastAPI(
        title="Root Rotation Drill — Target HTTPS Site",
        version="1.0.0",
        description=(
            "Local drill target presenting the current chain on the canonical "
            "listener (switchable) and fixed current/candidate reference chains."
        ),
    )
    app.state.chain_manager = manager

    def _authorize(x_drill_token: Optional[str]) -> None:
        if not x_drill_token or not hmac.compare_digest(x_drill_token, token):
            raise HTTPException(status_code=401, detail="missing or invalid X-Drill-Token")

    @app.get("/healthz", tags=["site"])
    def healthz() -> dict:
        """Liveness endpoint used by Docker healthcheck and demo curls."""
        return {"status": "ok", "service": "site", "active_chain": manager.active}

    @app.get("/", tags=["site"])
    def index() -> dict:
        status = manager.status()
        return {
            "service": "root-rotation-drill-site",
            "site_name": status["site_name"],
            "active_chain": manager.active,
            "canonical_certificate": status["canonical"],
            "listeners": {
                "canonical": "https://site.local:8443  (switchable: current <-> candidate)",
                "current_chain_reference": "https://site.local:8445  (fixed current chain)",
                "candidate_chain_reference": "https://site.local:8444  (fixed candidate chain)",
            },
            "hint": "Use the drill control plane (/api/probe, /api/switch) to verify chains and cut over.",
        }

    @app.get("/admin/chain", tags=["admin"])
    def admin_get_chain(x_drill_token: Optional[str] = Header(default=None)) -> dict:
        _authorize(x_drill_token)
        return manager.status()

    @app.post("/admin/chain", tags=["admin"])
    def admin_set_chain(
        body: ChainSwitchRequest,
        x_drill_token: Optional[str] = Header(default=None),
    ) -> dict:
        _authorize(x_drill_token)
        try:
            return manager.apply(body.chain)
        except ChainError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return app
