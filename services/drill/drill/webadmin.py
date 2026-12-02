"""Minimal HTTPS client for the web target's authenticated /admin/chain API.

The admin endpoint lives on the canonical listener, whose chain changes at
cutover.  The client therefore trusts *both* drill roots (the union of the two
chains) and verifies the service hostname (``web`` in Compose, ``127.0.0.1``
for the native local run — both are in the leaf SAN list).
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from typing import Any, Dict, Tuple

from .config import Settings
from .pkiman import PkiManifest


class WebAdminClient:
    def __init__(self, settings: Settings, pki: PkiManifest):
        self.settings = settings
        self.pki = pki

    def _ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=self.pki.roots_cadata(["old", "new"]))
        return ctx

    def _request(self, method: str, path: str, body: Dict[str, Any] | None = None) -> Tuple[int, Dict[str, Any]]:
        url = self.settings.admin_base.rstrip("/") + path
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"X-Drill-Token": self.settings.admin_token, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self._ssl_context(), timeout=8) as resp:  # noqa: S310
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as exc:
            try:
                payload = json.loads(exc.read().decode("utf-8"))
            except (json.JSONDecodeError, OSError):
                payload = {"detail": exc.reason if hasattr(exc, "reason") else str(exc)}
            return exc.code, payload if isinstance(payload, dict) else {"detail": str(payload)}
        except (urllib.error.URLError, OSError, ssl.SSLError) as exc:
            return 0, {"error": f"{type(exc).__name__}: {exc}"}

    def status(self) -> Tuple[int, Dict[str, Any]]:
        return self._request("GET", "/admin/chain")

    def set_chain(self, chain: str) -> Tuple[int, Dict[str, Any]]:
        return self._request("POST", "/admin/chain", {"chain": chain})
