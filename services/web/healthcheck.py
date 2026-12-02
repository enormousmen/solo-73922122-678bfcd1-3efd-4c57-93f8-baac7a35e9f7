#!/usr/bin/env python3
"""Container healthcheck for the web target: TLS GET /healthz on every listener.

Certificate verification is intentionally disabled here — the healthcheck only
proves the TLS listener and the FastAPI app are alive.  Chain trust is exercised
by the drill probe with the real client trust bundles.
"""

from __future__ import annotations

import json
import os
import ssl
import sys
import urllib.request


def _port(name: str, default: int) -> int:
    return int(os.getenv(name, str(default)))


def check() -> int:
    ports = [
        _port("WEB_CANONICAL_PORT", 8443),
        _port("WEB_CURRENT_PORT", 8445),
        _port("WEB_CANDIDATE_PORT", 8444),
    ]
    ctx = ssl._create_unverified_context()
    ok = True
    for port in ports:
        url = f"https://127.0.0.1:{port}/healthz"
        try:
            with urllib.request.urlopen(url, context=ctx, timeout=5) as resp:  # noqa: S310
                body = json.loads(resp.read().decode("utf-8"))
            print(f"healthcheck {port}: HTTP {resp.status} {body}")
            if resp.status != 200 or body.get("status") != "ok":
                ok = False
        except Exception as exc:  # noqa: BLE001
            print(f"healthcheck {port}: FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(check())
