#!/usr/bin/env python3
"""Container healthcheck for the drill control plane (plain HTTP)."""

from __future__ import annotations

import json
import os
import sys
import urllib.request


def main() -> int:
    port = os.getenv("DRILL_PORT", "8000")
    url = f"http://127.0.0.1:{port}/api/health"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310
            body = json.loads(resp.read().decode("utf-8"))
        print(f"drill healthcheck: HTTP {resp.status} {body}")
        return 0 if resp.status == 200 and body.get("status") == "ok" else 1
    except Exception as exc:  # noqa: BLE001
        print(f"drill healthcheck FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
