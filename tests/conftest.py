"""Pytest path setup: make the PKI generator and the drill package importable."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "pki", ROOT / "services" / "drill", ROOT / "services" / "web"):
    sp = str(_p)
    if sp not in sys.path:
        sys.path.insert(0, sp)
