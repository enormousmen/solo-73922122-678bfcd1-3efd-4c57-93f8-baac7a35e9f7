"""Runtime configuration for the drill control plane (environment driven)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env(name: str, default: str) -> str:
    value = os.getenv(name)
    return value if value not in (None, "") else default


def _env_float(name: str, default: float) -> float:
    try:
        return float(_env(name, str(default)))
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    pki_dir: Path
    state_dir: Path
    admin_token: str
    admin_base: str
    target_current_url: str
    target_candidate_url: str
    target_canonical_url: str
    server_name: str
    handshake_timeout: float
    host: str
    port: int
    ocsp_ttl_seconds: float = 300.0

    def target_urls(self) -> dict[str, str]:
        return {
            "current": self.target_current_url,
            "candidate": self.target_candidate_url,
            "canonical": self.target_canonical_url,
        }


def load_settings() -> Settings:
    return Settings(
        # In Compose both are overridden: PKI_DIR=/pki (bind mount),
        # STATE_DIR=/data (named volume). The relative defaults make a bare
        # native `uvicorn drill.main:app` run work from the repository root.
        pki_dir=Path(_env("PKI_DIR", "pki/out")),
        state_dir=Path(_env("STATE_DIR", ".drill-state")),
        admin_token=_env("DRILL_ADMIN_TOKEN", "drill-internal-token"),
        admin_base=_env("WEB_ADMIN_BASE", "https://web:8443"),
        target_current_url=_env("TARGET_CURRENT_URL", "https://web:8445"),
        target_candidate_url=_env("TARGET_CANDIDATE_URL", "https://web:8444"),
        target_canonical_url=_env("TARGET_CANONICAL_URL", "https://web:8443"),
        server_name=_env("TLS_SERVER_NAME", "site.local"),
        handshake_timeout=_env_float("HANDSHAKE_TIMEOUT", 6.0),
        host=_env("DRILL_HOST", "0.0.0.0"),
        port=_env_int("DRILL_PORT", 8000),
        ocsp_ttl_seconds=_env_float("OCSP_TTL_SECONDS", 300.0),
    )


settings = load_settings()
