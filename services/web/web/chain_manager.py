"""Chain state for the target HTTPS site.

The web process exposes three TLS listeners (see ``web.server``):

* ``canonical`` (default port 8443) — the real site entry point.  Its chain
  is switchable at runtime between ``current`` and ``candidate`` by calling
  :meth:`ChainManager.apply`.  The same ``ssl.SSLContext`` object is reused by
  the uvicorn listener; calling ``load_cert_chain`` again replaces the chain
  used by *new* handshakes (already established connections are unaffected).
  This was verified with real TLS handshakes before delivery.
* ``current-ref`` (default port 8445) — fixed to the current chain, so the
  drill can re-check the old chain even after the canonical entry has moved.
* ``candidate-ref`` (default port 8444) — fixed to the candidate chain, so
  the new chain can be verified before cutover while the live site keeps
  serving the current chain on the canonical port.

All chain material and metadata come from the PKI directory produced by
``pki/generate_pki.py`` (``manifest.json``).
"""

from __future__ import annotations

import json
import ssl
import threading
from pathlib import Path
from typing import Dict, Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes

CHAIN_IDS = ("current", "candidate")
ROLE_CANONICAL = "canonical"
ROLE_CURRENT_REF = "current-ref"
ROLE_CANDIDATE_REF = "candidate-ref"


class ChainError(ValueError):
    """Raised when an unknown chain is requested."""


class ChainManager:
    def __init__(self, pki_dir: str | Path):
        self.pki_dir = Path(pki_dir)
        manifest_path = self.pki_dir / "manifest.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(
                f"PKI manifest not found at {manifest_path}. "
                "Run pki/generate_pki.py first (or wait for the pki-init service)."
            )
        self.manifest: Dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
        self._lock = threading.RLock()
        self.active: str = "current"

        # Dynamic context for the canonical, switchable listener.
        self.canonical_ctx: ssl.SSLContext = self._build_context("current")
        # Fixed contexts for the two chain-reference listeners.
        self.ref_contexts: Dict[str, ssl.SSLContext] = {
            "current": self._build_context("current"),
            "candidate": self._build_context("candidate"),
        }

    # ------------------------------------------------------------------ #
    def _chain_entry(self, chain: str) -> Dict[str, Any]:
        if chain not in CHAIN_IDS:
            raise ChainError(f"unknown chain {chain!r}; expected one of {CHAIN_IDS}")
        return self.manifest["chains"][chain]

    def _chain_paths(self, chain: str) -> tuple[Path, Path]:
        entry = self._chain_entry(chain)
        certfile = self.pki_dir / entry["chain_file"]
        keyfile = self.pki_dir / entry["key_file"]
        if not certfile.is_file() or not keyfile.is_file():
            raise FileNotFoundError(f"chain material missing for {chain}: {certfile}, {keyfile}")
        return certfile, keyfile

    def _build_context(self, chain: str) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        # Use OpenSSL's default modern cipher policy (TLS 1.3 + strong TLS 1.2).
        certfile, keyfile = self._chain_paths(chain)
        ctx.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
        return ctx

    # ------------------------------------------------------------------ #
    def apply(self, chain: str) -> Dict[str, Any]:
        """Switch the canonical listener to ``chain`` at runtime."""
        with self._lock:
            certfile, keyfile = self._chain_paths(chain)
            # Mutating the shared context affects all subsequent handshakes.
            self.canonical_ctx.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
            self.active = chain
        return self.status()

    def cert_summary(self, chain: str) -> Dict[str, Any]:
        entry = self._chain_entry(chain)
        leaf_path = self.pki_dir / entry["file"]
        cert = x509.load_pem_x509_certificate(leaf_path.read_bytes())
        return {
            "chain": chain,
            "label": entry.get("label", chain),
            "leaf_subject": cert.subject.rfc4514_string(),
            "leaf_issuer": cert.issuer.rfc4514_string(),
            "serial_number": str(cert.serial_number),
            "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "root_id": entry.get("root_id"),
            "intermediate_id": entry.get("intermediate_id"),
            "chain_file": entry["chain_file"],
        }

    def status(self, ports: Dict[str, int] | None = None) -> Dict[str, Any]:
        with self._lock:
            return {
                "service": "root-rotation-drill-site",
                "site_name": self.manifest.get("site", {}).get("primary_name", "site.local"),
                "active_chain": self.active,
                "pki_dir": str(self.pki_dir),
                "listeners": ports or {},
                "canonical": self.cert_summary(self.active),
                "chains": {cid: self.cert_summary(cid) for cid in CHAIN_IDS},
            }
