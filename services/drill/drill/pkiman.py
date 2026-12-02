"""Read the PKI manifest and root/chain material produced by pki/generate_pki.py."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Iterable, Any

VALID_ROOT_IDS = ("old", "new")


class PkiError(RuntimeError):
    pass


class PkiManifest:
    def __init__(self, pki_dir: str | Path):
        self.pki_dir = Path(pki_dir)
        manifest_path = self.pki_dir / "manifest.json"
        if not manifest_path.is_file():
            raise PkiError(
                f"PKI manifest not found: {manifest_path}. "
                "Generate the PKI first (python pki/generate_pki.py --out <dir>) "
                "or ensure the pki-init compose service completed."
            )
        self.manifest: Dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))

    def root_entry(self, root_id: str) -> Dict[str, Any]:
        roots = self.manifest.get("roots", {})
        if root_id not in roots:
            raise PkiError(f"unknown root id {root_id!r}; valid: {VALID_ROOT_IDS}")
        return roots[root_id]

    def root_pem(self, root_id: str) -> str:
        entry = self.root_entry(root_id)
        return (self.pki_dir / entry["file"]).read_text(encoding="utf-8")

    def roots_cadata(self, root_ids: Iterable[str]) -> str:
        """Concatenate the selected root certificates into one PEM cadata string."""
        parts = []
        for rid in root_ids:
            pem = self.root_pem(rid).strip()
            if pem:
                parts.append(pem)
        return "\n".join(parts) + ("\n" if parts else "")

    def chain_entry(self, chain_id: str) -> Dict[str, Any]:
        chains = self.manifest.get("chains", {})
        if chain_id not in chains:
            raise PkiError(f"unknown chain id {chain_id!r}; valid: {tuple(chains)}")
        return chains[chain_id]

    def trust_bundle_file(self, bundle_id: str) -> Path:
        rel = self.manifest.get("trust_bundles", {}).get(bundle_id)
        if not rel:
            raise PkiError(f"unknown trust bundle {bundle_id!r}")
        return self.pki_dir / rel
