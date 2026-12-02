"""Registered client trust groups and their mutable trust configuration.

Three built-in groups model the client fleet at root-rotation time:

* ``old-only`` — 只信旧根 (R1)
* ``new-only`` — 只信新根 (R2)
* ``both``     — 两根都信 (R1 + R2)

Operator changes to a group's ``trusted_roots`` are persisted to
``<STATE_DIR>/trust-state.json`` so they survive drill restarts.  The cutover
gate evaluates every group with ``registered=true`` at switch time; custom
groups can be registered via the API as well.
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .pkiman import VALID_ROOT_IDS

BUILTIN_GROUPS: List[Dict[str, Any]] = [
    {
        "id": "old-only",
        "name": "只信旧根客户端组",
        "name_en": "old-root-only clients",
        "description": "终端信任库中只有旧根 R1（Drill Old Root CA R1），尚未分发新根。",
        "default_roots": ["old"],
        "builtin": True,
    },
    {
        "id": "new-only",
        "name": "只信新根客户端组",
        "name_en": "new-root-only clients",
        "description": "终端信任库中只有新根 R2（Drill New Root CA R2），旧根已被移除或从未安装。",
        "default_roots": ["new"],
        "builtin": True,
    },
    {
        "id": "both",
        "name": "两根都信客户端组",
        "name_en": "dual-trust clients",
        "description": "终端同时信任旧根 R1 与新根 R2，切换前后均可完成握手。",
        "default_roots": ["old", "new"],
        "builtin": True,
    },
]

ROOT_LABELS = {
    "old": "旧根 R1",
    "new": "新根 R2",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalize_roots(roots: List[str]) -> List[str]:
    if not isinstance(roots, list):
        raise ValueError("roots must be a list of root ids")
    normalized: List[str] = []
    for r in roots:
        if r not in VALID_ROOT_IDS:
            raise ValueError(f"invalid root id {r!r}; allowed: {list(VALID_ROOT_IDS)}")
        if r not in normalized:
            normalized.append(r)
    # Stable ordering: old before new.
    normalized.sort(key=lambda x: VALID_ROOT_IDS.index(x))
    return normalized


def _public(group: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": group["id"],
        "name": group["name"],
        "name_en": group.get("name_en", ""),
        "description": group.get("description", ""),
        "builtin": bool(group.get("builtin")),
        "registered": bool(group.get("registered", True)),
        "trusted_roots": list(group["trusted_roots"]),
        "trusted_root_labels": [ROOT_LABELS[r] for r in group["trusted_roots"]],
        "default_roots": list(group.get("default_roots", group["trusted_roots"])),
        "created_at": group.get("created_at"),
        "updated_at": group.get("updated_at"),
    }


class TrustRegistry:
    def __init__(self, state_dir: str | Path):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.state_dir / "trust-state.json"
        self._lock = threading.RLock()
        self._groups: Dict[str, Dict[str, Any]] = {}
        self._load()

    # ------------------------------------------------------------------ #
    def _seed(self) -> None:
        now = _now()
        for spec in BUILTIN_GROUPS:
            self._groups[spec["id"]] = {
                **spec,
                "trusted_roots": list(spec["default_roots"]),
                "registered": True,
                "created_at": now,
                "updated_at": now,
            }

    def _load(self) -> None:
        if not self.state_file.is_file():
            self._seed()
            self._save_locked()
            return
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            saved = data.get("groups", [])
            for g in saved:
                gid = g["id"]
                # Re-validate persisted root sets so a hand-edited state file
                # cannot break the probe engine.
                g["trusted_roots"] = _normalize_roots(g.get("trusted_roots", []))
                g.setdefault("registered", True)
                self._groups[gid] = g
            # Ensure built-ins always exist (state file may be from an older run).
            for spec in BUILTIN_GROUPS:
                if spec["id"] not in self._groups:
                    self._groups[spec["id"]] = {
                        **spec,
                        "trusted_roots": list(spec["default_roots"]),
                        "registered": True,
                        "created_at": _now(),
                        "updated_at": _now(),
                    }
        except (json.JSONDecodeError, KeyError, ValueError):
            # Corrupt state: fall back to the deterministic seed.
            self._groups.clear()
            self._seed()
            self._save_locked()

    def _save_locked(self) -> None:
        tmp = self.state_file.with_suffix(".json.tmp")
        payload = {"version": 1, "updated_at": _now(), "groups": list(self._groups.values())}
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp.replace(self.state_file)

    # ------------------------------------------------------------------ #
    def list_groups(self) -> List[Dict[str, Any]]:
        with self._lock:
            # Built-ins first in their canonical order, then custom groups.
            ordered = [b["id"] for b in BUILTIN_GROUPS]
            ids = [gid for gid in ordered if gid in self._groups]
            ids.extend(gid for gid in self._groups if gid not in ordered)
            return [_public(self._groups[gid]) for gid in ids]

    def get(self, gid: str) -> Dict[str, Any]:
        with self._lock:
            if gid not in self._groups:
                raise KeyError(gid)
            return _public(self._groups[gid])

    def raw(self, gid: str) -> Dict[str, Any]:
        with self._lock:
            if gid not in self._groups:
                raise KeyError(gid)
            return dict(self._groups[gid])

    def registered_groups(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [_public(g) for g in self._groups.values() if g.get("registered", True)]

    def update_trust(self, gid: str, roots: List[str]) -> Dict[str, Any]:
        normalized = _normalize_roots(roots)
        with self._lock:
            if gid not in self._groups:
                raise KeyError(gid)
            self._groups[gid]["trusted_roots"] = normalized
            self._groups[gid]["updated_at"] = _now()
            self._save_locked()
            return _public(self._groups[gid])

    def reset_group_trust(self, gid: str) -> Dict[str, Any]:
        with self._lock:
            if gid not in self._groups:
                raise KeyError(gid)
            default = list(self._groups[gid].get("default_roots", ["old", "new"]))
            self._groups[gid]["trusted_roots"] = _normalize_roots(default)
            self._groups[gid]["registered"] = True
            self._groups[gid]["updated_at"] = _now()
            self._save_locked()
            return _public(self._groups[gid])

    def set_registered(self, gid: str, registered: bool) -> Dict[str, Any]:
        with self._lock:
            if gid not in self._groups:
                raise KeyError(gid)
            self._groups[gid]["registered"] = bool(registered)
            self._groups[gid]["updated_at"] = _now()
            self._save_locked()
            return _public(self._groups[gid])

    def add_group(self, name: str, roots: List[str], description: str = "", gid: str | None = None) -> Dict[str, Any]:
        normalized = _normalize_roots(roots)
        with self._lock:
            if gid:
                gid = gid.strip()
            if not gid:
                base = "grp-" + uuid.uuid4().hex[:8]
                gid = base
            if gid in self._groups:
                raise ValueError(f"group id {gid!r} already exists")
            now = _now()
            self._groups[gid] = {
                "id": gid,
                "name": name,
                "name_en": "",
                "description": description,
                "default_roots": list(normalized),
                "trusted_roots": list(normalized),
                "builtin": False,
                "registered": True,
                "created_at": now,
                "updated_at": now,
            }
            self._save_locked()
            return _public(self._groups[gid])

    def delete_group(self, gid: str) -> None:
        with self._lock:
            if gid not in self._groups:
                raise KeyError(gid)
            if self._groups[gid].get("builtin"):
                raise ValueError("built-in groups cannot be deleted; toggle registered instead")
            del self._groups[gid]
            self._save_locked()

    def reset_all(self) -> List[Dict[str, Any]]:
        with self._lock:
            self._groups.clear()
            self._seed()
            self._save_locked()
            return self.list_groups()
