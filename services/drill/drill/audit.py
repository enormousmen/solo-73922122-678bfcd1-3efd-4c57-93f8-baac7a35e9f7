"""Append-only audit log and persisted probe reports under STATE_DIR."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AuditLog:
    def __init__(self, state_dir: str | Path):
        self.path = Path(state_dir) / "audit.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq = self._count_lines()

    def _count_lines(self) -> int:
        if not self.path.is_file():
            return 0
        try:
            return sum(1 for _ in self.path.open("r", encoding="utf-8"))
        except OSError:
            return 0

    def append(self, event: str, payload: Dict[str, Any] | None = None, actor: str = "operator") -> Dict[str, Any]:
        record = {
            "seq": self._seq + 1,
            "ts": _now(),
            "event": event,
            "actor": actor,
            **(payload or {}),
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            self._seq += 1
        return record

    def tail(self, limit: int = 100) -> List[Dict[str, Any]]:
        if not self.path.is_file():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        out: List[Dict[str, Any]] = []
        for line in lines[-max(1, min(limit, 500)):]:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        out.reverse()
        return out


class ProbeStore:
    def __init__(self, state_dir: str | Path):
        self.dir = Path(state_dir) / "probes"
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def save(self, report: Dict[str, Any]) -> Path:
        pid = report["probe_id"]
        path = self.dir / f"{pid}.json"
        with self._lock:
            path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return path

    def list_reports(self, limit: int = 20) -> List[Dict[str, Any]]:
        items = []
        for path in sorted(self.dir.glob("probe-*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
            items.append(
                {
                    "probe_id": data.get("probe_id"),
                    "started_at": data.get("started_at"),
                    "duration_ms": data.get("duration_ms"),
                    "chains": data.get("chains_requested"),
                    "gate_eligible": data.get("gate", {}).get("eligible"),
                    "summary": data.get("summary"),
                }
            )
        return items[:limit]

    def get(self, probe_id: str) -> Dict[str, Any] | None:
        # Prevent path traversal: probe ids are server-generated.
        if not all(c.isalnum() or c in "-_" for c in probe_id):
            return None
        path = self.dir / f"{probe_id}.json"
        if not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
