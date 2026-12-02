"""Real TLS-handshake verification of the two site chains.

For every (trust group, chain target) pair the engine:

1. builds an ``ssl.SSLContext`` that trusts *only* the roots currently selected
   by the group (``cadata`` PEM string — no system trust store is used);
2. opens a TCP connection to the chain listener and performs a full TLS
   handshake with SNI + hostname verification against ``site.local``;
3. sends ``GET /healthz`` over the verified TLS connection to prove the HTTPS
   service actually responds;
4. runs a second, verification-disabled observation handshake to capture the
   leaf certificate the server presented (issuer/fingerprint), which makes
   failure reports actionable (e.g. "presented by R2/I2 but group trusts R1").

The engine is fully synchronous and runs pairs in a small thread pool; the
FastAPI routes call it from worker threads.
"""

from __future__ import annotations

import re
import socket
import ssl
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .config import Settings
from .pkiman import PkiManifest

CHAIN_KEYS = ("current", "candidate", "canonical")

TARGET_LABELS = {
    "current": "现行链核对口（固定现行链，:8445）",
    "candidate": "候选链核对口（固定候选链，:8444）",
    "canonical": "正式入口（链随切换变化，:8443）",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Target:
    def __init__(self, key: str, url: str, server_name: str):
        parsed = urlparse(url)
        self.key = key
        self.url = url
        self.scheme = parsed.scheme or "https"
        self.host = parsed.hostname or "localhost"
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.server_name = server_name
        self.label = TARGET_LABELS.get(key, key)
        # Logical chain identity for gate/summary purposes: the two reference
        # ports are pinned; canonical is evaluated by what it presents.
        self.chain_id = key if key in ("current", "candidate") else "canonical"

    def public(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "url": self.url,
            "host": self.host,
            "port": self.port,
            "server_name": self.server_name,
        }


def build_targets(settings: Settings, chain_keys: List[str]) -> Dict[str, Target]:
    urls = settings.target_urls()
    targets: Dict[str, Target] = {}
    for key in chain_keys:
        if key not in CHAIN_KEYS:
            raise ValueError(f"unknown chain target {key!r}; allowed: {CHAIN_KEYS}")
        targets[key] = Target(key, urls[key], settings.server_name)
    return targets


# --------------------------------------------------------------------------- #
# handshake primitives
# --------------------------------------------------------------------------- #
def _http_over_tls(tls: ssl.SSLSocket, host: str, timeout: float) -> Dict[str, Any]:
    tls.settimeout(timeout)
    request = (
        f"GET /healthz HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: root-rotation-drill-probe/1.0\r\n"
        "Accept: application/json\r\n"
        "Connection: close\r\n\r\n"
    )
    tls.sendall(request.encode("ascii"))
    buf = bytearray()
    while len(buf) < 65536:
        try:
            chunk = tls.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        buf.extend(chunk)
    text = bytes(buf).decode("utf-8", errors="replace")
    head, _, body = text.partition("\r\n\r\n")
    status_line = head.split("\r\n", 1)[0] if head else ""
    match = re.match(r"HTTP/1\.[01]\s+(\d{3})", status_line)
    return {
        "status": int(match.group(1)) if match else None,
        "status_line": status_line,
        "body_preview": body.strip()[:240],
    }


def _cert_cn(cert_dict: Dict[str, Any], rdn_key: str) -> Optional[str]:
    for rdn in cert_dict.get(rdn_key, ()):  # type: ignore[union-attr]
        for attr in rdn:
            if len(attr) == 2 and attr[0] == "commonName":
                return str(attr[1])
    return None


def observe_presented_leaf(target: Target, timeout: float) -> Dict[str, Any]:
    """Unverified handshake: capture the leaf the server actually presents."""
    raw: Optional[socket.socket] = None
    tls: Optional[ssl.SSLSocket] = None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection((target.host, target.port), timeout=timeout)
        raw.settimeout(timeout)
        tls = ctx.wrap_socket(raw, server_hostname=target.server_name)
        der = tls.getpeercert(binary_form=True)
        protocol = tls.version()
        cipher = tls.cipher()[0] if tls.cipher() else None
        if not der:
            return {"protocol": protocol, "cipher": cipher, "leaf": None}
        cert = x509.load_der_x509_certificate(der)
        return {
            "protocol": protocol,
            "cipher": cipher,
            "leaf": {
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "serial": str(cert.serial_number),
                "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
                "not_after": cert.not_valid_after_utc.isoformat(),
            },
        }
    except Exception as exc:  # noqa: BLE001 - observation is best-effort diagnostics
        return {"observation_error": f"{type(exc).__name__}: {exc}"}
    finally:
        if tls is not None:
            try:
                tls.close()
            except OSError:
                pass
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass


def probe_one(group: Dict[str, Any], target: Target, pki: PkiManifest, timeout: float) -> Dict[str, Any]:
    roots = list(group.get("trusted_roots", []))
    cadata = pki.roots_cadata(roots) if roots else ""

    result: Dict[str, Any] = {
        "group_id": group["id"],
        "group_name": group["name"],
        "trusted_roots": roots,
        "registered": bool(group.get("registered", True)),
        "chain": target.key,
        "chain_label": target.label,
        "target": target.public(),
        "ok": False,
        "latency_ms": None,
        "tls": None,
        "http": None,
        "error": None,
        "presented": None,
    }

    started = time.perf_counter()
    raw: Optional[socket.socket] = None
    tls: Optional[ssl.SSLSocket] = None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        # PROTOCOL_TLS_CLIENT defaults: check_hostname=True, CERT_REQUIRED.
        # Load ONLY this group's selected roots; never the OS trust store.
        if cadata:
            ctx.load_verify_locations(cadata=cadata)
        raw = socket.create_connection((target.host, target.port), timeout=timeout)
        raw.settimeout(timeout)
        tls = ctx.wrap_socket(raw, server_hostname=target.server_name)
        peer = tls.getpeercert() or {}
        result["tls"] = {
            "protocol": tls.version(),
            "cipher": tls.cipher()[0] if tls.cipher() else None,
            "peer_subject_cn": _cert_cn(peer, "subject"),
            "peer_issuer_cn": _cert_cn(peer, "issuer"),
            "verified": True,
        }
        result["http"] = _http_over_tls(tls, target.server_name, timeout)
        result["ok"] = bool(result["http"] and result["http"].get("status") == 200)
        if not result["ok"]:
            result["error"] = {
                "kind": "http_error",
                "message": f"TLS verified but /healthz returned {result['http'].get('status_line')!r}",
            }
    except ssl.SSLCertVerificationError as exc:
        result["error"] = {
            "kind": "certificate_verification",
            "code": exc.verify_code,
            "message": exc.verify_message or str(exc),
        }
    except ssl.SSLError as exc:
        result["error"] = {"kind": "tls_error", "message": str(exc)}
    except (socket.timeout, TimeoutError):
        result["error"] = {"kind": "timeout", "message": f"handshake/connect timed out after {timeout:g}s"}
    except OSError as exc:
        result["error"] = {"kind": "network", "message": f"{type(exc).__name__}: {exc}"}
    finally:
        result["latency_ms"] = int((time.perf_counter() - started) * 1000)
        if tls is not None:
            try:
                tls.close()
            except OSError:
                pass
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass

    # Independent observation connection for actionable chain diagnostics.
    result["presented"] = observe_presented_leaf(target, timeout)
    return result


# --------------------------------------------------------------------------- #
# report + gate
# --------------------------------------------------------------------------- #
def build_gate(results: List[Dict[str, Any]], chain_keys: List[str]) -> Dict[str, Any]:
    blocking: List[Dict[str, Any]] = []
    for r in results:
        if r["ok"]:
            continue
        err = r.get("error") or {}
        presented_issuer = None
        leaf = (r.get("presented") or {}).get("leaf")
        if leaf:
            presented_issuer = leaf.get("issuer")
        blocking.append(
            {
                "chain": r["chain"],
                "group_id": r["group_id"],
                "group_name": r["group_name"],
                "trusted_roots": r["trusted_roots"],
                "error_kind": err.get("kind"),
                "verify_code": err.get("code"),
                "reason": err.get("message") or "handshake failed",
                "presented_issuer": presented_issuer,
            }
        )
    return {
        "scope": "registered_groups" if all(r.get("registered") for r in results) else "selected_groups",
        "chains": list(chain_keys),
        "eligible": len(blocking) == 0 and len(results) > 0,
        "total_checks": len(results),
        "blocking": blocking,
        "criterion": "Every registered trust group must complete a verified TLS handshake "
        "against every chain under evaluation (both current and candidate for cutover).",
    }


def run_probe(
    groups: List[Dict[str, Any]],
    chain_keys: List[str],
    settings: Settings,
    pki: PkiManifest,
    probe_id: Optional[str] = None,
) -> Dict[str, Any]:
    if not groups:
        raise ValueError("no trust groups selected for probe")
    targets = build_targets(settings, chain_keys)
    started = time.perf_counter()
    started_at = _now_iso()

    tasks = [(g, targets[k]) for k in chain_keys for g in groups]
    max_workers = min(8, max(1, len(tasks)))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [
            pool.submit(probe_one, g, t, pki, settings.handshake_timeout)
            for g, t in tasks
        ]
        results = [f.result() for f in futures]
    # Preserve deterministic ordering: chain order, then group order.
    group_order = {g["id"]: i for i, g in enumerate(groups)}
    chain_order = {k: i for i, k in enumerate(chain_keys)}
    results.sort(key=lambda r: (chain_order[r["chain"]], group_order.get(r["group_id"], 999)))

    finished_at = _now_iso()
    summary: Dict[str, Any] = {}
    for key in chain_keys:
        chain_results = [r for r in results if r["chain"] == key]
        failures = [
            {
                "group_id": r["group_id"],
                "group_name": r["group_name"],
                "trusted_roots": r["trusted_roots"],
                "reason": (r.get("error") or {}).get("message") or "handshake failed",
                "verify_code": (r.get("error") or {}).get("code"),
            }
            for r in chain_results
            if not r["ok"]
        ]
        summary[key] = {
            "label": targets[key].label,
            "target": targets[key].public(),
            "total": len(chain_results),
            "passed": sum(1 for r in chain_results if r["ok"]),
            "failed": len(failures),
            "failed_groups": [f["group_id"] for f in failures],
            "failures": failures,
        }

    report = {
        "probe_id": probe_id or f"probe-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}",
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_ms": int((time.perf_counter() - started) * 1000),
        "tls_server_name": settings.server_name,
        "handshake_timeout_s": settings.handshake_timeout,
        "chains_requested": list(chain_keys),
        "targets": {k: t.public() for k, t in targets.items()},
        "groups": [
            {
                "id": g["id"],
                "name": g["name"],
                "trusted_roots": list(g.get("trusted_roots", [])),
                "registered": bool(g.get("registered", True)),
            }
            for g in groups
        ],
        "results": results,
        "summary": summary,
        "gate": build_gate(results, chain_keys),
    }
    return report
