"""OCSP responder for the two drill-site leaf certificates.

Scope (the subset of RFC 6960 exercised by the root-rotation drill):

* ``POST /ocsp`` (and the ``/api/ocsp`` alias) accepts the raw DER body of a
  **single-certificate** OCSP request without a nonce.  The request CertID is
  restricted to **SHA-1** (the OCSP-mandated CertID hash); requests using any
  other hash get an OCSP ``malformedRequest`` error response.
* The CertID is matched against the two generated leaf certificates by the
  issuer identity hashes (issuerNameHash / issuerKeyHash) **and** serial
  number.  A CertID that matches neither leaf yields an OCSP
  ``unauthorized`` response (status 6).
* Every successful response is a Basic OCSP Response signed by the OCSP
  responder certificate that the leaf's own intermediate CA authorized
  (``EKU id-kp-OCSPSigning``): the current-chain leaf is answered by O1
  (I1-signed), the candidate-chain leaf by O2 (I2-signed).  The responder
  certificate is embedded in the response so OpenSSL/cryptography can verify
  the signature together with the intermediate/root material.  Each
  SingleResponse carries ``thisUpdate`` and ``nextUpdate``.
* The on-duty operator revokes a leaf through ``POST /api/ocsp/revoke``.
  Revocations are persisted to ``STATE_DIR/ocsp-revocations.json``; repeating
  a revocation keeps the first ``revoked_at`` and the state survives a control
  plane restart.
* The signed DER for a (certificate, revocation-state) pair is cached in
  process: while the revocation marker is unchanged and ``now < nextUpdate``
  the **exact original DER bytes** are returned.  A revocation changes the
  marker (and drops the entry); when ``nextUpdate`` passes the response is
  re-signed with fresh update times.
* Any build/sign failure for one chain is turned into an OCSP ``tryLater``
  (status 3) response for that request only; the other chain has its own
  independent signer and keeps answering.

The module is intentionally synchronous and thread-safe; the FastAPI routes
call it from the event loop (the crypto work is sub-millisecond for RSA-2048).
"""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import ocsp

from .pkiman import PkiManifest

logger = logging.getLogger("drill.ocsp")

# OCSP response statuses (RFC 6960 §4.2.1).
STATUS_SUCCESSFUL = ocsp.OCSPResponseStatus.SUCCESSFUL
STATUS_MALFORMED_REQUEST = ocsp.OCSPResponseStatus.MALFORMED_REQUEST
STATUS_TRY_LATER = ocsp.OCSPResponseStatus.TRY_LATER
STATUS_UNAUTHORIZED = ocsp.OCSPResponseStatus.UNAUTHORIZED

# Operator-facing reason tokens -> X.509 CRL/OCSP reason flags.  Tokens are
# matched case-insensitively after replacing ``_``/space with ``-``.
REASON_FLAGS: Dict[str, x509.ReasonFlags] = {
    "unspecified": x509.ReasonFlags.unspecified,
    "key-compromise": x509.ReasonFlags.key_compromise,
    "key_compromise": x509.ReasonFlags.key_compromise,
    "keycompromise": x509.ReasonFlags.key_compromise,
    "ca-compromise": x509.ReasonFlags.ca_compromise,
    "ca_compromise": x509.ReasonFlags.ca_compromise,
    "cacompromise": x509.ReasonFlags.ca_compromise,
    "affiliation-changed": x509.ReasonFlags.affiliation_changed,
    "superseded": x509.ReasonFlags.superseded,
    "cessation-of-operation": x509.ReasonFlags.cessation_of_operation,
    "certificate-hold": x509.ReasonFlags.certificate_hold,
    "certificate_hold": x509.ReasonFlags.certificate_hold,
    "remove-from-crl": x509.ReasonFlags.remove_from_crl,
    "privilege-withdrawn": x509.ReasonFlags.privilege_withdrawn,
    "aa-compromise": x509.ReasonFlags.aa_compromise,
}

DEFAULT_REASON = "unspecified"


class OcspConfigError(RuntimeError):
    """OCSP PKI material is missing or inconsistent."""


class OcspNotFound(KeyError):
    """The requested certificate/chain is not one of the two drill leaves."""


class OcspSignError(RuntimeError):
    """Raised internally when an OCSP response cannot be signed."""


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def normalize_reason(reason: Optional[str]) -> str:
    """Return a canonical reason token, or raise ValueError for unknown ones."""
    token = (reason or DEFAULT_REASON).strip().lower().replace("_", "-").replace(" ", "-")
    # Accept the canonical hyphenated names and the enum-style aliases.
    if token in REASON_FLAGS:
        return token
    raise ValueError(
        f"unknown revocation reason {reason!r}; allowed: "
        f"{sorted({k for k in REASON_FLAGS if '-' in k or k == 'unspecified'})}"
    )


def reason_flag(token: str) -> x509.ReasonFlags:
    return REASON_FLAGS[normalize_reason(token)]


def error_response_der(status: ocsp.OCSPResponseStatus) -> bytes:
    """Encode an OCSP error response (status only, no responseBytes)."""
    return ocsp.OCSPResponseBuilder().build_unsuccessful(status).public_bytes(
        serialization.Encoding.DER
    )


# --------------------------------------------------------------------------- #
# persistence of operator revocations
# --------------------------------------------------------------------------- #
class RevocationStore:
    """Persisted revocation records keyed by the leaf serial number (decimal).

    The file is ``<STATE_DIR>/ocsp-revocations.json`` and is written
    atomically (temp file + replace), mirroring :class:`drill.trust.TrustRegistry`.
    A repeat revocation for the same serial returns the existing record and
    never changes ``revoked_at``.
    """

    def __init__(self, state_dir: str | Path):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.state_dir / "ocsp-revocations.json"
        self._lock = threading.RLock()
        self._records: Dict[str, Dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            records = data.get("revocations", {})
            if isinstance(records, dict):
                for serial, rec in records.items():
                    if isinstance(rec, dict) and rec.get("revoked_at"):
                        rec["serial"] = str(serial)
                        self._records[str(serial)] = rec
        except (json.JSONDecodeError, OSError, AttributeError):
            # Corrupt state must not take the responder down; start empty and
            # overwrite the file on the next revocation.
            logger.warning("corrupt OCSP revocation store %s; starting empty", self.path)
            self._records.clear()

    def _save_locked(self) -> None:
        payload = {
            "version": 1,
            "updated_at": _now_utc().isoformat(timespec="seconds"),
            "revocations": self._records,
        }
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        tmp.replace(self.path)

    def revoke(
        self,
        *,
        serial: str,
        chain_id: str,
        issuer_dn: str,
        reason: str,
        note: str = "",
        actor: str = "operator",
    ) -> Tuple[Dict[str, Any], bool]:
        """Create a revocation if absent. Returns ``(record, already_existed)``."""
        reason_token = normalize_reason(reason)
        with self._lock:
            existing = self._records.get(str(serial))
            if existing is not None:
                return dict(existing), True
            record = {
                "serial": str(serial),
                "chain_id": chain_id,
                "issuer_dn": issuer_dn,
                "reason": reason_token,
                "revoked_at": _now_utc().isoformat(),
                "note": note or "",
                "actor": actor,
            }
            self._records[str(serial)] = record
            self._save_locked()
            return dict(record), False

    def get(self, serial: str | int) -> Optional[Dict[str, Any]]:
        with self._lock:
            rec = self._records.get(str(serial))
            return dict(rec) if rec else None

    def list(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._records.values()]

    def reset(self) -> int:
        with self._lock:
            count = len(self._records)
            self._records.clear()
            self._save_locked()
            return count


# --------------------------------------------------------------------------- #
# per-chain responder target
# --------------------------------------------------------------------------- #
@dataclass
class OcspTarget:
    chain_id: str            # "current" | "candidate"
    inter_id: str            # "old" | "new"
    leaf: x509.Certificate
    issuer: x509.Certificate          # the intermediate that issued the leaf
    responder_cert: x509.Certificate  # OCSP signing cert authorized by issuer
    responder_key: Optional[rsa.RSAPrivateKey]
    ttl_seconds: float
    # SHA-1 CertID match tuple, computed exactly as cryptography's builder does.
    name_hash: bytes = field(repr=False)
    key_hash: bytes = field(repr=False)

    def public(self) -> Dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "intermediate_id": self.inter_id,
            "leaf_subject": self.leaf.subject.rfc4514_string(),
            "leaf_issuer": self.leaf.issuer.rfc4514_string(),
            "leaf_serial": str(self.leaf.serial_number),
            "leaf_sha256_fingerprint": self.leaf.fingerprint(hashes.SHA256()).hex(":").upper(),
            "responder_subject": self.responder_cert.subject.rfc4514_string(),
            "responder_issuer": self.responder_cert.issuer.rfc4514_string(),
            "responder_serial": str(self.responder_cert.serial_number),
            "responder_sha256_fingerprint": self.responder_cert.fingerprint(
                hashes.SHA256()
            ).hex(":").upper(),
            "responder_key_loaded": self.responder_key is not None,
            "ttl_seconds": self.ttl_seconds,
        }


@dataclass
class _CacheEntry:
    der: bytes
    marker: str
    this_update: datetime
    next_update: datetime


# --------------------------------------------------------------------------- #
# the responder service
# --------------------------------------------------------------------------- #
class OcspService:
    """Builds/matches/serves OCSP responses for the two known leaves."""

    CHAIN_IDS = ("current", "candidate")

    def __init__(
        self,
        pki: PkiManifest,
        state_dir: str | Path,
        ttl_seconds: float = 300.0,
        clock: Optional[Callable[[], datetime]] = None,
    ):
        self.pki = pki
        self.state_dir = Path(state_dir)
        self.ttl_seconds = max(1.0, float(ttl_seconds))
        self._clock = clock or _now_utc
        self.revocations = RevocationStore(self.state_dir)
        self._lock = threading.RLock()
        self._cache: Dict[str, _CacheEntry] = {}
        # In-memory fault injection for drill/self-test: chain_id -> fault name.
        self._faults: Dict[str, str] = {}
        self.targets: Dict[str, OcspTarget] = {}
        self._by_serial: Dict[int, OcspTarget] = {}
        self.stats: Dict[str, int] = {
            "requests": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "served_good": 0,
            "served_revoked": 0,
            "unauthorized": 0,
            "malformed": 0,
            "try_later": 0,
        }
        self._load_targets()

    # ------------------------------------------------------------------ #
    def _load_cert(self, rel: str) -> x509.Certificate:
        path = self.pki.pki_dir / rel
        if not path.is_file():
            raise OcspConfigError(f"certificate material missing: {path}")
        return x509.load_pem_x509_certificate(path.read_bytes())

    def _load_key(self, rel: str) -> Optional[rsa.RSAPrivateKey]:
        path = self.pki.pki_dir / rel
        if not path.is_file():
            logger.warning("OCSP responder key missing: %s (signing will fail -> tryLater)", path)
            return None
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, rsa.RSAPrivateKey):
            raise OcspConfigError(f"OCSP responder key {rel} is not RSA")
        return key

    def _certid_hashes(self, leaf: x509.Certificate, issuer: x509.Certificate) -> Tuple[bytes, bytes]:
        """SHA-1 issuerNameHash / issuerKeyHash exactly per RFC 6960.

        issuerNameHash hashes the DER encoding of the issuer Name;
        issuerKeyHash hashes the subjectPublicKey BIT STRING payload (for RSA
        the PKCS#1 RSAPublicKey DER).  We cross-check against cryptography's
        own request builder in the test suite.
        """
        import hashlib

        name_der = issuer.subject.public_bytes(serialization.Encoding.DER)
        key_der = issuer.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.PKCS1
        )
        return hashlib.sha1(name_der).digest(), hashlib.sha1(key_der).digest()

    def _load_targets(self) -> None:
        responders = self.pki.manifest.get("ocsp_responders") or {}
        for chain_id in self.CHAIN_IDS:
            chain_entry = self.pki.chain_entry(chain_id)
            inter_id = chain_entry.get("intermediate_id")
            inter_entry = self.pki.manifest.get("intermediates", {}).get(inter_id)
            if not inter_entry:
                raise OcspConfigError(f"manifest has no intermediate {inter_id!r} for chain {chain_id}")
            resp_meta = responders.get(inter_id) or responders.get(chain_id)
            if not resp_meta:
                raise OcspConfigError(
                    "manifest has no OCSP responder for intermediate "
                    f"{inter_id!r}; regenerate the PKI with the current pki/generate_pki.py"
                )

            leaf = self._load_cert(chain_entry["file"])
            issuer = self._load_cert(inter_entry["file"])
            responder_cert = self._load_cert(resp_meta["file"])
            responder_key = self._load_key(resp_meta["key_file"])
            name_hash, key_hash = self._certid_hashes(leaf, issuer)

            target = OcspTarget(
                chain_id=chain_id,
                inter_id=inter_id,
                leaf=leaf,
                issuer=issuer,
                responder_cert=responder_cert,
                responder_key=responder_key,
                ttl_seconds=self.ttl_seconds,
                name_hash=name_hash,
                key_hash=key_hash,
            )
            self.targets[chain_id] = target
            self._by_serial[leaf.serial_number] = target
            logger.info(
                "OCSP target %s: leaf serial=%s issuer=%s responder=%s key_loaded=%s",
                chain_id, leaf.serial_number, issuer.subject.rfc4514_string(),
                responder_cert.subject.rfc4514_string(), responder_key is not None,
            )

    # ------------------------------------------------------------------ #
    # request matching
    # ------------------------------------------------------------------ #
    @staticmethod
    def _is_sha1(alg: Any) -> bool:
        return isinstance(alg, hashes.SHA1) or getattr(alg, "name", "") == "sha1"

    def _match(self, req: ocsp.OCSPRequest) -> Optional[OcspTarget]:
        for target in self.targets.values():
            if (
                req.serial_number == target.leaf.serial_number
                and req.issuer_name_hash == target.name_hash
                and req.issuer_key_hash == target.key_hash
            ):
                return target
        return None

    def resolve_target(self, cert: Optional[str], serial: Optional[str]) -> OcspTarget:
        """Resolve an operator-supplied certificate selector to a target.

        ``cert`` accepts a chain id (``current``/``candidate``) or a decimal
        (or ``0x`` hex) serial; ``serial`` is the explicit serial selector.
        """
        selector = (cert or serial or "").strip()
        if not selector:
            raise OcspNotFound("provide 'cert' (chain id or serial) or 'serial'")
        low = selector.lower()
        if low in self.targets:
            return self.targets[low]
        # Decimal serial, optionally with 0x prefix (hex).
        try:
            serial_int = int(selector, 16) if low.startswith("0x") else int(selector)
        except ValueError:
            raise OcspNotFound(
                f"unknown certificate selector {selector!r}; use chain id "
                f"{self.CHAIN_IDS} or one of the leaf serials"
            ) from None
        target = self._by_serial.get(serial_int)
        if target is None:
            raise OcspNotFound(f"no drill leaf with serial {serial_int}")
        return target

    # ------------------------------------------------------------------ #
    # revocation control
    # ------------------------------------------------------------------ #
    def revoke(
        self,
        *,
        cert: Optional[str] = None,
        serial: Optional[str] = None,
        reason: str = DEFAULT_REASON,
        note: str = "",
        actor: str = "operator",
    ) -> Tuple[OcspTarget, Dict[str, Any], bool]:
        target = self.resolve_target(cert, serial)
        record, already = self.revocations.revoke(
            serial=str(target.leaf.serial_number),
            chain_id=target.chain_id,
            issuer_dn=target.issuer.subject.rfc4514_string(),
            reason=reason,
            note=note,
            actor=actor,
        )
        if not already:
            # State changed: drop any cached DER so the next query is re-signed
            # with the revoked status.  A repeat revocation changes nothing and
            # leaves a valid cache entry (and its original DER) untouched.
            with self._lock:
                self._cache.pop(str(target.leaf.serial_number), None)
        return target, record, already

    def reset_revocations(self) -> int:
        with self._lock:
            count = self.revocations.reset()
            self._cache.clear()
            self._faults.clear()
            return count

    def set_fault(self, chain_id: str, fault: Optional[str]) -> None:
        if chain_id not in self.targets:
            raise OcspNotFound(f"unknown chain {chain_id!r}; allowed: {self.CHAIN_IDS}")
        with self._lock:
            if not fault or fault in ("none", "off", "clear"):
                self._faults.pop(chain_id, None)
            else:
                self._faults[chain_id] = fault
                # A fault changes the signing path: drop the cached DER so the
                # next query actually attempts to sign (and can observe tryLater).
                target = self.targets[chain_id]
                self._cache.pop(str(target.leaf.serial_number), None)

    # ------------------------------------------------------------------ #
    # status / observability
    # ------------------------------------------------------------------ #
    def status(self) -> Dict[str, Any]:
        with self._lock:
            cache_view = {}
            now = self._clock()
            for serial, entry in self._cache.items():
                cache_view[serial] = {
                    "marker": entry.marker,
                    "this_update": entry.this_update.isoformat(),
                    "next_update": entry.next_update.isoformat(),
                    "fresh": now < entry.next_update,
                    "der_bytes": len(entry.der),
                }
            return {
                "service": "drill-ocsp-responder",
                "certid_hash": "sha1-only",
                "ttl_seconds": self.ttl_seconds,
                "targets": [t.public() for t in self.targets.values()],
                "revocations": self.revocations.list(),
                "cache": cache_view,
                "faults": dict(self._faults),
                "stats": dict(self.stats),
            }

    # ------------------------------------------------------------------ #
    # request handling
    # ------------------------------------------------------------------ #
    def handle_request(self, der: bytes) -> bytes:
        """Process one DER OCSP request and return the DER OCSP response."""
        with self._lock:
            self.stats["requests"] += 1
            try:
                req = ocsp.load_der_ocsp_request(der)
            except Exception as exc:  # noqa: BLE001 - any parse failure -> malformed
                logger.info("OCSP request parse failed: %s", exc)
                self.stats["malformed"] += 1
                return error_response_der(STATUS_MALFORMED_REQUEST)

            if not self._is_sha1(req.hash_algorithm):
                logger.info(
                    "OCSP CertID hash %s not allowed (SHA-1 only); returning malformedRequest",
                    getattr(req.hash_algorithm, "name", req.hash_algorithm),
                )
                self.stats["malformed"] += 1
                return error_response_der(STATUS_MALFORMED_REQUEST)

            target = self._match(req)
            if target is None:
                logger.info(
                    "OCSP CertID serial=%s issuer=%s does not match either drill leaf -> unauthorized",
                    req.serial_number,
                    req.issuer_name_hash.hex(),
                )
                self.stats["unauthorized"] += 1
                return error_response_der(STATUS_UNAUTHORIZED)

            return self._answer_locked(target)

    def _marker(self, record: Optional[Dict[str, Any]]) -> str:
        if not record:
            return "good"
        return f"revoked:{record['revoked_at']}:{record.get('reason', DEFAULT_REASON)}"

    def _answer_locked(self, target: OcspTarget) -> bytes:
        serial_key = str(target.leaf.serial_number)
        record = self.revocations.get(serial_key)
        marker = self._marker(record)
        now = self._clock()

        cached = self._cache.get(serial_key)
        if cached is not None and cached.marker == marker and now < cached.next_update:
            self.stats["cache_hits"] += 1
            return cached.der

        self.stats["cache_misses"] += 1
        next_update = now + timedelta(seconds=target.ttl_seconds)
        der = self._sign(target, record, now, next_update)
        if der is None:
            # Signing failure: answer tryLater for this chain only; do not
            # cache an error response.
            self.stats["try_later"] += 1
            return error_response_der(STATUS_TRY_LATER)

        self._cache[serial_key] = _CacheEntry(
            der=der, marker=marker, this_update=now, next_update=next_update
        )
        if record:
            self.stats["served_revoked"] += 1
        else:
            self.stats["served_good"] += 1
        return der

    def _sign(
        self,
        target: OcspTarget,
        record: Optional[Dict[str, Any]],
        this_update: datetime,
        next_update: datetime,
    ) -> Optional[bytes]:
        """Build and sign the Basic OCSP Response; None on any failure."""
        try:
            fault = self._faults.get(target.chain_id)
            if fault == "sign_error":
                raise OcspSignError("injected sign_error fault")
            if target.responder_key is None:
                raise OcspSignError("responder private key is not loaded")

            if record:
                try:
                    revocation_time = datetime.fromisoformat(record["revoked_at"])
                except (KeyError, ValueError):
                    revocation_time = self._clock()
                status = ocsp.OCSPCertStatus.REVOKED
                rev_reason = reason_flag(record.get("reason", DEFAULT_REASON))
            else:
                revocation_time = None
                rev_reason = None
                status = ocsp.OCSPCertStatus.GOOD

            builder = ocsp.OCSPResponseBuilder().add_response(
                cert=target.leaf,
                issuer=target.issuer,
                algorithm=hashes.SHA1(),  # CertID inside the response is SHA-1
                cert_status=status,
                this_update=this_update,
                next_update=next_update,
                revocation_time=revocation_time,
                revocation_reason=rev_reason,
            )
            builder = builder.responder_id(
                ocsp.OCSPResponderEncoding.NAME, target.responder_cert
            )
            # Embed the responder certificate so clients (OpenSSL included) can
            # verify the signature using the chain's intermediate/root.
            builder = builder.certificates([target.responder_cert])
            response = builder.sign(target.responder_key, hashes.SHA256())
            return response.public_bytes(serialization.Encoding.DER)
        except Exception as exc:  # noqa: BLE001 - route requirement: tryLater
            logger.warning(
                "OCSP response signing failed for chain %s: %s: %s",
                target.chain_id, type(exc).__name__, exc,
            )
            return None
