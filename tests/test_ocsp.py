"""Tests for the OCSP responder added to the root-rotation drill.

Covers:
* PKI generator mints one EKU=OCSPSigning responder certificate per intermediate;
* SHA-1 CertID matching against the two leaves (issuer hashes + serial) and
  per-chain signing with the intermediate-authorized responder certs;
* protocol error statuses (malformedRequest for non-SHA-1/garbage,
  unauthorized for unknown certificates);
* exact DER cache reuse while state is unchanged and nextUpdate is fresh,
  and re-signing after expiry (fake clock, deterministic);
* operator revocation: first-time timestamp wins on repeat, persisted to disk
  and visible through a freshly constructed service (control-plane restart);
* signing failure -> tryLater for the affected chain only (fault injection and
  missing key file), the other chain keeps answering;
* HTTP routes on the FastAPI app via TestClient, including the revoke API and
  the fault/reset controls.
"""

from __future__ import annotations

import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi.testclient import TestClient

import generate_pki as gen
from drill import main as drill_main
from drill.audit import AuditLog
from drill.ocsp import OcspService
from drill.pkiman import PkiManifest

UTC = dt.timezone.utc


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _load_cert(path):
    return x509.load_pem_x509_certificate(path.read_bytes())


def _request_der(pki: PkiManifest, chain: str, algorithm=hashes.SHA1()) -> bytes:
    entry = pki.chain_entry(chain)
    leaf = _load_cert(pki.pki_dir / entry["file"])
    inter_meta = pki.manifest["intermediates"][entry["intermediate_id"]]
    issuer = _load_cert(pki.pki_dir / inter_meta["file"])
    return (
        ocsp.OCSPRequestBuilder()
        .add_certificate(leaf, issuer, algorithm)
        .build()
        .public_bytes(serialization.Encoding.DER)
    )


def _parse(der: bytes) -> ocsp.OCSPResponse:
    return ocsp.load_der_ocsp_response(der)


def _verify_signature(resp: ocsp.OCSPResponse) -> x509.Certificate:
    certs = list(resp.certificates)
    assert len(certs) == 1, "successful response must embed exactly the responder cert"
    certs[0].public_key().verify(
        resp.signature,
        resp.tbs_response_bytes,
        padding.PKCS1v15(),
        resp.signature_hash_algorithm,
    )
    return certs[0]


def _stranger_request() -> bytes:
    """A request for a self-signed certificate unknown to the responder."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "unknown.example")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0xDEADBEEF)
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return (
        ocsp.OCSPRequestBuilder()
        .add_certificate(cert, cert, hashes.SHA1())
        .build()
        .public_bytes(serialization.Encoding.DER)
    )


@pytest.fixture()
def pki_dir(tmp_path):
    d = tmp_path / "pki"
    gen.generate(d)
    return d


@pytest.fixture()
def pki(pki_dir):
    return PkiManifest(pki_dir)


@pytest.fixture()
def service(pki, tmp_path):
    return OcspService(pki, tmp_path / "state", ttl_seconds=300.0)


# --------------------------------------------------------------------------- #
# PKI generator
# --------------------------------------------------------------------------- #
def test_generator_mints_ocsp_responders_authorized_by_each_intermediate(pki_dir, pki):
    expected_cn = {
        "old": "Drill OCSP Responder O1 (Old Chain)",
        "new": "Drill OCSP Responder O2 (New Chain)",
    }
    expected_chain = {"old": "current", "new": "candidate"}
    for inter_id in ("old", "new"):
        meta = pki.manifest["ocsp_responders"][inter_id]
        assert meta["chain_id"] == expected_chain[inter_id]
        cert_path = pki_dir / meta["file"]
        key_path = pki_dir / meta["key_file"]
        bundle_path = pki_dir / meta["chain_bundle_file"]
        assert cert_path.is_file() and key_path.is_file() and bundle_path.is_file()

        responder = _load_cert(cert_path)
        intermediate = _load_cert(pki_dir / pki.manifest["intermediates"][inter_id]["file"])
        root = _load_cert(
            pki_dir / pki.manifest["roots"][pki.manifest["intermediates"][inter_id]["root_id"]]["file"]
        )

        # The responder cert is issued directly by the chain's intermediate...
        responder.verify_directly_issued_by(intermediate)
        # ...and the intermediate chains to its root.
        intermediate.verify_directly_issued_by(root)

        eku = responder.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        assert ExtendedKeyUsageOID.OCSP_SIGNING in eku
        ku = responder.extensions.get_extension_for_class(x509.KeyUsage).value
        assert ku.digital_signature is True
        assert ku.key_cert_sign is False
        assert responder.subject.rfc4514_string().endswith(f"CN={expected_cn[inter_id]}")
        assert responder.issuer == intermediate.subject

        bundle_certs = x509.load_pem_x509_certificates(bundle_path.read_bytes())
        assert len(bundle_certs) == 2
        assert bundle_certs[0].serial_number == responder.serial_number
        assert bundle_certs[1].serial_number == intermediate.serial_number


# --------------------------------------------------------------------------- #
# protocol: matching + signing
# --------------------------------------------------------------------------- #
def test_good_response_per_chain_sha1_certid_and_per_intermediate_signer(service, pki):
    expectations = {
        "current": ("O1", "Drill Old Intermediate CA I1"),
        "candidate": ("O2", "Drill New Intermediate CA I2"),
    }
    for chain, (resp_cn_part, issuer_cn) in expectations.items():
        req_der = _request_der(pki, chain)
        req = ocsp.load_der_ocsp_request(req_der)
        assert service._is_sha1(req.hash_algorithm)

        resp = _parse(service.handle_request(req_der))
        assert resp.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
        assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD
        assert resp.hash_algorithm.name == "sha1"

        entry = pki.chain_entry(chain)
        leaf = _load_cert(pki.pki_dir / entry["file"])
        assert resp.serial_number == leaf.serial_number
        assert resp.issuer_name_hash == req.issuer_name_hash
        assert resp.issuer_key_hash == req.issuer_key_hash
        assert resp.next_update_utc > resp.this_update_utc
        assert abs((resp.next_update_utc - resp.this_update_utc).total_seconds() - 300) < 2

        embedded = _verify_signature(resp)
        target = service.targets[chain]
        assert embedded.serial_number == target.responder_cert.serial_number
        assert resp.responder_name == target.responder_cert.subject
        assert resp_cn_part in resp.responder_name.rfc4514_string()
        assert issuer_cn in target.issuer.subject.rfc4514_string()

    # The two chains use distinct responder certificates/keys.
    assert (
        service.targets["current"].responder_cert.serial_number
        != service.targets["candidate"].responder_cert.serial_number
    )


def test_non_sha1_certid_and_garbage_return_malformed(service, pki):
    sha256_req = _request_der(pki, "current", hashes.SHA256())
    resp = _parse(service.handle_request(sha256_req))
    assert resp.response_status == ocsp.OCSPResponseStatus.MALFORMED_REQUEST

    garbage = _parse(service.handle_request(b"this is not an OCSP request"))
    assert garbage.response_status == ocsp.OCSPResponseStatus.MALFORMED_REQUEST

    # Error DER pinning: status-only OCSPResponse SEQUENCE { ENUMERATED n }.
    assert service.handle_request(sha256_req) == bytes.fromhex("30030a0101")


def test_unknown_cert_returns_unauthorized(service):
    resp = _parse(service.handle_request(_stranger_request()))
    assert resp.response_status == ocsp.OCSPResponseStatus.UNAUTHORIZED
    assert service.handle_request(_stranger_request()) == bytes.fromhex("30030a0106")


def test_same_issuer_but_different_serial_is_unauthorized(pki, pki_dir, tmp_path):
    """CertID matching needs the serial too: a fresh leaf signed by I1 (same
    issuer name/key hashes as the current leaf) is not one of the two known
    drill leaves and must get unauthorized."""
    inter_meta = pki.manifest["intermediates"]["old"]
    i1_cert = _load_cert(pki_dir / inter_meta["file"])
    i1_key = serialization.load_pem_private_key(
        (pki_dir / inter_meta["key_file"]).read_bytes(), password=None
    )
    rogue_cert, _rogue_key = gen.build_leaf(gen.CHAIN_SPECS["current"], i1_cert, i1_key)
    assert rogue_cert.issuer == i1_cert.subject
    assert rogue_cert.serial_number != service_target_serial(pki, "current")

    rogue_req = (
        ocsp.OCSPRequestBuilder()
        .add_certificate(rogue_cert, i1_cert, hashes.SHA1())
        .build()
        .public_bytes(serialization.Encoding.DER)
    )
    svc = OcspService(pki, tmp_path / "state-rogue")
    resp = _parse(svc.handle_request(rogue_req))
    assert resp.response_status == ocsp.OCSPResponseStatus.UNAUTHORIZED


def service_target_serial(pki: PkiManifest, chain: str) -> int:
    return _load_cert(pki.pki_dir / pki.chain_entry(chain)["file"]).serial_number


# --------------------------------------------------------------------------- #
# cache + expiry
# --------------------------------------------------------------------------- #
def test_cache_reuses_exact_der_and_resigns_after_expiry(pki, tmp_path):
    t0 = dt.datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    now = [t0]
    svc = OcspService(pki, tmp_path / "state-cache", ttl_seconds=2.0, clock=lambda: now[0])
    req = _request_der(pki, "current")

    d1 = svc.handle_request(req)
    d2 = svc.handle_request(req)
    assert d1 == d2  # exact original DER reused
    assert svc.stats["cache_hits"] == 1
    assert svc.stats["cache_misses"] == 1

    # Still inside nextUpdate -> still the same bytes.
    now[0] = t0 + dt.timedelta(seconds=1)
    assert svc.handle_request(req) == d1
    assert svc.stats["cache_hits"] == 2

    # Past nextUpdate -> re-sign with fresh thisUpdate/nextUpdate.
    old_resp = _parse(d1)
    now[0] = t0 + dt.timedelta(seconds=2, microseconds=100000)
    d3 = svc.handle_request(req)
    assert d3 != d1
    new_resp = _parse(d3)
    assert new_resp.this_update_utc > old_resp.this_update_utc
    assert new_resp.next_update_utc > old_resp.next_update_utc
    assert svc.stats["cache_misses"] == 2

    # The freshly signed DER is itself cached for the TTL window.
    assert svc.handle_request(req) == d3
    assert svc.stats["cache_hits"] == 3


def test_revocation_cache_invalidation_and_revoked_response(service, pki):
    req = _request_der(pki, "current")
    assert _parse(service.handle_request(req)).certificate_status == ocsp.OCSPCertStatus.GOOD

    target, rec, already = service.revoke(cert="current", reason="key-compromise", note="t")
    assert already is False
    assert target.chain_id == "current"
    assert rec["reason"] == "key-compromise"
    revoked_at = dt.datetime.fromisoformat(rec["revoked_at"])
    assert revoked_at.tzinfo is not None

    resp = _parse(service.handle_request(req))
    assert resp.certificate_status == ocsp.OCSPCertStatus.REVOKED
    assert resp.revocation_reason == x509.ReasonFlags.key_compromise
    # OCSP GeneralizedTime is seconds-precision.
    assert resp.revocation_time_utc.replace(microsecond=0) == revoked_at.replace(microsecond=0)
    _verify_signature(resp)

    # Revoked DER is cached and reused.
    d_rev1 = service.handle_request(req)
    d_rev2 = service.handle_request(req)
    assert d_rev1 == d_rev2

    # Repeat revocation: first timestamp (and reason) win; state unchanged so
    # the cached DER is still returned byte-for-byte.
    _t, rec2, already2 = service.revoke(cert="current", reason="unspecified")
    assert already2 is True
    assert rec2["revoked_at"] == rec["revoked_at"]
    assert rec2["reason"] == "key-compromise"
    assert service.handle_request(req) == d_rev1

    # The other chain is untouched and still good.
    cand = _parse(service.handle_request(_request_der(pki, "candidate")))
    assert cand.certificate_status == ocsp.OCSPCertStatus.GOOD


def test_revocation_survives_service_restart(pki, tmp_path):
    state = tmp_path / "state-restart"
    svc1 = OcspService(pki, state)
    _target, rec, already = svc1.revoke(serial=str(_load_cert(pki.pki_dir / pki.chain_entry("candidate")["file"]).serial_number),
                                        reason="ca-compromise")
    assert already is False
    assert (state / "ocsp-revocations.json").is_file()

    # Simulate control-plane restart: brand-new service over the same STATE_DIR.
    svc2 = OcspService(pki, state)
    req = _request_der(pki, "candidate")
    resp = _parse(svc2.handle_request(req))
    assert resp.certificate_status == ocsp.OCSPCertStatus.REVOKED
    assert resp.revocation_reason == x509.ReasonFlags.ca_compromise
    expected = dt.datetime.fromisoformat(rec["revoked_at"]).replace(microsecond=0)
    assert resp.revocation_time_utc.replace(microsecond=0) == expected

    # The current chain (not revoked) still answers good after restart.
    cur = _parse(svc2.handle_request(_request_der(pki, "current")))
    assert cur.certificate_status == ocsp.OCSPCertStatus.GOOD


# --------------------------------------------------------------------------- #
# signing failure isolation
# --------------------------------------------------------------------------- #
def test_signing_failure_returns_try_later_only_for_affected_chain(service, pki):
    cur_req = _request_der(pki, "current")
    cand_req = _request_der(pki, "candidate")

    service.set_fault("current", "sign_error")
    cur_err = _parse(service.handle_request(cur_req))
    assert cur_err.response_status == ocsp.OCSPResponseStatus.TRY_LATER
    assert service.handle_request(cur_req) == bytes.fromhex("30030a0103")

    cand_ok = _parse(service.handle_request(cand_req))
    assert cand_ok.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert cand_ok.certificate_status == ocsp.OCSPCertStatus.GOOD

    service.set_fault("current", "none")
    cur_ok = _parse(service.handle_request(cur_req))
    assert cur_ok.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert cur_ok.certificate_status == ocsp.OCSPCertStatus.GOOD


def test_missing_responder_key_yields_try_later_other_chain_ok(pki_dir, pki, tmp_path):
    # Remove the old-chain responder private key -> signing that chain fails.
    (pki_dir / pki.manifest["ocsp_responders"]["old"]["key_file"]).unlink()
    svc = OcspService(pki, tmp_path / "state-nokey")
    assert svc.targets["current"].responder_key is None

    cur = _parse(svc.handle_request(_request_der(pki, "current")))
    assert cur.response_status == ocsp.OCSPResponseStatus.TRY_LATER
    cand = _parse(svc.handle_request(_request_der(pki, "candidate")))
    assert cand.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert cand.certificate_status == ocsp.OCSPCertStatus.GOOD


# --------------------------------------------------------------------------- #
# HTTP layer (FastAPI TestClient with the real app, swapped OCSP service)
# --------------------------------------------------------------------------- #
@pytest.fixture()
def client(pki, tmp_path, monkeypatch):
    svc = OcspService(pki, tmp_path / "state-http", ttl_seconds=300.0)
    monkeypatch.setattr(drill_main, "ocsp_service", svc)
    monkeypatch.setattr(drill_main, "audit_log", AuditLog(tmp_path / "audit"))
    with TestClient(drill_main.app) as c:
        yield c, svc


def test_http_ocsp_post_and_revoke_workflow(client, pki):
    c, svc = client
    cur_req = _request_der(pki, "current")
    cand_req = _request_der(pki, "candidate")

    r = c.post("/ocsp", content=cur_req, headers={"Content-Type": "application/ocsp-request"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/ocsp-response")
    resp = _parse(r.content)
    assert resp.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD

    # The /api/ocsp alias serves the same endpoint.
    r_alias = c.post("/api/ocsp", content=cur_req, headers={"Content-Type": "application/ocsp-request"})
    assert r_alias.status_code == 200
    assert _parse(r_alias.content).response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert r_alias.content == r.content  # cache hit -> identical DER

    # Operator revocation via JSON API.
    r = c.post("/api/ocsp/revoke", json={"cert": "current", "reason": "key-compromise", "note": "http-test"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["already_revoked"] is False
    assert body["certificate"]["chain_id"] == "current"
    first_ts = body["revocation"]["revoked_at"]

    # Repeat revocation is idempotent and keeps the first timestamp.
    r = c.post("/api/ocsp/revoke", json={"cert": "current"})
    assert r.status_code == 200
    body2 = r.json()
    assert body2["already_revoked"] is True
    assert body2["revocation"]["revoked_at"] == first_ts

    # The next OCSP query is revoked; the candidate chain stays good.
    revoked = _parse(c.post("/ocsp", content=cur_req).content)
    assert revoked.certificate_status == ocsp.OCSPCertStatus.REVOKED
    candidate = _parse(c.post("/ocsp", content=cand_req).content)
    assert candidate.certificate_status == ocsp.OCSPCertStatus.GOOD

    # Selector validation.
    assert c.post("/api/ocsp/revoke", json={"cert": "ghost"}).status_code == 404
    assert c.post("/api/ocsp/revoke", json={"cert": "current", "reason": "bogus"}).status_code == 400
    assert c.post("/api/ocsp/revoke", json={}).status_code == 404

    # Read-only status / records.
    status = c.get("/api/ocsp/status").json()
    assert {t["chain_id"] for t in status["targets"]} == {"current", "candidate"}
    assert status["certid_hash"] == "sha1-only"
    records = c.get("/api/ocsp/revocations").json()
    assert records["count"] == 1 and records["revocations"][0]["revoked_at"] == first_ts

    # Unknown cert over HTTP -> OCSP unauthorized DER with HTTP 200.
    unk = c.post("/ocsp", content=_stranger_request())
    assert unk.status_code == 200
    assert _parse(unk.content).response_status == ocsp.OCSPResponseStatus.UNAUTHORIZED

    # Garbage body -> malformedRequest DER.
    mal = c.post("/ocsp", content=b"\x00\x01\x02")
    assert _parse(mal.content).response_status == ocsp.OCSPResponseStatus.MALFORMED_REQUEST

    # Fault injection -> tryLater on candidate, then clear + reset.
    r = c.post("/api/ocsp/fault", json={"chain": "candidate", "fault": "sign_error"})
    assert r.status_code == 200
    fl = _parse(c.post("/ocsp", content=cand_req).content)
    assert fl.response_status == ocsp.OCSPResponseStatus.TRY_LATER
    assert c.post("/api/ocsp/fault", json={"chain": "candidate", "fault": "none"}).status_code == 200

    r = c.post("/api/ocsp/reset")
    assert r.status_code == 200 and r.json()["revocations_cleared"] == 1
    good_after_reset = _parse(c.post("/ocsp", content=cur_req).content)
    assert good_after_reset.certificate_status == ocsp.OCSPCertStatus.GOOD

    # Audit trail recorded the operator actions.
    events = c.get("/api/audit?limit=50").json()["events"]
    names = {e["event"] for e in events}
    assert {"ocsp.revoke", "ocsp.revoke_repeat", "ocsp.fault_injected", "ocsp.fault_cleared", "ocsp.reset"} <= names
