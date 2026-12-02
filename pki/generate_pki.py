#!/usr/bin/env python3
"""Root-rotation drill PKI generator.

Builds a small but real two-root PKI for the local HTTPS root-rotation drill:

    Old Root CA (R1, CN=Drill Old Root CA R1)
      └─ Old Intermediate CA (I1)
           ├─ site.local leaf (current chain / 现行链)
           └─ OCSP Responder O1 (CN=Drill OCSP Responder O1, EKU=OCSPSigning)

    New Root CA (R2, CN=Drill New Root CA R2)
      └─ New Intermediate CA (I2)
           ├─ site.local leaf (candidate chain / 候选链)
           └─ OCSP Responder O2 (CN=Drill OCSP Responder O2, EKU=OCSPSigning)

Each leaf has its own OCSP responder certificate *authorized by the same
intermediate CA that issued the leaf*; the drill control plane signs one
OCSP response per chain with the matching responder key.  The two leaf
certificates carry the same site identity (same SAN set), so the
only difference between the two served chains is the trust root.  The script
also emits the three client trust bundles used by the drill groups:

    trust/old-only.pem  -> R1 only   (只信旧根)
    trust/new-only.pem  -> R2 only   (只信新根)
    trust/both.pem      -> R1 + R2   (两根都信)

Everything is generated with the `cryptography` library; no external PKI
service is required.  The output directory is described by manifest.json,
which the web target and the drill control plane read at startup.

Usage:
    python generate_pki.py --out /pki [--force]
"""

from __future__ import annotations

import argparse
import datetime as _dt
import ipaddress
import json
import pathlib
import sys
from typing import Dict, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ORG = "Root-Rotation-Drill"
SITE_NAME = "site.local"
SANS = [
    "site.local",
    "www.site.local",
    "current.site.local",
    "candidate.site.local",
    "web",
    "drill",
    "localhost",
]
IP_SANS = ["127.0.0.1"]

ROOT_SPECS = {
    "old": {
        "cn": "Drill Old Root CA R1",
        "label": "旧根 R1（现行链根）",
        "dir": "roots",
        "cert": "old-root.crt.pem",
        "key": "old-root.key.pem",
    },
    "new": {
        "cn": "Drill New Root CA R2",
        "label": "新根 R2（候选链根）",
        "dir": "roots",
        "cert": "new-root.crt.pem",
        "key": "new-root.key.pem",
    },
}

INTERMEDIATE_SPECS = {
    "old": {
        "cn": "Drill Old Intermediate CA I1",
        "label": "旧中间 CA I1",
        "dir": "intermediates",
        "cert": "old-intermediate.crt.pem",
        "key": "old-intermediate.key.pem",
        "root": "old",
    },
    "new": {
        "cn": "Drill New Intermediate CA I2",
        "label": "新中间 CA I2",
        "dir": "intermediates",
        "cert": "new-intermediate.crt.pem",
        "key": "new-intermediate.key.pem",
        "root": "new",
    },
}

CHAIN_SPECS = {
    "current": {
        "label": "现行链（旧根 R1 签名）",
        "leaf_cn": SITE_NAME,
        "dir": "leaf",
        "cert": "site-current.crt.pem",
        "key": "site-current.key.pem",
        "chain": "chains/current-chain.pem",
        "fullchain": "chains/current-fullchain.pem",
        "intermediate": "old",
        "root": "old",
    },
    "candidate": {
        "label": "候选链（新根 R2 签名）",
        "leaf_cn": SITE_NAME,
        "dir": "leaf",
        "cert": "site-candidate.crt.pem",
        "key": "site-candidate.key.pem",
        "chain": "chains/candidate-chain.pem",
        "fullchain": "chains/candidate-fullchain.pem",
        "intermediate": "new",
        "root": "new",
    },
}

# One OCSP signing certificate per intermediate CA.  Each responder cert is
# issued by the intermediate that also issued the chain's leaf, carries the
# id-kp-OCSPSigning EKU and digitalSignature key usage, and is used by the
# drill control plane to sign that chain's OCSP responses.
OCSP_SPECS = {
    "old": {
        "cn": "Drill OCSP Responder O1 (Old Chain)",
        "label": "旧链 OCSP 应答证书 O1（由旧中间 I1 授权）",
        "dir": "ocsp",
        "cert": "ocsp-old.crt.pem",
        "key": "ocsp-old.key.pem",
        "chain_bundle": "ocsp/ocsp-old-chain.pem",
        "intermediate": "old",
        "chain_id": "current",
    },
    "new": {
        "cn": "Drill OCSP Responder O2 (New Chain)",
        "label": "新链 OCSP 应答证书 O2（由新中间 I2 授权）",
        "dir": "ocsp",
        "cert": "ocsp-new.crt.pem",
        "key": "ocsp-new.key.pem",
        "chain_bundle": "ocsp/ocsp-new-chain.pem",
        "intermediate": "new",
        "chain_id": "candidate",
    },
}

TRUST_BUNDLES = {
    "old-only": ["old"],
    "new-only": ["new"],
    "both": ["old", "new"],
}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
        ]
    )


def _new_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _write_key(path: pathlib.Path, key: rsa.RSAPrivateKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def _write_cert(path: pathlib.Path, cert: x509.Certificate) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def _cert_meta(cert: x509.Certificate, rel_path: str) -> Dict[str, str]:
    return {
        "file": rel_path,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": str(cert.serial_number),
        "sha256_fingerprint": _fingerprint(cert),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
    }


def _san_extension() -> x509.SubjectAlternativeName:
    names = [x509.DNSName(n) for n in SANS]
    names.extend(x509.IPAddress(ipaddress.IPv4Address(ip)) for ip in IP_SANS)
    return x509.SubjectAlternativeName(names)


# --------------------------------------------------------------------------- #
# certificate builders
# --------------------------------------------------------------------------- #
def build_root(spec: dict) -> Tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = _new_rsa_key()
    subject = issuer = _name(spec["cn"])
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(hours=2))
        .not_valid_after(now + _dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    return cert, key


def build_intermediate(
    spec: dict, root_cert: x509.Certificate, root_key: rsa.RSAPrivateKey
) -> Tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = _new_rsa_key()
    subject = _name(spec["cn"])
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(hours=2))
        .not_valid_after(now + _dt.timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
        .sign(root_key, hashes.SHA256())
    )
    return cert, key


def build_leaf(
    spec: dict,
    intermediate_cert: x509.Certificate,
    intermediate_key: rsa.RSAPrivateKey,
) -> Tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = _new_rsa_key()
    subject = _name(spec["leaf_cn"])
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(intermediate_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(hours=2))
        .not_valid_after(now + _dt.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(_san_extension(), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                intermediate_key.public_key()
            ),
            critical=False,
        )
        .sign(intermediate_key, hashes.SHA256())
    )
    return cert, key


def build_ocsp_responder(
    spec: dict,
    intermediate_cert: x509.Certificate,
    intermediate_key: rsa.RSAPrivateKey,
) -> Tuple[x509.Certificate, rsa.RSAPrivateKey]:
    """Mint an OCSP responder signing certificate authorized by an intermediate.

    RFC 6960 §4.2.2.2 requires the responder certificate to carry the
    id-kp-OCSPSigning extended key usage; ``digitalSignature`` is the only
    key usage needed to sign OCSP responses.  It is a non-CA certificate
    issued directly by the chain's intermediate CA.
    """
    key = _new_rsa_key()
    subject = _name(spec["cn"])
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(intermediate_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(hours=2))
        .not_valid_after(now + _dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                intermediate_key.public_key()
            ),
            critical=False,
        )
        .sign(intermediate_key, hashes.SHA256())
    )
    return cert, key


# --------------------------------------------------------------------------- #
# orchestration
# --------------------------------------------------------------------------- #
def generate(out_dir: str | pathlib.Path) -> dict:
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    manifest: Dict[str, object] = {
        "generated_at": _now().isoformat(),
        "organization": ORG,
        "site": {"primary_name": SITE_NAME, "san_dns": SANS, "san_ip": IP_SANS},
        "roots": {},
        "intermediates": {},
        "chains": {},
        "ocsp_responders": {},
        "trust_bundles": {},
    }

    root_certs: Dict[str, x509.Certificate] = {}
    root_pem: Dict[str, bytes] = {}

    # 1) roots
    for root_id, spec in ROOT_SPECS.items():
        cert, key = build_root(spec)
        cert_rel = f"{spec['dir']}/{spec['cert']}"
        key_rel = f"{spec['dir']}/{spec['key']}"
        _write_cert(out / cert_rel, cert)
        _write_key(out / key_rel, key)
        root_certs[root_id] = cert
        root_pem[root_id] = cert.public_bytes(serialization.Encoding.PEM)
        meta = _cert_meta(cert, cert_rel)
        meta.update({"id": root_id, "label": spec["label"], "key_file": key_rel})
        manifest["roots"][root_id] = meta  # type: ignore[index]
        print(f"[pki] root {root_id:4s} -> {cert_rel}  ({meta['sha256_fingerprint'][:23]}...)")

    intermediate_certs: Dict[str, x509.Certificate] = {}
    intermediate_pem: Dict[str, bytes] = {}

    # 2) intermediates
    for inter_id, spec in INTERMEDIATE_SPECS.items():
        root_id = spec["root"]
        root_spec = ROOT_SPECS[root_id]
        root_key_path = out / root_spec["dir"] / root_spec["key"]
        root_key = serialization.load_pem_private_key(root_key_path.read_bytes(), password=None)
        cert, key = build_intermediate(spec, root_certs[root_id], root_key)
        cert_rel = f"{spec['dir']}/{spec['cert']}"
        key_rel = f"{spec['dir']}/{spec['key']}"
        _write_cert(out / cert_rel, cert)
        _write_key(out / key_rel, key)
        intermediate_certs[inter_id] = cert
        intermediate_pem[inter_id] = cert.public_bytes(serialization.Encoding.PEM)
        meta = _cert_meta(cert, cert_rel)
        meta.update({"id": inter_id, "label": spec["label"], "root_id": root_id, "key_file": key_rel})
        manifest["intermediates"][inter_id] = meta  # type: ignore[index]
        print(f"[pki] intermediate {inter_id:4s} -> {cert_rel}")

    # 3) leaves + chains
    for chain_id, spec in CHAIN_SPECS.items():
        inter_id = spec["intermediate"]
        inter_spec = INTERMEDIATE_SPECS[inter_id]
        inter_key_path = out / inter_spec["dir"] / inter_spec["key"]
        inter_key = serialization.load_pem_private_key(
            inter_key_path.read_bytes(), password=None
        )
        leaf_cert, leaf_key = build_leaf(spec, intermediate_certs[inter_id], inter_key)
        leaf_rel = f"{spec['dir']}/{spec['cert']}"
        leaf_key_rel = f"{spec['dir']}/{spec['key']}"
        _write_cert(out / leaf_rel, leaf_cert)
        _write_key(out / leaf_key_rel, leaf_key)

        leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
        chain_pem = leaf_pem + intermediate_pem[inter_id]
        fullchain_pem = chain_pem + root_pem[spec["root"]]
        (out / spec["chain"]).parent.mkdir(parents=True, exist_ok=True)
        (out / spec["chain"]).write_bytes(chain_pem)
        (out / spec["fullchain"]).write_bytes(fullchain_pem)

        meta = _cert_meta(leaf_cert, leaf_rel)
        meta.update(
            {
                "id": chain_id,
                "label": spec["label"],
                "key_file": leaf_key_rel,
                "chain_file": spec["chain"],
                "fullchain_file": spec["fullchain"],
                "intermediate_id": inter_id,
                "root_id": spec["root"],
                "chain_order": ["leaf", f"intermediate:{inter_id}"],
            }
        )
        manifest["chains"][chain_id] = meta  # type: ignore[index]
        print(f"[pki] chain {chain_id:9s} -> {spec['chain']}  leaf issuer={leaf_cert.issuer.rfc4514_string()}")

    # 3b) per-intermediate OCSP responder certificates (each authorized by
    #     the same intermediate that issues its chain's leaf)
    ocsp_responders: Dict[str, x509.Certificate] = {}
    for ocsp_id, spec in OCSP_SPECS.items():
        inter_id = spec["intermediate"]
        inter_spec = INTERMEDIATE_SPECS[inter_id]
        inter_key_path = out / inter_spec["dir"] / inter_spec["key"]
        inter_key = serialization.load_pem_private_key(
            inter_key_path.read_bytes(), password=None
        )
        ocsp_cert, ocsp_key = build_ocsp_responder(
            spec, intermediate_certs[inter_id], inter_key
        )
        cert_rel = f"{spec['dir']}/{spec['cert']}"
        key_rel = f"{spec['dir']}/{spec['key']}"
        _write_cert(out / cert_rel, ocsp_cert)
        _write_key(out / key_rel, ocsp_key)
        ocsp_responders[ocsp_id] = ocsp_cert

        # Convenience bundle for OpenSSL verification (-verify_other):
        # responder cert followed by its issuing intermediate.
        bundle_path = out / spec["chain_bundle"]
        bundle_path.parent.mkdir(parents=True, exist_ok=True)
        bundle_path.write_bytes(
            ocsp_cert.public_bytes(serialization.Encoding.PEM)
            + intermediate_pem[inter_id]
        )

        meta = _cert_meta(ocsp_cert, cert_rel)
        meta.update(
            {
                "id": ocsp_id,
                "label": spec["label"],
                "key_file": key_rel,
                "chain_bundle_file": spec["chain_bundle"],
                "intermediate_id": inter_id,
                "chain_id": spec["chain_id"],
                "eku": ["1.3.6.1.5.5.7.3.9"],  # id-kp-OCSPSigning
            }
        )
        manifest["ocsp_responders"][ocsp_id] = meta  # type: ignore[index]
        print(
            f"[pki] ocsp responder {ocsp_id:4s} -> {cert_rel}  "
            f"issuer={ocsp_cert.issuer.rfc4514_string()}"
        )

    # 4) client trust bundles
    trust_dir = out / "trust"
    trust_dir.mkdir(parents=True, exist_ok=True)
    for bundle_id, root_ids in TRUST_BUNDLES.items():
        bundle_path = trust_dir / f"{bundle_id}.pem"
        bundle_path.write_bytes(b"".join(root_pem[r] for r in root_ids))
        manifest["trust_bundles"][bundle_id] = f"trust/{bundle_id}.pem"  # type: ignore[index]
        print(f"[pki] trust bundle {bundle_id:8s} -> trust/{bundle_id}.pem (roots={','.join(root_ids)})")

    (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    print(f"[pki] manifest -> {out / 'manifest.json'}")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the root-rotation drill PKI")
    parser.add_argument("--out", default="pki/out", help="output directory (default: pki/out)")
    parser.add_argument("--force", action="store_true", help="accepted for compatibility; generation is idempotent")
    args = parser.parse_args(argv)
    try:
        generate(args.out)
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"[pki] ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
