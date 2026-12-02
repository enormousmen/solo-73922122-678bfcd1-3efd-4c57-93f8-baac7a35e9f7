"""Tests for the PKI generator and the real chain/trust math."""

from __future__ import annotations

import socket
import ssl
import threading

import pytest
from cryptography import x509

import generate_pki as gen


def test_generate_layout_and_manifest(tmp_path):
    manifest = gen.generate(tmp_path)
    assert (tmp_path / "manifest.json").is_file()
    for rel in [
        "roots/old-root.crt.pem",
        "roots/old-root.key.pem",
        "roots/new-root.crt.pem",
        "roots/new-root.key.pem",
        "intermediates/old-intermediate.crt.pem",
        "intermediates/new-intermediate.crt.pem",
        "leaf/site-current.crt.pem",
        "leaf/site-candidate.crt.pem",
        "chains/current-chain.pem",
        "chains/candidate-chain.pem",
        "trust/old-only.pem",
        "trust/new-only.pem",
        "trust/both.pem",
    ]:
        assert (tmp_path / rel).is_file(), rel

    # Roots are self-signed CAs.
    for rid in ("old", "new"):
        entry = manifest["roots"][rid]
        cert = x509.load_pem_x509_certificate((tmp_path / entry["file"]).read_bytes())
        assert cert.subject == cert.issuer
        assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True

    # Chain files are leaf-first and contain exactly leaf + intermediate.
    cur_chain = (tmp_path / manifest["chains"]["current"]["chain_file"]).read_bytes()
    blocks = [b for b in cur_chain.split(b"-----END CERTIFICATE-----") if b"BEGIN CERTIFICATE" in b]
    assert len(blocks) == 2
    leaf = x509.load_pem_x509_certificate((tmp_path / manifest["chains"]["current"]["file"]).read_bytes())
    assert "site.local" in leaf.subject.rfc4514_string()
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "site.local" in san.get_values_for_type(x509.DNSName)
    assert "web" in san.get_values_for_type(x509.DNSName)


class _TlsOnceServer(threading.Thread):
    """Minimal looping TLS HTTP server presenting one chain."""

    def __init__(self, cert_chain: str, key_file: str):
        super().__init__(daemon=True)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert_chain, key_file)
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        self._stop = threading.Event()

    def run(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            tls = self.ctx.wrap_socket(conn, server_side=True)
            try:
                tls.recv(4096)
            except OSError:
                pass
            body = b'{"status":"ok"}'
            tls.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            tls.close()
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self):
        self._stop.set()
        self.srv.close()


def _client_handshake(port: int, ca_file: str, server_name: str = "site.local"):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=ca_file)
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        tls = ctx.wrap_socket(raw, server_hostname=server_name)
        cert = tls.getpeercert()
        issuer_cn = None
        for rdn in cert.get("issuer", ()):
            for attr in rdn:
                if attr[0] == "commonName":
                    issuer_cn = attr[1]
        tls.close()
        return issuer_cn
    finally:
        raw.close()


def test_real_handshake_matrix(tmp_path):
    gen.generate(tmp_path)
    cur = _TlsOnceServer(str(tmp_path / "chains/current-chain.pem"), str(tmp_path / "leaf/site-current.key.pem"))
    cand = _TlsOnceServer(str(tmp_path / "chains/candidate-chain.pem"), str(tmp_path / "leaf/site-candidate.key.pem"))
    cur.start(); cand.start()
    try:
        assert _client_handshake(cur.port, str(tmp_path / "trust/old-only.pem")) == "Drill Old Intermediate CA I1"
        assert _client_handshake(cand.port, str(tmp_path / "trust/new-only.pem")) == "Drill New Intermediate CA I2"
        assert _client_handshake(cur.port, str(tmp_path / "trust/both.pem")) == "Drill Old Intermediate CA I1"
        assert _client_handshake(cand.port, str(tmp_path / "trust/both.pem")) == "Drill New Intermediate CA I2"

        with pytest.raises(ssl.SSLCertVerificationError) as ei:
            _client_handshake(cur.port, str(tmp_path / "trust/new-only.pem"))
        assert ei.value.verify_code == 20  # unable to get local issuer certificate

        with pytest.raises(ssl.SSLCertVerificationError):
            _client_handshake(cand.port, str(tmp_path / "trust/old-only.pem"))

        # Hostname verification is enforced via the SAN.
        with pytest.raises(ssl.SSLCertVerificationError):
            _client_handshake(cur.port, str(tmp_path / "trust/both.pem"), server_name="evil.example")
    finally:
        cur.stop(); cand.stop()
