"""Offline engine test: real loopback TLS servers + the probe/gate logic."""

from __future__ import annotations

import socket
import ssl
import threading

from drill.config import Settings
from drill.pkiman import PkiManifest
from drill.probe import run_probe
import generate_pki as gen


class MiniTlsHttpServer(threading.Thread):
    def __init__(self, chain_file, key_file):
        super().__init__(daemon=True)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(chain_file, key_file)
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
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
            body = b'{"status":"ok","active_chain":"test"}'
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


def _settings(tmp_path, cur_port: int, cand_port: int) -> Settings:
    return Settings(
        pki_dir=tmp_path,
        state_dir=tmp_path / "state",
        admin_token="t",
        admin_base=f"https://127.0.0.1:{cur_port}",
        target_current_url=f"https://127.0.0.1:{cur_port}",
        target_candidate_url=f"https://127.0.0.1:{cand_port}",
        target_canonical_url=f"https://127.0.0.1:{cur_port}",
        server_name="site.local",
        handshake_timeout=5.0,
        host="127.0.0.1",
        port=8000,
    )


def _groups(roots_map):
    return [
        {"id": gid, "name": gid, "trusted_roots": roots, "registered": True}
        for gid, roots in roots_map.items()
    ]


def test_probe_matrix_and_gate(tmp_path):
    gen.generate(tmp_path)
    cur = MiniTlsHttpServer(str(tmp_path / "chains/current-chain.pem"), str(tmp_path / "leaf/site-current.key.pem"))
    cand = MiniTlsHttpServer(str(tmp_path / "chains/candidate-chain.pem"), str(tmp_path / "leaf/site-candidate.key.pem"))
    cur.start(); cand.start()
    try:
        settings = _settings(tmp_path, cur.port, cand.port)
        pki = PkiManifest(tmp_path)

        initial = _groups({"old-only": ["old"], "new-only": ["new"], "both": ["old", "new"]})
        report = run_probe(initial, ["current", "candidate"], settings, pki)

        assert report["gate"]["eligible"] is False
        assert report["summary"]["current"]["failed_groups"] == ["new-only"]
        assert report["summary"]["candidate"]["failed_groups"] == ["old-only"]
        # Successful checks include TLS + HTTP evidence.
        ok_current_both = next(r for r in report["results"] if r["chain"] == "current" and r["group_id"] == "both")
        assert ok_current_both["ok"] is True
        assert ok_current_both["tls"]["protocol"] in ("TLSv1.2", "TLSv1.3")
        assert ok_current_both["http"]["status"] == 200
        assert ok_current_both["presented"]["leaf"]["issuer"].endswith("CN=Drill Old Intermediate CA I1")
        fail_old_on_cand = next(r for r in report["results"] if r["chain"] == "candidate" and r["group_id"] == "old-only")
        assert fail_old_on_cand["ok"] is False
        assert fail_old_on_cand["error"]["code"] == 20  # X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        assert "local issuer" in fail_old_on_cand["error"]["message"]
        # The observation handshake still identifies the actually presented issuer.
        assert "New Intermediate CA I2" in fail_old_on_cand["presented"]["leaf"]["issuer"]

        # After remediating every group to dual trust, the gate goes green.
        remediated = _groups({"old-only": ["old", "new"], "new-only": ["old", "new"], "both": ["old", "new"]})
        report2 = run_probe(remediated, ["current", "candidate"], settings, pki)
        assert report2["gate"]["eligible"] is True
        assert report2["gate"]["blocking"] == []
        assert report2["summary"]["current"]["failed"] == 0
        assert report2["summary"]["candidate"]["failed"] == 0
    finally:
        cur.stop(); cand.stop()


def test_probe_empty_trust_always_fails(tmp_path):
    gen.generate(tmp_path)
    cur = MiniTlsHttpServer(str(tmp_path / "chains/current-chain.pem"), str(tmp_path / "leaf/site-current.key.pem"))
    cur.start()
    try:
        settings = _settings(tmp_path, cur.port, cur.port)
        pki = PkiManifest(tmp_path)
        report = run_probe(_groups({"nothing": []}), ["current"], settings, pki)
        assert report["results"][0]["ok"] is False
        assert report["results"][0]["error"]["kind"] in ("certificate_verification", "tls_error")
    finally:
        cur.stop()
