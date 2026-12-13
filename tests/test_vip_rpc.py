"""Read-only RPC boundary and real local TLS, with no cloud connections."""

import json
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from uuid import uuid4

import pytest

from deploy.p7.vip import rpc, stage
from deploy.p7.vip.verification import Verifier
from deploy.remote.core import RemoteError
from tests.test_remote_core import inventory_document


def envelope():
    inventory = inventory_document()
    role = "edge-app-01"
    node = inventory["hosts"][role]
    return {
        "format": 1,
        "request_id": str(uuid4()),
        "role": role,
        "action": "inspect",
        "run_id": "vip-local-fixture-01",
        "identity": {
            **{k: node[k] for k in ("vm_id", "hostname", "ip")},
            "network_id": inventory["network_id"],
        },
        "bundle_sha256": "a" * 64,
        "payload": {},
        "execute": False,
    }


def test_inspection_does_not_create_gate_or_write_journal(monkeypatch):
    packet = envelope()
    calls = []
    monkeypatch.setattr(stage, "attest_bundle", lambda *a: calls.append("attest"))
    monkeypatch.setattr(stage, "observed", lambda *a: {"identity": packet["identity"]})
    monkeypatch.setattr(rpc, "LinuxBackend", lambda run: None)
    monkeypatch.setattr(
        rpc,
        "Controller",
        lambda backend: SimpleNamespace(inspect=lambda: {"inspection": "read-only"}),
    )
    monkeypatch.setattr(
        rpc.gate,
        "exclusive",
        lambda *a: (_ for _ in ()).throw(
            AssertionError("inspect must not acquire/create locks")
        ),
    )
    assert rpc.dispatch(packet) == {
        "request_id": packet["request_id"],
        "ok": True,
        "result": {"inspection": "read-only"},
    }
    assert calls == ["attest"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("role", "db-primary"),
        ("action", "activate"),
        ("execute", True),
        ("payload", {"command": "reboot"}),
        ("run_id", "../../escape"),
        ("bundle_sha256", "a;reboot"),
        ("format", True),
        ("request_id", "not-a-uuid"),
    ],
)
def test_rpc_rejects_malformed_requests_before_guest_actions(field, value, monkeypatch):
    packet = envelope()
    packet[field] = value
    monkeypatch.setattr(
        stage,
        "attest_bundle",
        lambda *a: (_ for _ in ()).throw(AssertionError("must not reach guest")),
    )
    with pytest.raises((stage.Rejected, ValueError)):
        rpc.dispatch(packet)


@pytest.mark.parametrize("case", ("ok", "hostname", "ingress", "readiness"))
def test_actual_tls_certificate_hostname_ingress_and_readiness(
    tmp_path, monkeypatch, case
):
    key, cert = tmp_path / "key.pem", tmp_path / "ca.pem"
    hostname = "wrong.test" if case == "hostname" else "campus-meals.test"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=" + hostname,
            "-addext",
            "subjectAltName=DNS:" + hostname,
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        capture_output=True,
        check=True,
    )

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.path == "/readyz"
            assert self.headers["Host"] == "campus-meals.test"
            body = json.dumps(
                {"status": "wrong" if case == "readiness" else "ready"}
            ).encode()
            self.send_response(200)
            self.send_header(
                "X-Meals-Ingress", "edge-app-02" if case == "ingress" else "edge-app-01"
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    original = socket.create_connection

    def local(address, **kwargs):
        assert address == ("172.20.1.9", 443)
        return original(server.server_address, **kwargs)

    monkeypatch.setattr(socket, "create_connection", local)
    settings = {
        "address": "172.20.1.9",
        "ports": {"edge-app-01": 443, "edge-app-02": 8443},
        "ca_sha256": stage.sha(cert.read_bytes()),
        "settings_refs": {"edge-app-01": "a" * 64, "edge-app-02": "b" * 64},
        "version": "p4-" + "a" * 16,
        "business_authorized": True,
    }
    verifier = Verifier(SimpleNamespace(), settings, cert)
    try:
        if case == "ok":
            assert verifier.tls("edge-app-01") is True
        else:
            with pytest.raises((RemoteError, ssl.SSLCertVerificationError)):
                verifier.tls("edge-app-01")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
