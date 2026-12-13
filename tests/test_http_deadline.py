"""Real loopback TLS regressions; ephemeral test keys never leave pytest's tmpdir."""

import http.client
import json
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path
from types import TracebackType

import pytest

from scenarios import http_deadline
from scenarios.http_deadline import InvalidResponse, RequestDeadline, request_json
from scenarios.load import Scheduled, Student, Target, run_schedule


@pytest.fixture(scope="module")
def tls_material(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    openssl = shutil.which("openssl")
    assert openssl is not None, "The local checks image must provide OpenSSL."
    directory = tmp_path_factory.mktemp("deadline-tls")
    cert, key = directory / "certificate.pem", directory / "ephemeral-test-key.pem"
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=campus-meals.test",
            "-addext",
            "subjectAltName=DNS:campus-meals.test",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=15,
    )
    return cert, key


class LoopbackTLS:
    """A finite local peer that can drip bytes without a socket inactivity gap."""

    def __init__(self, material: tuple[Path, Path], mode: str = "normal") -> None:
        cert, key = material
        self.client_context = ssl.create_default_context(cafile=str(cert))
        self.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_context.load_cert_chain(cert, key)
        self.server_names: list[str | None] = []
        self.server_context.set_servername_callback(self.capture_sni)
        self.mode = mode
        self.requests: list[bytes] = []
        self.stopped = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.listener.listen()
        self.listener.settimeout(0.05)
        self.thread = threading.Thread(target=self.serve, name="meals-test-tls")

    def capture_sni(
        self, sock: ssl.SSLSocket, name: str | None, context: ssl.SSLContext
    ) -> None:
        self.server_names.append(name)

    def __enter__(self) -> "LoopbackTLS":
        self.thread.start()
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.stopped.set()
        self.listener.close()
        self.thread.join(timeout=2)
        assert not self.thread.is_alive(), "The test TLS peer did not terminate."

    def target(self, timeout: float = 1.0) -> Target:
        return Target(self.port, self.client_context, "127.0.0.1", timeout)

    def serve(self) -> None:
        while not self.stopped.is_set():
            try:
                raw, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with raw:
                raw.settimeout(1)
                if self.mode == "handshake_stall":
                    self.stopped.wait(1)
                    continue
                try:
                    with self.server_context.wrap_socket(
                        raw, server_side=True
                    ) as secured:
                        self.respond(secured)
                except OSError:
                    # Deadline aborts and rejected certificates close the peer.
                    pass

    def respond(self, secured: ssl.SSLSocket) -> None:
        request = b""
        while b"\r\n\r\n" not in request and len(request) < 8192:
            chunk = secured.recv(1024)
            if not chunk:
                return
            request += chunk
        self.requests.append(request)
        if self.mode == "slow_headers":
            for byte in b"HTTP/1.1 200 OK\r\nX-Drip: " + b"a" * 100:
                secured.sendall(bytes([byte]))
                if self.stopped.wait(0.02):
                    return
            return
        if self.mode in {"slow_body", "slow_body_long"}:
            secured.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
            for _ in range(300 if self.mode == "slow_body_long" else 100):
                secured.sendall(b" ")
                if self.stopped.wait(0.02):
                    return
            return
        if self.mode == "truncated":
            secured.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}")
            return
        if self.mode == "truncated_chunk":
            secured.sendall(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{}"
            )
            return
        payload = (
            b"not-json"
            if self.mode == "invalid"
            else json.dumps(
                {"value": "x" * 1024} if self.mode == "oversized" else {"ok": True}
            ).encode()
        )
        secured.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Set-Cookie: synthetic-cookie=test-only\r\nContent-Length: "
            + str(len(payload)).encode()
            + b"\r\n\r\n"
            + payload
        )


def deadline_threads() -> list[threading.Thread]:
    return [
        thread
        for thread in threading.enumerate()
        if thread.name == "meals-request-deadline"
    ]


def test_normal_json_preserves_sni_host_and_certificate_validation(
    tls_material: tuple[Path, Path],
) -> None:
    with LoopbackTLS(tls_material) as server:
        assert server.target().request("GET", "/api/test") == (
            200,
            {"ok": True},
            "synthetic-cookie=test-only",
        )
        assert server.server_names == ["campus-meals.test"]
        assert (
            f"Host: campus-meals.test:{server.port}\r\n".encode() in server.requests[0]
        )
    assert not deadline_threads()


@pytest.mark.parametrize("failure", ["hostname", "untrusted"])
def test_certificate_failure_is_not_bypassed_by_pinned_ip(
    tls_material: tuple[Path, Path], failure: str
) -> None:
    with LoopbackTLS(tls_material) as server:
        with pytest.raises(ssl.SSLCertVerificationError):
            request_json(
                "wrong.test" if failure == "hostname" else "campus-meals.test",
                "127.0.0.1",
                server.port,
                server.client_context
                if failure == "hostname"
                else ssl.create_default_context(),
                "GET",
                "/",
                None,
                None,
                time.monotonic() + 1,
            )
        assert not server.requests
    assert not deadline_threads()


@pytest.mark.parametrize("mode", ["handshake_stall", "slow_headers", "slow_body"])
def test_absolute_deadline_interrupts_active_tls_io(
    tls_material: tuple[Path, Path], mode: str
) -> None:
    with LoopbackTLS(tls_material, mode) as server:
        before = time.monotonic()
        with pytest.raises(RequestDeadline):
            server.target(timeout=0.2).request("GET", "/")
        elapsed = time.monotonic() - before
        assert 0.15 <= elapsed < 0.7
        # The target joins its timer before returning, including timeout paths.
        assert not deadline_threads()


def test_supplied_collection_deadline_can_shorten_request_limit(
    tls_material: tuple[Path, Path],
) -> None:
    with LoopbackTLS(tls_material, "slow_body") as server:
        before = time.monotonic()
        with pytest.raises(RequestDeadline):
            server.target(timeout=2).request("GET", "/", deadline=before + 0.15)
        assert time.monotonic() - before < 0.6
    assert not deadline_threads()


@pytest.mark.parametrize("mode,completed", [("invalid", True), ("oversized", False)])
def test_invalid_and_oversized_payloads_preserve_failure_metadata(
    tls_material: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    completed: bool,
) -> None:
    monkeypatch.setattr(http_deadline, "MAX_RESPONSE_BYTES", 128)
    with LoopbackTLS(tls_material, mode) as server:
        with pytest.raises(InvalidResponse) as caught:
            server.target().request("GET", "/")
        assert caught.value.status == 200
        assert caught.value.completed is completed
    assert not deadline_threads()


@pytest.mark.parametrize("mode", ["truncated", "truncated_chunk"])
def test_partial_body_is_never_a_complete_success(
    tls_material: tuple[Path, Path], mode: str
) -> None:
    with LoopbackTLS(tls_material, mode) as server:
        with pytest.raises(http.client.IncompleteRead):
            server.target().request("GET", "/")
    assert not deadline_threads()


def test_repeated_requests_do_not_resolve_dns_or_leave_watchdogs(
    tls_material: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    with LoopbackTLS(tls_material) as server:
        target = server.target()

        def unexpected_dns(*args: object, **kwargs: object) -> None:
            pytest.fail("A sampling request performed DNS resolution.")

        monkeypatch.setattr(socket, "getaddrinfo", unexpected_dns)
        for _ in range(20):
            assert target.request("GET", "/")[1] == {"ok": True}
            assert not deadline_threads()
        assert len(server.requests) == 20


def test_expired_deadline_sends_nothing_and_leaves_no_timer(
    tls_material: tuple[Path, Path],
) -> None:
    with LoopbackTLS(tls_material) as server:
        with pytest.raises(RequestDeadline):
            server.target().request("GET", "/", deadline=time.monotonic() - 1)
        assert not server.requests
    assert not deadline_threads()


def test_real_tls_sampling_drains_and_never_starts_after_window(
    tls_material: tuple[Path, Path],
) -> None:
    with LoopbackTLS(tls_material, "slow_body") as server:
        student = Student("synthetic", "meal_session=test-only", "test-only-csrf")
        schedule = [
            Scheduled(0, 0, student, "history", 1, "test-0"),
            Scheduled(1, 0.2, student, "history", 1, "test-1"),
        ]
        written: list[dict] = []
        zero = time.monotonic() + 0.05
        rows = run_schedule(
            server.target(timeout=4),
            schedule,
            zero,
            0.1,
            written.append,
            max_workers=1,
            drain_seconds=0.5,
        )
        assert time.monotonic() - zero < 0.6
        assert rows == written
        by_index = {row["request_index"]: row for row in rows}
        assert by_index[0]["started"]
        assert not by_index[0]["completed"]
        assert by_index[0]["outcome"] == "timeout"
        assert 0 <= by_index[0]["start"] < 0.1
        assert not by_index[1]["started"]
        assert by_index[1]["reason"] == "window_closed"
        assert len(server.requests) == 1
        assert not [
            thread
            for thread in threading.enumerate()
            if thread.name.startswith(("meals-sample", "meals-request-deadline"))
        ]


def test_default_four_second_deadline_is_a_real_total_limit(
    tls_material: tuple[Path, Path],
) -> None:
    with LoopbackTLS(tls_material, "slow_body_long") as server:
        target = Target(server.port, server.client_context, "127.0.0.1")
        assert target.request_timeout == 4
        before = time.monotonic()
        with pytest.raises(RequestDeadline):
            target.request("GET", "/")
        assert 3.8 <= time.monotonic() - before < 4.7
        assert not deadline_threads()
