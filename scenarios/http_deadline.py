"""HTTPS with a whole-request deadline, including slow response bodies."""

import http.client
import json
import socket
import ssl
import threading
import time
from typing import Any

MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class RequestDeadline(TimeoutError):
    """The absolute request deadline was exceeded."""


class InvalidResponse(ValueError):
    def __init__(self, status: int, completed: bool) -> None:
        super().__init__("The service returned an invalid or oversized JSON response.")
        self.status = status
        self.completed = completed


class _Deadline:
    def __init__(self, end: float) -> None:
        self.end = end
        self.lock = threading.Lock()
        self.control: socket.socket | None = None
        self.expired = False
        self.timer = threading.Timer(max(0, end - time.monotonic()), self.abort)
        self.timer.name = "meals-request-deadline"
        self.timer.daemon = True
        self.timer.start()

    def remaining(self) -> float:
        value = self.end - time.monotonic()
        if self.expired or value <= 0:
            raise RequestDeadline("Whole-request deadline exceeded.")
        return value

    @staticmethod
    def _shutdown(control: socket.socket) -> None:
        try:
            # close() alone cannot interrupt HTTPResponse's makefile reader.
            control.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def attach(self, raw: socket.socket) -> None:
        with self.lock:
            self.control = raw.dup()
            if self.expired:
                self._shutdown(self.control)
        self.remaining()

    def abort(self) -> None:
        with self.lock:
            self.expired = True
            if self.control is not None:
                self._shutdown(self.control)

    def close(self) -> None:
        self.timer.cancel()
        self.timer.join()
        if self.control is not None:
            self.control.close()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self, host: str, address: str, port: int, tls: ssl.SSLContext, guard: _Deadline
    ) -> None:
        super().__init__(host, port, timeout=guard.remaining(), context=tls)
        self.address = address
        self.tls = tls
        self.guard = guard

    def connect(self) -> None:
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock = raw
        raw.settimeout(self.guard.remaining())
        # Numeric IPv4 was resolved before sampling; no unbounded DNS in a worker.
        raw.connect((self.address, self.port))
        # Windows duplicates a connected socket's state, so attach after connect.
        # connect itself is bounded above; attach also rejects an expired guard.
        self.guard.attach(raw)
        self.guard.remaining()
        secured = self.tls.wrap_socket(
            raw, server_hostname=self.host, do_handshake_on_connect=False
        )
        self.sock = secured
        secured.settimeout(self.guard.remaining())
        secured.do_handshake()
        self.guard.remaining()


def request_json(
    host: str,
    address: str,
    port: int,
    tls: ssl.SSLContext,
    method: str,
    path: str,
    body: dict[str, Any] | None,
    headers: dict[str, str] | None,
    deadline: float,
) -> tuple[int, Any, str]:
    guard = _Deadline(deadline)
    conn: _PinnedHTTPSConnection | None = None
    try:
        conn = _PinnedHTTPSConnection(host, address, port, tls, guard)
        conn.request(
            method,
            path,
            json.dumps(body) if body is not None else None,
            {"Content-Type": "application/json", **(headers or {})},
        )
        with conn.getresponse() as response:
            payload = response.read(MAX_RESPONSE_BYTES + 1)
            guard.remaining()
            if len(payload) > MAX_RESPONSE_BYTES:
                raise InvalidResponse(response.status, False)
            if response.length not in (None, 0):
                raise http.client.IncompleteRead(payload)
            try:
                data = json.loads(payload)
            except (ValueError, UnicodeError) as error:
                raise InvalidResponse(response.status, True) from error
            guard.remaining()
            return response.status, data, response.getheader("Set-Cookie", "")
    except (OSError, http.client.HTTPException) as error:
        if guard.expired or time.monotonic() >= deadline:
            raise RequestDeadline("Whole-request deadline exceeded.") from error
        raise
    finally:
        if conn is not None:
            conn.close()
        guard.close()
