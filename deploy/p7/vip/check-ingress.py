#!/usr/bin/python3
"""Check local Nginx liveness without depending on shared apps or their database."""

import http.client
import json
import signal
import sys
from types import FrameType

TIMEOUT_SECONDS = 1.0
MAX_BODY_BYTES = 512
EXPECTED_BODY = {"status": "ok", "component": "nginx"}


def expired(_signum: int, _frame: FrameType | None) -> None:
    raise TimeoutError("Local ingress check deadline exceeded")


def ready() -> bool:
    if sys.platform != "linux":
        return False
    # This executable runs on Linux under Keepalived. A socket timeout alone
    # resets on each read, so a peer dripping bytes could outlive that timeout.
    previous_handler = signal.signal(signal.SIGALRM, expired)
    connection = http.client.HTTPConnection("127.0.0.1", 18081, timeout=TIMEOUT_SECONDS)
    response: http.client.HTTPResponse | None = None
    signal.setitimer(signal.ITIMER_REAL, TIMEOUT_SECONDS)
    try:
        connection.request("GET", "/ingress-healthz")
        response = connection.getresponse()
        if response.status != 200:
            return False
        body = response.read(MAX_BODY_BYTES + 1)
        return (
            len(body) <= MAX_BODY_BYTES
            and response.length in (None, 0)
            and json.loads(body) == EXPECTED_BODY
        )
    except (OSError, http.client.HTTPException, ValueError):
        return False
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
        if response is not None:
            response.close()
        connection.close()


if __name__ == "__main__":
    sys.exit(0 if ready() else 1)
