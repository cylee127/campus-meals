"""Identify the peer of the two deliberately held PC TLS sockets; read only."""

import ipaddress
import json
from typing import Any

r = globals()["REQUEST"]
try:
    guard: dict[str, Any] = {"__name__": "s1_guard"}
    exec(compile(r["guard_source"], "reviewed-s1-guard", "exec"), guard)
    guard["identity"](r)
    assert r["action"] == "access" and r["role"] in guard["EDGES"]
    text = guard["run"](
        ["ss", "-4Htn", "state", "established", "(", "sport", "=", ":443", ")"]
    ).decode()
    peers = []
    for line in text.splitlines():
        peer = line.split()[-1].rsplit(":", 1)[0]
        assert ipaddress.IPv4Address(peer).is_private
        peers.append(peer)
    assert len(peers) == 1
    print(
        json.dumps(
            {
                "status": "PASS",
                "role": r["role"],
                "action": r["action"],
                "observed_tls_peer": peers[0],
                "connections": 1,
                "read_only": True,
            }
        )
    )
except Exception as error:
    print(
        json.dumps(
            {
                "status": "STOPPED",
                "role": r["role"],
                "action": r["action"],
                "error_type": type(error).__name__,
                "details_withheld": True,
            }
        )
    )
    raise SystemExit(2) from None
