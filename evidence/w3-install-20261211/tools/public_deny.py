"""Read-only HTTPS denial check; existing project CA and pinned two contacts."""

import datetime as dt
import http.client
import importlib.util
import json
import socket
from pathlib import Path

WORK = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "https_probe", WORK / "readiness/recovery_https.py"
)
assert spec and spec.loader
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def main() -> None:
    ctx = probe.context()
    inv = probe.read(WORK / "readiness/inventory-before.private.json")
    state = probe.read(probe.ROOT / "terraform/.state/campus-meals-p3.tfstate")
    checks = []
    for role, address, port in probe.targets(inv, state):
        for path in ("/ingress-healthz", "/ingress-healthz/private"):
            connection = http.client.HTTPSConnection(
                probe.HOSTNAME, port, timeout=8, context=ctx
            )
            connection.sock = ctx.wrap_socket(
                socket.create_connection((address, port), timeout=8),
                server_hostname=probe.HOSTNAME,
            )
            try:
                connection.request("GET", path, headers={"Host": probe.HOSTNAME})
                response = connection.getresponse()
                response.read(2048)
                checks.append(
                    {
                        "role": role,
                        "path": path,
                        "http_status": response.status,
                        "tls_ca_and_hostname_verified": True,
                    }
                )
            finally:
                connection.close()
    result = {
        "status": "PASS"
        if all(row["http_status"] == 404 for row in checks)
        else "STOPPED",
        "checks": checks,
        "read_only": True,
        "observed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    with (probe.OUT.parent / "public-health-denied.json").open(
        "x", encoding="utf-8"
    ) as stream:
        json.dump(result, stream, indent=2)
    print(json.dumps({"status": result["status"], "checks": len(checks)}))
    assert result["status"] == "PASS"


if __name__ == "__main__":
    main()
