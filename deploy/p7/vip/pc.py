"""Git Bash PC entry. Default review does not start SSH or issue HTTP requests."""

import argparse
import json
import re
import time
from pathlib import Path
from typing import Any

from deploy.p7.vip import coordination, stage
from deploy.p7.vip.lifecycle import validate as validate_install
from deploy.p7.vip.remote import VipSSH
from deploy.p7.vip.verification import Verifier
from deploy.remote.core import Gateway, RemoteError, RemoteUncertain, atomic_json
from deploy.remote.transport import SshTransport


def validate(job: dict[str, Any], now: float) -> None:
    if set(job) != {
        "format",
        "action",
        "role",
        "run_id",
        "execution_id",
        "bundle_sha256",
        "payload",
        "verification",
        "review",
    }:
        raise RemoteError("Use the exact VIP job.")
    if (
        type(job["format"]) is not int
        or job["format"] != 1
        or job["action"] not in ("stage", "inspect", "install", "rollback")
        or job["role"] not in ("edge-app-01", "edge-app-02")
    ):
        raise RemoteError("Invalid VIP job target or action.")
    if (
        not isinstance(job["run_id"], str)
        or not re.fullmatch(r"vip-[a-z0-9-]{8,55}", job["run_id"])
        or not isinstance(job["execution_id"], str)
        or not re.fullmatch(r"vip-[a-z0-9-]{8,55}", job["execution_id"])
        or not isinstance(job["bundle_sha256"], str)
        or not re.fullmatch(r"[a-f0-9]{64}", job["bundle_sha256"])
        or not isinstance(job["payload"], dict)
        or not isinstance(job["verification"], dict)
    ):
        raise RemoteError("Invalid VIP job binding.")
    review = job["review"]
    if (
        set(review)
        != {"operator_reviewed", "payload_sha256", "reviewed_epoch", "expires_epoch"}
        or review["operator_reviewed"] is not True
        or review["payload_sha256"]
        != stage.digest({k: v for k, v in job.items() if k != "review"})
        or not review["reviewed_epoch"]
        <= now
        < review["expires_epoch"]
        <= review["reviewed_epoch"] + 3600
    ):
        raise RemoteError("VIP job review expired or changed.")


def execute(
    job: dict[str, Any],
    gateway: Gateway,
    transport: VipSSH,
    ca: Path | None,
    archive: bytes | None,
) -> dict[str, Any]:
    validate(job, time.time())
    if gateway.run_id != job["execution_id"]:
        raise RemoteError("The ops lock must use the reviewed execution attempt.")
    role, action = job["role"], job["action"]
    if action == "inspect":
        return transport.invoke(role, action, job["run_id"], job["bundle_sha256"], {})
    if action == "stage":
        if (
            archive is None
            or job["payload"].get("role") != role
            or job["payload"].get("bundle_sha256") != job["bundle_sha256"]
        ):
            raise RemoteError("Staging inputs differ from the reviewed job.")
        stage.validate(job["payload"], time.time())
        stage.unpack(archive, job["payload"]["archive_sha256"], job["bundle_sha256"])
        gateway.ensure_identity(role)
        with gateway.exclusive("ingress"):
            return transport.upload(job["payload"], archive, gateway)
    if ca is None:
        raise RemoteError("A pinned verification CA is required.")
    if action == "install":
        validate_install(job["payload"], time.time())
    transport.connection.verify_settings()
    connection = json.loads(
        (transport.connection.config.parent / "connection-manifest.json").read_bytes()
    )
    if job["verification"].get("address") != connection["bastion_host"]:
        raise RemoteError("HTTPS must use the same reviewed project Source NAT.")
    verifier = Verifier(gateway, job["verification"], ca)
    # Missing/expired synthetic scope fails before installing or changing Nginx.
    if action == "install":
        verifier.preflight(role)
    # Recovery must not require the broken ingress to pass before restoring it.
    # Post-rollback TLS/business checks still hold ops on any failure. A fresh
    # execution_id gives that trial its own journal; run_id keeps the original
    # installation journal and rollback inspection binding.
    return coordination.operate(
        gateway,
        role,
        action,
        lambda: transport.invoke(
            role, action, job["run_id"], job["bundle_sha256"], job["payload"], gateway
        ),
        verifier,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--job", required=True, type=Path)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--ssh-config", type=Path)
    parser.add_argument("--journal", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--ca", type=Path)
    args = parser.parse_args()
    job = json.loads(args.job.read_bytes())
    validate(job, time.time())
    if not args.execute:
        print(
            json.dumps(
                {
                    "status": "REVIEW_ONLY",
                    "role": job["role"],
                    "action": job["action"],
                    "ssh_calls": 0,
                    "http_calls": 0,
                    "mutations": 0,
                }
            )
        )
        return
    if any(v is None for v in (args.inventory, args.ssh_config, args.journal)):
        raise RemoteError(
            "Execution requires pinned connection settings and a fresh local journal."
        )
    if args.journal.exists():
        raise RemoteError("Preserve previous run journals.")
    inventory = json.loads(args.inventory.read_bytes())
    connection = SshTransport(
        args.ssh_config, inventory=inventory, enabled=True, timeout=600
    )
    gateway = Gateway(
        inventory, connection, args.journal / "ops.json", job["execution_id"]
    )
    transport = VipSSH(connection, args.journal / "ssh", enabled=True)
    result = execute(
        job,
        gateway,
        transport,
        args.ca,
        None if args.archive is None else args.archive.read_bytes(),
    )
    atomic_json(args.journal / "result.json", result)
    print(json.dumps({"status": "PASS", "action": job["action"], "role": job["role"]}))


if __name__ == "__main__":
    try:
        main()
    except RemoteUncertain:
        print('{"status":"UNCERTAIN","action":"preserve-holds-and-inspect"}')
        raise SystemExit(3) from None
    except (Exception, KeyboardInterrupt):
        print('{"status":"BLOCKED","details_withheld":true}')
        raise SystemExit(2) from None
