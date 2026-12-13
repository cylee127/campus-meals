"""Review by default; actual SSH requires an explicit, fresh reviewed execution."""

import argparse
import copy
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from deploy.remote.cli import preview
from deploy.remote.core import (
    Gateway,
    RemoteError,
    RemoteUncertain,
    Transport,
    atomic_json,
    private_path,
    validate_inventory,
)
from deploy.remote.transport import SshTransport

OPERATIONS = ("release", "rollback", "profile", "reset")


class ReviewedETransport:
    """Recheck E authorization and frozen inputs before every remote request."""

    def __init__(
        self,
        inner: Transport,
        review: dict[str, Any],
        inventory: dict[str, Any],
        operation: str,
        payload: dict[str, Any],
        run_id: str,
        files: list[Path],
    ) -> None:
        if operation not in {"profile", "reset"}:
            raise RemoteError("This guard is for E operations only.")
        self.inner = inner
        self.review = copy.deepcopy(review)
        self.inventory = copy.deepcopy(inventory)
        self.operation = operation
        self.payload = copy.deepcopy(payload)
        self.run_id = run_id
        self.binding = digest(
            {
                "review": self.review,
                "inventory": self.inventory,
                "payload": self.payload,
                "operation": operation,
                "run_id": run_id,
            }
        )
        self.files = {
            path: hashlib.sha256(path.read_bytes()).hexdigest() for path in files
        }

    def send(self, role: str, envelope: dict[str, Any]) -> dict[str, Any]:
        try:
            if (
                digest(
                    {
                        "review": self.review,
                        "inventory": self.inventory,
                        "payload": self.payload,
                        "operation": self.operation,
                        "run_id": self.run_id,
                    }
                )
                != self.binding
            ):
                raise RemoteError("The in-memory E review changed.")
            if any(
                hashlib.sha256(path.read_bytes()).hexdigest() != value
                for path, value in self.files.items()
            ):
                raise RemoteError("A frozen E input changed.")
            validate_review(
                self.review,
                self.inventory,
                self.operation,
                self.payload,
                self.run_id,
                now=datetime.now(timezone.utc),
            )
            if (
                role not in self.inventory["hosts"]
                or envelope.get("run_id") != self.run_id
            ):
                raise RemoteError("The request differs from the reviewed E run.")
        except (RemoteError, OSError, ValueError, TypeError):
            # The controller may have already changed another node. Do not enter
            # automatic rollback/unlock with expired or changed authorization.
            raise RemoteUncertain(
                "E review no longer permits requests; reconcile the recorded state."
            ) from None
        return self.inner.send(role, envelope)


def digest(value: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=True).encode()
    ).hexdigest()


def validate_review(
    review: object,
    inventory: dict[str, Any],
    operation: str,
    payload: dict[str, Any],
    run_id: str,
    *,
    now: datetime,
) -> None:
    fields = {
        "format",
        "operation",
        "run_id",
        "inventory_sha256",
        "payload_sha256",
        "bundle_sha256",
        "expires_at",
        "reviewed_at",
        "targets",
        "operator_reviewed",
    }
    if (
        not isinstance(review, dict)
        or set(review) != fields
        or type(review["format"]) is not int
        or review["format"] != 1
    ):
        raise RemoteError("Use the exact reviewed execution document.")
    if (
        review["operation"] != operation
        or review["run_id"] != run_id
        or review["operator_reviewed"] is not True
    ):
        raise RemoteError("The operator review does not cover this execution.")
    try:
        expiry = datetime.fromisoformat(review["expires_at"])
        reviewed_at = datetime.fromisoformat(review["reviewed_at"])
    except (TypeError, ValueError):
        raise RemoteError("Use valid explicit review timestamps.") from None
    if (
        expiry.tzinfo is None
        or reviewed_at.tzinfo is None
        or now.tzinfo is None
        or not 0 < (expiry - now).total_seconds() <= 3600
        or not 0 <= (now - reviewed_at).total_seconds() <= 3600
        or not 0 < (expiry - reviewed_at).total_seconds() <= 3600
    ):
        raise RemoteError("Use a fresh review with at most one hour validity.")
    bundle = inventory.get("bundle_sha256")
    if (
        not isinstance(bundle, str)
        or len(bundle) != 64
        or review["bundle_sha256"] != bundle
    ):
        raise RemoteError("The installed helper bundle must be bound to the inventory.")
    if review["inventory_sha256"] != digest(inventory) or review[
        "payload_sha256"
    ] != digest(payload):
        raise RemoteError(
            "Reviewed inputs changed; do not reuse the approval document."
        )
    if review["targets"] != sorted(
        host["vm_id"] for host in inventory["hosts"].values()
    ):
        raise RemoteError("The exact reviewed target identities are required.")


def dispatch(
    gateway: Gateway, operation: str, output: Path, payload: dict[str, Any]
) -> dict[str, Any]:
    # Importing adapters does not instantiate a transport or open a connection.
    from deploy.p4.release_remote import execute as release
    from deploy.p8.remote_alignment import reset, transition

    if operation in {"release", "rollback"} and gateway.inventory.get("app_count") == 3:
        raise RemoteError("Two-edge release cannot run on the growth topology.")
    if operation == "release":
        return release(
            gateway, output / "release", payload, result_path=output / "result.json"
        )
    if operation == "rollback":
        return release(
            gateway,
            output / "release",
            {},
            previous=payload,
            result_path=output / "result.json",
        )
    if operation == "profile":
        if set(payload) != {"profile"}:
            raise RemoteError("Only an explicit work or benchmark profile is accepted.")
        return transition(
            gateway, output / "alignment", output / "profile.json", payload["profile"]
        )
    if operation == "reset":
        return reset(gateway, output / "alignment", output / "reset.json", payload)
    raise RemoteError("Unsupported remote operation.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--operation", required=True, choices=OPERATIONS)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--input", type=Path)
    parser.add_argument("--review", type=Path)
    parser.add_argument("--ssh-config", type=Path)
    parser.add_argument("--run-id")
    args = parser.parse_args()
    inventory = validate_inventory(
        json.loads(args.inventory.read_text(encoding="utf-8"))
    )
    output = private_path(args.output)
    project = Path(__file__).resolve().parents[2]
    if not output.is_relative_to(project / ".local") or output.exists():
        parser.error("Use a new private output directory beneath project .local.")
    if not args.execute:
        output.mkdir(parents=True, mode=0o700)
        operation = "release" if args.operation == "rollback" else args.operation
        value = preview(inventory, operation)
        value["requested_operation"] = args.operation
        atomic_json(output / "review.json", value)
        print(json.dumps({"mode": "offline-review", "ssh_calls": 0, "executed": False}))
        return
    if not all((args.input, args.review, args.ssh_config, args.run_id)):
        parser.error(
            "Execution needs reviewed inputs, connection settings and a new run ID."
        )
    payload = json.loads(args.input.read_text(encoding="utf-8"))
    reviewed = json.loads(args.review.read_text(encoding="utf-8"))
    validate_review(
        reviewed,
        inventory,
        args.operation,
        payload,
        args.run_id,
        now=datetime.now(timezone.utc),
    )
    output.mkdir(parents=True, mode=0o700)
    transport: Transport = SshTransport(
        args.ssh_config, inventory=inventory, enabled=True, timeout=600
    )
    if args.operation in {"profile", "reset"}:
        sources = [
            *sorted((project / "deploy/p8").glob("*.py")),
            *sorted((project / "deploy/remote").glob("*.py")),
        ]
        transport = ReviewedETransport(
            transport,
            reviewed,
            inventory,
            args.operation,
            payload,
            args.run_id,
            [args.inventory, args.input, args.review, args.ssh_config, *sources],
        )
    gateway = Gateway(inventory, transport, output / "transport.json", args.run_id)
    try:
        result = dispatch(gateway, args.operation, output, payload)
    except RemoteUncertain:
        print(json.dumps({"status": "uncertain", "operator_review_required": True}))
        raise SystemExit(3) from None
    except (RemoteError, ValueError, RuntimeError):
        print(json.dumps({"status": "failed", "operator_review_required": True}))
        raise SystemExit(2) from None
    if args.operation not in {"release", "rollback"}:
        atomic_json(output / "result.json", result)
    try:
        print(json.dumps({"status": result.get("status"), "operation": args.operation}))
    except OSError:
        # Dispatch and durable results are already complete. Do not repeat a release
        # just because a terminal or pipe cannot display its receipt.
        raise SystemExit(3) from None


if __name__ == "__main__":
    main()
