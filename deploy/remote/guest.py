"""Installed root-owned dispatcher; no arbitrary shell command or SQL endpoint."""

import hashlib
import json
import os
import secrets
import socket
import stat
import subprocess
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

# -I suppresses PYTHONPATH and cwd imports. Only the installed reviewed tree is used.
if __name__ == "__main__":
    installed_root = Path("/opt/campus-meals/remote")
    if Path(__file__).resolve().parents[2] != installed_root:
        raise SystemExit("Install the reviewed guest bundle before execution.")
    # Authenticate the import tree using only the standard library before loading
    # any project module. Never import from a writable staging directory.
    identity_file = Path("/etc/campus-meals/remote/identity.json")
    manifest_file = installed_root / "bundle-manifest.json"
    try:
        for installed_path in (identity_file, manifest_file, installed_root):
            for ancestor in (installed_path, *installed_path.parents):
                metadata = ancestor.lstat()
                if (
                    stat.S_ISLNK(metadata.st_mode)
                    or metadata.st_uid != 0
                    or metadata.st_mode & 0o022
                ):
                    raise ValueError("Untrusted installed path")
        boot_identity = json.loads(identity_file.read_text(encoding="utf-8"))
        if (
            hashlib.sha256(manifest_file.read_bytes()).hexdigest()
            != boot_identity["bundle_sha256"]
        ):
            raise ValueError("Unreviewed installed manifest")
        boot_manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        if boot_manifest["format"] != 1 or not isinstance(boot_manifest["files"], dict):
            raise ValueError("Invalid installed manifest")
        for relative, expected_hash in boot_manifest["files"].items():
            installed_source = installed_root / relative
            if not installed_source.resolve().is_relative_to(installed_root):
                raise ValueError("Invalid source path")
            for ancestor in (installed_source, *installed_source.parents):
                metadata = ancestor.lstat()
                if (
                    stat.S_ISLNK(metadata.st_mode)
                    or metadata.st_uid != 0
                    or metadata.st_mode & 0o022
                ):
                    raise ValueError("Untrusted installed source")
            if (
                hashlib.sha256(installed_source.read_bytes()).hexdigest()
                != expected_hash
            ):
                raise ValueError("Changed installed source")
        required_sources = {"deploy/remote/guest.py", "deploy/remote/core.py"}
        if not required_sources <= boot_manifest["files"].keys():
            raise ValueError("Incomplete installed manifest")
    except (OSError, ValueError, TypeError, KeyError):
        raise SystemExit(
            "Installed guest verification failed; no action was executed."
        ) from None
    sys.path.insert(0, str(installed_root))

from deploy.maintenance import helper_gate  # noqa: E402
from deploy.remote.core import (  # noqa: E402
    ACTIONS,
    RUN,
    RemoteError,
    RemoteRejected,
    RemoteUncertain,
    atomic_json,
    private_path,
    uuid_value,
)


@dataclass(frozen=True)
class GuestContext:
    role: str
    root: Path
    inventory_identity: dict[str, Any]
    run_id: str = ""
    token: str | None = None


def secure_file(path: Path) -> Path:
    path = private_path(path)
    metadata = path.stat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_mode & 0o022
    ):
        raise RemoteError(
            "Installed guest inputs must be root-owned and non-writable by others."
        )
    return path


def production_context() -> GuestContext:
    identity_path = secure_file(Path("/etc/campus-meals/remote/identity.json"))
    identity = json.loads(identity_path.read_text(encoding="utf-8"))
    if not isinstance(identity, dict) or set(identity) != {
        "role",
        "account_id",
        "zone_id",
        "network_id",
        "vm_id",
        "instance_id",
        "hostname",
        "ip",
        "bundle_sha256",
    }:
        raise RemoteError("Install the exact reviewed guest identity.")
    bundle = Path("/opt/campus-meals/remote")
    manifest_path = secure_file(bundle / "bundle-manifest.json")
    if (
        hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        != identity["bundle_sha256"]
    ):
        raise RemoteError("The installed bundle is not the reviewed bundle.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (
        not isinstance(manifest, dict)
        or manifest.get("format") != 1
        or not isinstance(manifest.get("files"), dict)
    ):
        raise RemoteError("Invalid installed bundle manifest.")
    for name, digest in manifest["files"].items():
        candidate = private_path(bundle / name)
        if (
            not candidate.is_relative_to(bundle)
            or hashlib.sha256(secure_file(candidate).read_bytes()).hexdigest() != digest
        ):
            raise RemoteError("An installed guest source changed.")
    if (
        identity["hostname"] != socket.gethostname().split(".", 1)[0]
        or identity["instance_id"]
        != Path("/var/lib/cloud/data/instance-id").read_text(encoding="utf-8").strip()
    ):
        raise RemoteError("The live guest identity differs from the installed target.")
    result = subprocess.run(
        ["ip", "-j", "-4", "address", "show"],
        check=True,
        capture_output=True,
        text=True,
        timeout=6,
    )
    addresses = {
        item["local"]
        for row in json.loads(result.stdout)
        for item in row.get("addr_info", [])
        if item.get("family") == "inet"
    }
    if identity["ip"] not in addresses:
        raise RemoteError("The live guest address differs from the reviewed target.")
    state_path = Path("/var/lib/campus-meals/remote")
    for parent in (state_path, *state_path.parents):
        if parent.exists() or parent.is_symlink():
            metadata = parent.lstat()
            if (
                stat.S_ISLNK(metadata.st_mode)
                or metadata.st_uid != 0
                or metadata.st_mode & 0o022
            ):
                raise RemoteError(
                    "Guest operation state must remain root-owned and private."
                )
    return GuestContext(str(identity["role"]), Path("/"), dict(identity))


def lock_action(
    action: str, payload: dict[str, Any], context: GuestContext
) -> dict[str, Any]:
    if (
        context.role != "ops-01"
        or set(payload) != {"operation"}
        or payload["operation"] not in {"release", "profile", "reset", "ingress"}
    ):
        raise RemoteRejected("Invalid shared operation lock request.")
    directory = private_path(
        context.root / "var/lib/campus-meals/remote/operation.lock"
    )
    record = directory / "owner.json"
    if action == "lock.acquire":
        directory.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            raise RemoteRejected(
                "Another operation or an unresolved run owns the target lock."
            ) from None
        token = secrets.token_hex(32)
        atomic_json(
            record,
            {
                "run_id": context.run_id,
                "operation": payload["operation"],
                "token": token,
            },
        )
        return {"token": token}
    if not record.is_file() or record.is_symlink():
        raise RemoteRejected("The shared target lock is missing.")
    owner = json.loads(record.read_text(encoding="utf-8"))
    if owner != {
        "run_id": context.run_id,
        "operation": payload["operation"],
        "token": context.token,
    }:
        raise RemoteRejected("The target lock belongs to another operation.")
    if action == "lock.release":
        if {path.name for path in directory.iterdir()} != {"owner.json"}:
            raise RemoteRejected("Unexpected lock files require operator review.")
        record.unlink()
        directory.rmdir()
    return {"owned": True}


def dispatch_action(
    action: str, payload: dict[str, Any], context: GuestContext
) -> dict[str, Any]:
    if action == "identity":
        if payload:
            raise RemoteError("Identity has no action parameters.")
        return dict(context.inventory_identity)
    if action.startswith("lock."):
        return lock_action(action, payload, context)
    if action.startswith("release."):
        from deploy.p4.release_guest import handle

        return handle(action, payload, context)
    if action.startswith("e."):
        from deploy.p8.alignment_guest import handle as alignment_handle

        return alignment_handle(action, payload, context)
    raise RemoteError("Unsupported installed action.")


def dispatch(packet: dict[str, Any], context: GuestContext) -> dict[str, Any]:
    if helper_gate.blocked(context.root):
        raise RemoteRejected("Helper maintenance must be reconciled before RPC use.")
    required = {
        "format",
        "run_id",
        "request_id",
        "role",
        "action",
        "mutate",
        "expected",
        "payload",
        "token",
    }
    if (
        set(packet) != required
        or type(packet["format"]) is not int
        or packet["format"] != 1
    ):
        raise RemoteError("Invalid guest protocol envelope.")
    uuid_value(packet["request_id"])
    if not isinstance(packet["run_id"], str) or not RUN.fullmatch(packet["run_id"]):
        raise RemoteError("Invalid run identity.")
    action = packet["action"]
    if (
        not isinstance(action, str)
        or action not in ACTIONS
        or context.role not in ACTIONS[action][0]
        or type(packet["mutate"]) is not bool
        or packet["mutate"] != ACTIONS[action][1]
    ):
        raise RemoteError("Action and role are not allowed.")
    if (
        packet["role"] != context.role
        or packet["expected"] != context.inventory_identity
    ):
        raise RemoteError("This guest is not the reviewed target.")
    if not isinstance(packet["payload"], dict):
        raise RemoteError("Use a structured guest payload.")
    context = replace(context, run_id=packet["run_id"], token=packet["token"])
    if not packet["mutate"]:
        return dispatch_action(action, packet["payload"], context)
    if action != "lock.acquire" and (
        not isinstance(context.token, str) or len(context.token) != 64
    ):
        raise RemoteError("A target operation token is required.")
    records = private_path(context.root / "var/lib/campus-meals/remote/requests")
    records.mkdir(parents=True, mode=0o700, exist_ok=True)
    request_file = records / (packet["request_id"] + ".json")
    try:
        descriptor = os.open(request_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise RemoteError(
            "This mutation request was already seen; inspect its outcome."
        ) from None
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(
            {"action": action, "run_id": context.run_id, "status": "started"}, stream
        )
        stream.flush()
        os.fsync(stream.fileno())
    try:
        result = dispatch_action(action, packet["payload"], context)
    except RemoteRejected:
        try:
            atomic_json(
                request_file,
                {"action": action, "run_id": context.run_id, "status": "rejected"},
            )
        except OSError:
            raise RemoteUncertain(
                "Guest journal could not record the rejection."
            ) from None
        raise
    except BaseException:
        try:
            atomic_json(
                request_file,
                {"action": action, "run_id": context.run_id, "status": "uncertain"},
            )
        except OSError:
            pass
        raise RemoteUncertain(
            "Guest action may have changed state; inspect before recovery."
        ) from None
    try:
        atomic_json(
            request_file,
            {"action": action, "run_id": context.run_id, "status": "complete"},
        )
    except OSError:
        raise RemoteUncertain(
            "Guest completion could not be recorded; inspect before recovery."
        ) from None
    return result


def main() -> None:
    packet: dict[str, Any] = {}
    try:
        raw = sys.stdin.read(1_000_001)
        if len(raw) > 1_000_000:
            raise RemoteError("Action request exceeds its limit.")
        packet = json.loads(raw)
        if not isinstance(packet, dict):
            raise RemoteError("Invalid request.")
        # Provisioned by the reviewed installer/updater. Nonblocking acquisition
        # prevents an old request from waiting across a helper/identity swap.
        with helper_gate.shared(Path("/")):
            result = dispatch(packet, production_context())
        print(
            json.dumps(
                {"request_id": packet.get("request_id"), "ok": True, "result": result},
                allow_nan=False,
            )
        )
    except BaseException as error:
        print(
            json.dumps(
                {
                    "request_id": packet.get("request_id"),
                    "ok": False,
                    "error_type": type(error).__name__,
                    "uncertain": isinstance(error, RemoteUncertain),
                }
            )
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
