"""Pinned maintenance packet entry point; contains no SSH or cloud client."""

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

SOURCES = {
    "deploy/maintenance/helper_initial.py",
    "deploy/maintenance/helper_entry.py",
    "deploy/maintenance/helper_gate.py",
    "deploy/maintenance/helper_update.py",
    "deploy/maintenance/settings_refresh.py",
    "deploy/maintenance/helper_finalize.py",
}
HEX = re.compile(r"[a-f0-9]{64}")


class PacketError(RuntimeError):
    """Do not print packet contents, guest observations or sensitive values."""


def trusted(path: Path, root: Path) -> None:
    if not path.is_relative_to(root):
        raise PacketError("Packet path escaped its reviewed root.")
    for item in (path, *path.parents):
        if not item.is_relative_to(root):
            break
        if item.is_symlink() or item.is_junction():
            raise PacketError("Linked packet input is forbidden.")
        info = item.stat()
        if os.name != "nt" and (info.st_uid != 0 or info.st_mode & 0o022):
            raise PacketError("Packet input must be root controlled.")


def verify_packet(root: Path, expected: str) -> dict[str, str]:
    if not isinstance(expected, str) or HEX.fullmatch(expected) is None:
        raise PacketError("Use the reviewed packet manifest hash.")
    manifest = root / "tool-manifest.json"
    trusted(manifest, root)
    meta = manifest.stat()
    if (
        not stat.S_ISREG(meta.st_mode)
        or meta.st_nlink != 1
        or (os.name != "nt" and stat.S_IMODE(meta.st_mode) != 0o444)
    ):
        raise PacketError("Use one immutable regular packet manifest.")
    encoded = manifest.read_bytes()
    if hashlib.sha256(encoded).hexdigest() != expected:
        raise PacketError("The maintenance packet differs from review.")
    value = json.loads(encoded)
    if (
        not isinstance(value, dict)
        or set(value) != {"format", "files"}
        or type(value.get("format")) is not int
        or value["format"] != 1
        or not isinstance(value.get("files"), dict)
        or set(value["files"]) != SOURCES
    ):
        raise PacketError("Use the complete fixed maintenance packet.")
    actual = set()
    for path in root.rglob("*"):
        trusted(path, root)
        if path.is_file():
            actual.add(path.relative_to(root).as_posix())
    if actual != SOURCES | {"tool-manifest.json"}:
        raise PacketError("Unexpected maintenance packet content.")
    for name, checksum in value["files"].items():
        path = root / name
        trusted(path, root)
        meta = path.stat()
        if (
            not isinstance(checksum, str)
            or HEX.fullmatch(checksum) is None
            or not stat.S_ISREG(meta.st_mode)
            or meta.st_nlink != 1
            or (os.name != "nt" and stat.S_IMODE(meta.st_mode) != 0o444)
            or hashlib.sha256(path.read_bytes()).hexdigest() != checksum
        ):
            raise PacketError("A maintenance source differs from review.")
    return dict(value["files"])


def validate_envelope(value: object, *, execute: bool) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("tool") not in {
        "initial",
        "update",
        "settings",
        "finalize",
    }:
        raise PacketError("Use one fixed maintenance tool.")
    fields = {"tool", "request"} | (
        {"archive_base64"} if value["tool"] in {"initial", "update"} else set()
    )
    if set(value) != fields or not isinstance(value.get("request"), dict):
        raise PacketError("Unexpected maintenance input.")
    action = value["request"].get("action")
    allowed = {
        "initial": {"inspect", "install", "verify", "remove", "release"},
        "update": {"inspect", "stage", "activate", "verify", "restore"},
        "settings": {"inspect", "prepare", "verify"},
        "finalize": {"check", "release", "status"},
    }[value["tool"]]
    if action not in allowed or (
        action not in {"inspect", "verify", "status"} and not execute
    ):
        raise PacketError("Mutation requires an explicit reviewed --execute action.")
    if value["tool"] == "initial" and not isinstance(value["archive_base64"], str):
        raise PacketError("An initial install needs the reviewed public archive.")
    if value["tool"] == "update" and not isinstance(
        value["archive_base64"], (str, type(None))
    ):
        raise PacketError("Use a reviewed archive or null.")
    return value


def runtime_guest(
    root: Path, request: dict[str, Any], packet_files: dict[str, str]
) -> tuple[dict[str, Any], Any]:
    """Called while holding the exclusive local gate, before importing runtime code."""
    from deploy.maintenance.helper_update import (
        IDENTITY,
        TREE,
        checked_tree,
        private_file,
    )

    identity = json.loads(private_file(root, IDENTITY))
    if identity != request["expected_identity"]:
        raise PacketError("The installed guest differs from the reviewed target.")
    files = checked_tree(root, TREE, identity["bundle_sha256"])
    name = "deploy/maintenance/helper_gate.py"
    if hashlib.sha256(files[name]).hexdigest() != packet_files[name]:
        raise PacketError("Runtime and maintenance gate sources differ.")
    sys.path.insert(0, str(root / TREE.lstrip("/")))
    from deploy.p4.release_guest import Guest
    from deploy.remote.guest import production_context

    context = production_context()
    if dict(context.inventory_identity) != identity:
        raise PacketError("The observed guest differs from the reviewed target.")
    return identity, Guest(context)


def dispatch(
    envelope: dict[str, Any],
    root: Path,
    packet_files: dict[str, str],
    *,
    packet_sha256: str | None = None,
) -> dict[str, Any]:
    request = envelope["request"]
    if envelope["tool"] == "initial":
        from deploy.maintenance import helper_initial

        baseline = base64.b64decode(envelope["archive_base64"], validate=True)
        return helper_initial.execute(request, baseline, root=root)
    if envelope["tool"] == "update":
        from deploy.maintenance.helper_update import execute, production_observe

        encoded = envelope["archive_base64"]
        archive = None if encoded is None else base64.b64decode(encoded, validate=True)
        return execute(request, archive, root=root, observer=production_observe)
    if envelope["tool"] == "finalize":
        from deploy.maintenance.helper_finalize import run

        if packet_sha256 is None:
            raise PacketError("Finalization requires the verified packet binding.")
        return run(
            request,
            root=root,
            packet_sha256=packet_sha256,
            loader=lambda settings: runtime_guest(root, settings, packet_files),
        )
    from deploy.maintenance.settings_refresh import run_with_loader

    return run_with_loader(
        request, root, lambda: runtime_guest(root, request, packet_files)
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    try:
        if os.name != "posix" or os.geteuid() != 0:
            raise PacketError("Use the reviewed root-owned guest maintenance packet.")
        packet_root = Path(__file__).resolve().parents[2]
        expected_root = Path("/opt/campus-meals/helper-tools") / args.manifest_sha256
        if packet_root != expected_root:
            raise PacketError("Use the immutable reviewed installation path.")
        # The real / root check includes every ancestor, not just the packet subtree.
        trusted(packet_root, Path("/"))
        sources = verify_packet(packet_root, args.manifest_sha256)
        raw = sys.stdin.read(12 * 1024**2 + 1)
        if len(raw) > 12 * 1024**2:
            raise PacketError("Maintenance input exceeds its limit.")
        envelope = validate_envelope(json.loads(raw), execute=args.execute)
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(packet_root))
        result = dispatch(
            envelope, Path("/"), sources, packet_sha256=args.manifest_sha256
        )
        print(json.dumps(result, allow_nan=False))
    except BaseException as error:
        # No exception message or traceback may contain a private observation.
        print(
            json.dumps(
                {
                    "status": "STOP",
                    "error_type": type(error).__name__,
                    "operator_reconciliation_required": True,
                }
            )
        )
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
