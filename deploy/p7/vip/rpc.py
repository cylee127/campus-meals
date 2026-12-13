"""Fixed installed VIP dispatcher. No credential transport or arbitrary command."""

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any
from uuid import UUID

# Authenticate the tree with stdlib before importing any installed project module.
if __name__ == "__main__":
    try:
        tree = Path(__file__).absolute().parents[3]
        if tree.parent != Path("/opt/campus-meals/vip-tools") or not re.fullmatch(
            r"[a-f0-9]{64}", tree.name
        ):
            raise ValueError
        for parent in (tree / "manifest.json", *(tree / "manifest.json").parents):
            info = parent.lstat()
            if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError
        manifest = json.loads((tree / "manifest.json").read_bytes())
        for name, checksum in manifest["files"].items():
            path = tree / name
            if not path.resolve().is_relative_to(tree) or path.suffix not in (
                ".py",
                ".in",
            ):
                raise ValueError
            for parent in (path, *path.parents):
                info = parent.lstat()
                if (
                    stat.S_ISLNK(info.st_mode)
                    or info.st_uid != 0
                    or info.st_mode & 0o022
                ):
                    raise ValueError
            if (
                path.stat().st_nlink != 1
                or hashlib.sha256(path.read_bytes()).hexdigest() != checksum
            ):
                raise ValueError
        sys.path.insert(0, str(tree))
    except Exception:
        print('{"ok":false,"error":"untrusted_installed_bundle"}')
        raise SystemExit(2) from None

from deploy.maintenance import helper_gate as gate  # noqa: E402
from deploy.p7.vip import stage  # noqa: E402
from deploy.p7.vip.lifecycle import Controller, Uncertain  # noqa: E402
from deploy.p7.vip.system import LinuxBackend  # noqa: E402


def validate(envelope: dict[str, Any]) -> None:
    if set(envelope) != {
        "format",
        "request_id",
        "role",
        "action",
        "run_id",
        "identity",
        "bundle_sha256",
        "payload",
        "execute",
    }:
        raise stage.Rejected("Use an exact VIP request envelope.")
    if (
        type(envelope["format"]) is not int
        or envelope["format"] != 1
        or str(UUID(envelope["request_id"])) != envelope["request_id"]
        or envelope["role"] not in ("edge-app-01", "edge-app-02")
        or envelope["action"] not in ("inspect", "install", "rollback")
        or not re.fullmatch(r"vip-[a-z0-9-]{8,55}", envelope["run_id"])
        or not re.fullmatch(r"[a-f0-9]{64}", envelope["bundle_sha256"])
        or type(envelope["execute"]) is not bool
        or envelope["execute"] != (envelope["action"] != "inspect")
        or not isinstance(envelope["payload"], dict)
        or (envelope["action"] == "inspect" and envelope["payload"])
    ):
        raise stage.Rejected("Invalid VIP request fields.")
    if (
        set(envelope["identity"]) != {"vm_id", "network_id", "hostname", "ip"}
        or envelope["identity"]["hostname"] != "campus-meals-" + envelope["role"]
    ):
        raise stage.Rejected("Invalid request identity.")
    if envelope["action"] == "install" and any(
        envelope["payload"].get(k) != envelope[k]
        for k in ("role", "run_id", "identity", "bundle_sha256")
    ):
        raise stage.Rejected("Install payload differs from its envelope.")


def dispatch(envelope: dict[str, Any]) -> dict[str, Any]:
    validate(envelope)
    stage.attest_bundle(Path("/"), envelope["bundle_sha256"])
    if stage.observed(Path("/"))["identity"] != envelope["identity"]:
        raise stage.Rejected("The live guest differs from the request.")
    backend = LinuxBackend(envelope["run_id"])
    controller = Controller(backend)
    if envelope["action"] == "inspect":
        return {
            "request_id": envelope["request_id"],
            "ok": True,
            "result": controller.inspect(),
        }
    with gate.exclusive(Path("/")):
        existing = backend.load()
        if existing and (
            existing["packet"]["identity"] != envelope["identity"]
            or existing["packet"]["bundle_sha256"] != envelope["bundle_sha256"]
        ):
            raise stage.Rejected(
                "Original journal belongs to a different target or bundle."
            )
        result = (
            controller.install(envelope["payload"])
            if envelope["action"] == "install"
            else controller.rollback(envelope["payload"])
        )
    return {"request_id": envelope["request_id"], "ok": True, "result": result}


def main() -> int:
    envelope: dict[str, Any] = {}
    try:
        if os.name == "nt" or os.geteuid() != 0:
            raise stage.Rejected("Linux root is required.")
        raw = sys.stdin.buffer.read(1_000_001)
        if len(raw) > 1_000_000:
            raise stage.Rejected("Oversized request.")
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise stage.Rejected("Expected an object.")
        envelope = value
        print(json.dumps(dispatch(envelope), allow_nan=False))
        return 0
    except Uncertain:
        print(
            json.dumps(
                {
                    "request_id": envelope.get("request_id"),
                    "ok": False,
                    "uncertain": True,
                }
            )
        )
        return 3
    except BaseException:
        # Even a rejected request can follow a partial remote journal operation.
        # The PC retains its hold until an explicit inspection resolves it.
        print(
            json.dumps(
                {
                    "request_id": envelope.get("request_id"),
                    "ok": False,
                    "details_withheld": True,
                }
            )
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
