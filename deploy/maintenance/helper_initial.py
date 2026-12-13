"""Replica or app-only baseline installation before a common E helper update.

The executor holds the ops lock throughout bootstrap and checks its ownership
before each call. This guest module additionally owns a local maintenance hold.
It installs only a reviewed public baseline, never DB data or service settings.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from deploy.maintenance import helper_gate as gate
from deploy.maintenance import helper_update as update

STATE = "/var/lib/campus-meals/helper-initial"


def execute(
    request: dict[str, Any],
    archive: bytes,
    *,
    root: Path = Path("/"),
    observer: Callable[[Path], dict[str, Any]] = update.production_observe,
    now: Callable[[], float] = time.time,
) -> dict[str, Any]:
    if set(request) != {"action", "update", "baseline_archive_sha256", "expires_epoch"}:
        raise update.UpdateError("Use the reviewed initial installation contract")
    value = update.validate(request["update"])
    identity = value["expected_identity"]
    action = request["action"]
    role = identity["role"]
    if (
        action not in {"inspect", "install", "verify", "release", "remove"}
        or role not in {"db-replica", "app-03"}
        or value["action"] != "verify"
        or type(request["expires_epoch"]) not in (int, float)
        or not 0 < request["expires_epoch"] - now() <= 3600
    ):
        raise update.UpdateError(
            "Only a fresh reviewed replica or app-only bootstrap is allowed"
        )
    files = update.unpack(
        archive, request["baseline_archive_sha256"], value["old_bundle_sha256"]
    )
    root = root.absolute()
    observation = observer(root)
    update.verify_observation(observation, identity)
    tree = update.secure(root, update.TREE)
    target = update.secure(root, update.IDENTITY)
    folder = update.secure(root, STATE + "/" + value["run_id"])
    arguments = (
        root,
        value["run_id"],
        identity,
        value["old_bundle_sha256"],
        value["new_bundle_sha256"],
    )
    receipt = {
        "status": "PASS",
        "role": role,
        "action": action,
        "services_restarted": False,
        "database_modified": False,
    }
    if action == "inspect":
        if (
            tree.exists()
            or target.exists()
            or folder.exists()
            or gate.blocked(root)
            or update.secure(root, gate.OPERATION).exists()
        ):
            raise update.UpdateError(
                "Preserve existing or partial initial installation"
            )
        update.protected_files(root, role)
        return {**receipt, "mutated": False}
    if action == "install":
        state_directory = update.secure(root, gate.STATE)
        if not state_directory.exists():
            state_directory.mkdir(parents=True, mode=0o700, exist_ok=False)
    with gate.exclusive(root):
        if action == "install":
            if tree.exists() or target.exists() or folder.exists():
                raise update.UpdateError("Initial installation must never overwrite")
            before = {
                "observation": observation,
                "protected": update.protected_files(root, role),
                "identity": identity,
            }
            gate.begin_hold(*arguments)
            try:
                folder.mkdir(parents=True, mode=0o700, exist_ok=False)
                update.write_new(
                    folder / "before.json",
                    json.dumps(before, sort_keys=True).encode(),
                    0o600,
                )
                tree.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
                update.write_tree(root, update.TREE, files)
                target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                update.write_new(
                    target, json.dumps(identity, sort_keys=True).encode(), 0o600
                )
            except BaseException:
                raise update.UpdateUncertain(
                    "Preserve the initial hold and inspect partial installation"
                ) from None
        gate.require_hold(*arguments)
        before = update.json_object(
            update.private_file(root, STATE + "/" + value["run_id"] + "/before.json")
        )
        if before["identity"] != identity or observer(root) != before["observation"]:
            raise update.UpdateError("Guest identity, boot or containers changed")
        update.verify_protected(before["protected"], update.protected_files(root, role))
        if update.json_object(update.private_file(root, update.IDENTITY)) != identity:
            raise update.UpdateError("Initial identity changed")
        update.checked_tree(root, update.TREE, value["old_bundle_sha256"])
        if action == "remove":
            # Preserve installed files as recovery evidence; never recursively delete.
            tree.rename(folder / "removed-tree")
            target.rename(folder / "removed-identity.json")
        if action in {"release", "remove"}:
            gate.release_hold(*arguments)
        return {
            **receipt,
            "mutated": action != "verify",
            "maintenance_hold_retained": action not in {"release", "remove"},
            "boot_and_containers_preserved": True,
            "protected_files_preserved": True,
        }
