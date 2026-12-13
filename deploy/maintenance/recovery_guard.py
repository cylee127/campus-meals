"""Pure boundaries for same-cloud, isolated recovery verification."""

import re
import tarfile
from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath
from typing import Any


class RecoveryGateError(ValueError):
    """An input would escape the reviewed disposable recovery scope."""


def validate_run(run_id: str) -> None:
    if not isinstance(run_id, str) or not re.fullmatch(
        r"restore-[0-9]{8}T[0-9]{6}Z", run_id
    ):
        raise RecoveryGateError("Invalid recovery run.")


def receiver_file(name: str) -> int:
    """Only encrypted archives and public image bundles can cross this channel."""
    limits = {
        "work.cms": 128 * 1024**2,
        "benchmark.cms": 512 * 1024**2,
        "ops.cms": 1024**3,
        "observe-images.tar": 2 * 1024**3,
    }
    if name not in limits:
        raise RecoveryGateError("Unreviewed transfer file.")
    return limits[name]


def archive_members(members: Iterable[tarfile.TarInfo]) -> list[tarfile.TarInfo]:
    """Refuse traversal, links, devices, aliases and unexpectedly large archives."""
    approved: list[tarfile.TarInfo] = []
    names: set[str] = set()
    total = 0
    for member in members:
        path = PurePosixPath(member.name)
        if (
            not member.name
            or path.is_absolute()
            or ".." in path.parts
            or "\\" in member.name
            or path.as_posix() != member.name.rstrip("/")
            or not (member.isfile() or member.isdir())
            or path.as_posix() in names
            or member.size < 0
            or member.size > 1024**3
            or member.mode & 0o6000
        ):
            raise RecoveryGateError("Unsafe recovery archive member.")
        names.add(path.as_posix())
        total += member.size
        if total > 2 * 1024**3 or len(names) > 100_000:
            raise RecoveryGateError("Recovery archive exceeds the reviewed budget.")
        approved.append(member)
    if not approved:
        raise RecoveryGateError("Empty recovery archive.")
    return approved


def isolated_container(
    inspect: Mapping[str, Any], run_id: str, name: str, allowed_binds: set[str]
) -> None:
    """Check the actual Docker configuration before decrypting production data."""
    validate_run(run_id)
    if name not in {f"cm-verify-{kind}-{run_id}" for kind in ("db", "prom", "grafana")}:
        raise RecoveryGateError("Unreviewed container name.")
    host = inspect.get("HostConfig", {})
    config = inspect.get("Config", {})
    if (
        inspect.get("Name") != "/" + name
        or config.get("Labels", {}).get("campus-meals.recovery-run") != run_id
        or host.get("NetworkMode") != "none"
        or host.get("Privileged") is not False
        or host.get("ReadonlyRootfs") is not True
        or host.get("PortBindings") not in ({}, None)
        or host.get("PidMode") not in ("", None)
        or host.get("IpcMode") not in ("private", "none")
        or host.get("CapAdd") not in ([], None)
        or type(host.get("Memory")) is not int
        or not 64 * 1024**2 <= host["Memory"] <= 1024**3
        or type(host.get("NanoCpus")) is not int
        or not 0 < host["NanoCpus"] <= 1_000_000_000
        or host.get("RestartPolicy", {}).get("Name") != "no"
    ):
        raise RecoveryGateError("Container isolation is incomplete.")
    seen: set[str] = set()
    for mount in inspect.get("Mounts", []):
        if mount.get("Type") == "bind" and mount.get("Source") in allowed_binds:
            seen.add(mount["Source"])
        elif mount.get("Type") != "tmpfs":
            raise RecoveryGateError("An unreviewed persistent mount is attached.")
    if seen != allowed_binds:
        raise RecoveryGateError("Expected recovery bind is missing.")


def stopped_observability(
    unit: Mapping[str, str],
    containers: Iterable[Mapping[str, Any]],
    *,
    stop_command_succeeded: bool,
) -> None:
    """Compose can return 130 after an intentional, clean two-container stop."""
    state = (unit.get("ActiveState"), unit.get("Result"), unit.get("ExecMainStatus"))
    items = list(containers)
    if (
        stop_command_succeeded is not True
        or state not in {("inactive", "success", "0"), ("failed", "exit-code", "130")}
        or len(items) != 2
        or any(
            item.get("Running") is not False
            or item.get("OOMKilled") is not False
            or type(item.get("ExitCode")) is not int
            or item.get("ExitCode") != 0
            for item in items
        )
    ):
        raise RecoveryGateError("Observability did not stop cleanly.")
