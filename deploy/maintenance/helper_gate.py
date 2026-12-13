"""Guest-local maintenance exclusion; ops operation.lock is the global first hold.

No network operation is implemented here. An operator must stage ops first and
retain its global hold until all reviewed guests have been verified. A local hold
on another guest cannot attest to the current state of ops.
"""

import hashlib
import json
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, cast
from uuid import UUID, uuid4

STATE = "/var/lib/campus-meals/remote"
MARKER = STATE + "/helper-maintenance.json"
LOCK = STATE + "/helper-maintenance.flock"
BUSINESS_LOCK = STATE + "/business-scope-update.lock"
OPERATION = STATE + "/operation.lock"
ROLES = {"ops-01", "db-primary", "db-replica", "edge-app-01", "edge-app-02", "app-03"}
HEX = re.compile(r"[a-f0-9]{64}")
RUN = re.compile(r"[a-z0-9][a-z0-9-]{7,63}")


class MaintenanceError(RuntimeError):
    """Fixed, non-sensitive rejection before an authorized mutation."""


class MaintenanceUncertain(BaseException):
    """Keep every available hold and reconcile; never automatically recover."""


def location(root: Path, absolute: str, *, private_file: bool = False) -> Path:
    if not absolute.startswith("/") or ".." in Path(absolute).parts:
        raise MaintenanceError("Invalid maintenance path.")
    root = root.absolute()
    path = root / absolute.lstrip("/")
    for part in (path, *path.parents):
        if not part.is_relative_to(root):
            break
        if part.is_symlink() or part.is_junction():
            raise MaintenanceError("Linked maintenance paths are forbidden.")
        if part.exists() and os.name != "nt":
            info = part.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise MaintenanceError("Maintenance paths must be root controlled.")
    if private_file:
        info = path.stat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or (os.name != "nt" and stat.S_IMODE(info.st_mode) != 0o600)
        ):
            raise MaintenanceError("A private regular maintenance file is required.")
    return path


def sync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def persist(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_name(path.name + "." + uuid4().hex + ".part")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, sort_keys=True, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    sync_directory(path.parent)


def binding(
    run_id: str, identity: dict[str, Any], old_sha: str, new_sha: str
) -> dict[str, Any]:
    fields = {
        "role",
        "account_id",
        "zone_id",
        "network_id",
        "vm_id",
        "instance_id",
        "hostname",
        "ip",
        "bundle_sha256",
    }
    if (
        not isinstance(run_id, str)
        or not RUN.fullmatch(run_id)
        or not isinstance(identity, dict)
        or set(identity) != fields
        or any(not isinstance(v, str) or not v for v in identity.values())
        or identity["role"] not in ROLES
        or identity["hostname"] != "campus-meals-" + identity["role"]
        or not all(isinstance(v, str) and HEX.fullmatch(v) for v in (old_sha, new_sha))
        or old_sha == new_sha
        or identity["bundle_sha256"] not in {old_sha, new_sha}
    ):
        raise MaintenanceError("Use an exact reviewed maintenance binding.")
    try:
        for name in ("account_id", "zone_id", "network_id", "vm_id"):
            if str(UUID(identity[name])) != identity[name]:
                raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise MaintenanceError("Invalid reviewed resource identity.") from None
    return {
        "format": 1,
        "kind": "helper-maintenance",
        "run_id": run_id,
        "identity": {k: v for k, v in identity.items() if k != "bundle_sha256"},
        "old_bundle_sha256": old_sha,
        "new_bundle_sha256": new_sha,
    }


@contextmanager
def file_lock(path: Path, *, shared: bool, create: bool) -> Iterator[None]:
    flags = os.O_RDWR if create or os.name == "nt" else os.O_RDONLY
    if create:
        flags |= os.O_CREAT
    fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or (
                os.name != "nt"
                and (info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600)
            )
        ):
            raise MaintenanceError("Untrusted maintenance lock file.")
        if os.name == "nt":
            # Windows tests exercise exclusion conservatively: readers are exclusive.
            import msvcrt

            windows_lock = cast(Any, msvcrt)
            windows_lock.locking(fd, windows_lock.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(
                fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB
            )
    except (OSError, MaintenanceError):
        os.close(fd)
        raise MaintenanceError("Another operation owns the maintenance gate.") from None
    try:
        yield
    finally:
        os.close(fd)


@contextmanager
def exclusive(root: Path) -> Iterator[None]:
    # The existing state directory must already belong to the reviewed installation.
    state = location(root, STATE)
    if not state.is_dir():
        raise MaintenanceError("The installed guest state directory is missing.")
    with file_lock(location(root, LOCK), shared=False, create=True):
        with file_lock(location(root, BUSINESS_LOCK), shared=False, create=True):
            yield


def blocked(root: Path) -> bool:
    if location(root, MARKER).exists():
        return True
    owner = location(root, OPERATION + "/owner.json")
    if owner.exists():
        try:
            value = json.loads(
                location(root, OPERATION + "/owner.json", private_file=True).read_text()
            )
        except (OSError, ValueError):
            return True
        return not isinstance(value, dict) or value.get("kind") == "helper-maintenance"
    # An incomplete atomic mkdir also blocks acquisition in both old and new guests.
    return location(root, OPERATION).exists()


@contextmanager
def shared(root: Path) -> Iterator[None]:
    """Production entry point: guards must be provisioned before new helper use."""
    with file_lock(location(root, LOCK, private_file=True), shared=True, create=False):
        if blocked(root):
            raise MaintenanceError(
                "Helper maintenance requires operator reconciliation."
            )
        yield


def begin_hold(
    root: Path, run_id: str, identity: dict[str, Any], old_sha: str, new_sha: str
) -> dict[str, Any]:
    expected = binding(run_id, identity, old_sha, new_sha)
    operation = location(root, OPERATION)
    marker = location(root, MARKER)
    if marker.exists():
        raise MaintenanceError("Preserve the existing maintenance hold.")
    try:
        operation.mkdir(mode=0o700, exist_ok=False)
    except FileExistsError:
        raise MaintenanceError(
            "An active or unresolved operation owns the shared lock."
        ) from None
    try:
        sync_directory(operation.parent)
        persist(operation / "owner.json", expected)
        persist(marker, expected)
    except BaseException:
        raise MaintenanceUncertain(
            "Maintenance hold is incomplete; keep it and reconcile."
        ) from None
    return expected


def require_hold(
    root: Path, run_id: str, identity: dict[str, Any], old_sha: str, new_sha: str
) -> dict[str, Any]:
    expected = binding(run_id, identity, old_sha, new_sha)
    for name in (MARKER, OPERATION + "/owner.json"):
        try:
            actual = json.loads(location(root, name, private_file=True).read_text())
        except (OSError, ValueError):
            raise MaintenanceError(
                "An intact matching maintenance hold is required."
            ) from None
        if actual != expected:
            raise MaintenanceError(
                "The maintenance hold belongs to another reviewed scope."
            )
    return expected


def release_hold(
    root: Path, run_id: str, identity: dict[str, Any], old_sha: str, new_sha: str
) -> None:
    """Privileged finalization only, after all host/credential/reference checks.

    Callers retain exclusive() and release ops last. This primitive does not
    perform cross-host verification and is not exposed as an unchecked CLI action.
    """
    expected = require_hold(root, run_id, identity, old_sha, new_sha)
    operation = location(root, OPERATION)
    if {p.name for p in operation.iterdir()} != {"owner.json"}:
        raise MaintenanceError("Unexpected lock contents require reconciliation.")
    receipt = location(root, STATE + "/helper-maintenance-finish-" + run_id + ".json")
    if receipt.exists():
        raise MaintenanceError("Preserve previous finalization evidence.")
    try:
        persist(
            receipt,
            {
                "status": "unlock_intent",
                "binding_sha256": hashlib.sha256(
                    json.dumps(expected, sort_keys=True).encode()
                ).hexdigest(),
            },
        )
        location(root, MARKER).unlink()
        (operation / "owner.json").unlink()
        operation.rmdir()
        sync_directory(operation.parent)
    except BaseException:
        raise MaintenanceUncertain(
            "Hold release requires inspection; never retry blindly."
        ) from None
