"""Guest-local reference refresh after a reviewed helper update.

Existing credentials and settings references are read-only. Sensitive fingerprints
are kept in the guest-private intent; only opaque reference IDs leave this tool.
This module does not create an SSH transport or authorize any business operation.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any, Protocol
from uuid import UUID

from deploy.maintenance import helper_gate

IDENTITY_FIELDS = {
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
EDGES = {"edge-app-01", "edge-app-02"}
APPLICATIONS = EDGES | {"app-03"}
HEX = re.compile(r"[a-f0-9]{64}\Z")
RUN = re.compile(r"[a-z0-9][a-z0-9-]{7,63}\Z")
BUNDLE = "/opt/campus-meals/remote"
IDENTITY = "/etc/campus-meals/remote/identity.json"
CREDENTIALS = "/etc/campus-meals/remote/release-business.json"
REFERENCES = "/var/lib/campus-meals/remote/settings-references"
STATE = "/var/lib/campus-meals/helper-refresh"


class RefreshRejected(ValueError):
    """Fixed non-sensitive rejection before a new reference is created."""


class RefreshUncertain(BaseException):
    """Preparation may be partial; preserve it and reconcile without retry."""


class SnapshotGuest(Protocol):
    settings_ref: str | None

    def private_snapshot(self) -> dict[str, Any]: ...
    def prepare_settings_reference(self) -> str: ...
    def snapshot(self) -> dict[str, Any]: ...


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_identity(value: object) -> dict[str, Any]:
    if (
        not isinstance(value, dict)
        or set(value) != IDENTITY_FIELDS
        or any(not isinstance(v, str) or not v for v in value.values())
        or value["role"] not in APPLICATIONS
        or value["hostname"] != "campus-meals-" + value["role"]
        or not HEX.fullmatch(value["bundle_sha256"])
        or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value["instance_id"])
    ):
        raise RefreshRejected("Use the exact reviewed application identity.")
    try:
        for key in ("account_id", "zone_id", "network_id", "vm_id"):
            if str(UUID(value[key])) != value[key]:
                raise ValueError
        address = ipaddress.IPv4Address(value["ip"])
        if (
            not any(
                address in ipaddress.IPv4Network(cidr)
                for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            )
            or str(address) != value["ip"]
        ):
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise RefreshRejected("Invalid reviewed guest identity.") from None
    return dict(value)


def validate_request(value: object) -> dict[str, Any]:
    fields = {
        "format",
        "action",
        "run_id",
        "expected_identity",
        "expected_image_id",
        "expected_version",
        "previous_settings_ref",
        "previous_bundle_sha256",
    }
    if (
        not isinstance(value, dict)
        or set(value) != fields
        or type(value.get("format")) is not int
        or value["format"] != 1
        or value.get("action") not in {"inspect", "prepare", "verify"}
        or any(
            not isinstance(value.get(k), str) or not RUN.fullmatch(value[k])
            for k in ("run_id",)
        )
        or not isinstance(value.get("expected_image_id"), str)
        or not re.fullmatch(r"sha256:[a-f0-9]{64}", value["expected_image_id"])
        or not isinstance(value.get("expected_version"), str)
        or not re.fullmatch(r"p4-[a-f0-9]{16}", value["expected_version"])
        or any(
            not isinstance(value.get(k), str) or not HEX.fullmatch(value[k])
            for k in ("previous_bundle_sha256",)
        )
    ):
        raise RefreshRejected("The request is outside the reference refresh scope.")
    identity = validate_identity(value["expected_identity"])
    previous = value["previous_settings_ref"]
    if previous is None:
        if identity["role"] != "app-03":
            raise RefreshRejected(
                "Only the application-only E node can have no prior reference."
            )
    elif not isinstance(previous, str) or not HEX.fullmatch(previous):
        raise RefreshRejected("Malformed settings reference.")
    if identity["bundle_sha256"] == value["previous_bundle_sha256"]:
        raise RefreshRejected("Refresh requires a distinct reviewed helper bundle.")
    return {**value, "expected_identity": identity}


def secure_path(root: Path, absolute: str, *, private_file: bool = False) -> Path:
    if not root.is_absolute() or not absolute.startswith("/"):
        raise RefreshRejected("Use an absolute reviewed guest root.")
    relative = PurePosixPath(absolute.lstrip("/"))
    if (
        any(part in {"", ".", ".."} for part in absolute[1:].split("/"))
        or "\\" in absolute
    ):
        raise RefreshRejected("Invalid fixed guest path.")
    path = root / relative
    if not path.is_relative_to(root):
        raise RefreshRejected("Refresh path escaped the guest root.")
    for candidate in (path, *path.parents):
        if candidate.is_symlink() or candidate.is_junction():
            raise RefreshRejected("Refresh paths cannot traverse links.")
        if candidate.exists() and candidate.is_relative_to(root):
            info = candidate.stat()
            if os.name != "nt" and (info.st_uid != 0 or info.st_mode & 0o022):
                raise RefreshRejected("Refresh paths must be root controlled.")
    if private_file:
        info = path.stat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or (os.name != "nt" and stat.S_IMODE(info.st_mode) != 0o600)
        ):
            raise RefreshRejected("Refresh state must be a private regular file.")
    return path


def read_private(root: Path, absolute: str) -> tuple[bytes, dict[str, Any]]:
    path = secure_path(root, absolute, private_file=True)
    if path.stat().st_size > 1024 * 1024:
        raise RefreshRejected("Private refresh input exceeds its size limit.")
    data = path.read_bytes()
    value = json.loads(data)
    if not isinstance(value, dict):
        raise RefreshRejected("Private refresh input must be an object.")
    return data, value


def write_exclusive(path: Path, value: dict[str, Any]) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, sort_keys=True, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    fsync_directory(path.parent)


def fsync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def credentials(root: Path) -> bytes:
    data, value = read_private(root, CREDENTIALS)
    if (
        set(value) != {"format", "synthetic_student", "authorizations"}
        or type(value.get("format")) is not int
        or value["format"] != 1
        or value.get("authorizations") != {}
    ):
        raise RefreshRejected("Existing business authorization must remain inactive.")
    student = value["synthetic_student"]
    if (
        not isinstance(student, dict)
        or set(student) != {"id", "username", "password", "synthetic"}
        or type(student.get("id")) is not int
        or student["id"] <= 0
        or student.get("synthetic") is not True
        or not isinstance(student.get("username"), str)
        or not 1 <= len(student["username"]) <= 128
        or not isinstance(student.get("password"), str)
        or not 1 <= len(student["password"]) <= 1024
    ):
        raise RefreshRejected("Keep the existing reviewed synthetic credential.")
    return data


def credential_state(root: Path, request: dict[str, Any]) -> str | None:
    if request["expected_identity"]["role"] == "app-03":
        if secure_path(root, CREDENTIALS).exists():
            raise RefreshRejected(
                "The application-only node must not have C credentials."
            )
        return None
    return digest(credentials(root))


def reference_hashes(root: Path, *, first: bool = False) -> dict[str, str]:
    folder = secure_path(root, REFERENCES)
    if first and not folder.exists():
        return {}
    if not folder.is_dir():
        raise RefreshRejected("The previous settings references are missing.")
    result = {}
    for entry in folder.iterdir():
        if not re.fullmatch(r"[a-f0-9]{64}\.json", entry.name):
            raise RefreshRejected("Unexpected reference state requires review.")
        data, _ = read_private(root, REFERENCES + "/" + entry.name)
        result[entry.name] = digest(data)
    return result


def snapshot(guest: SnapshotGuest, request: dict[str, Any]) -> dict[str, Any]:
    value = guest.private_snapshot()
    if (
        set(value) != {"image_id", "version", "settings_sha256"}
        or value.get("image_id") != request["expected_image_id"]
        or value.get("version") != request["expected_version"]
        or not isinstance(value.get("settings_sha256"), str)
        or not HEX.fullmatch(value["settings_sha256"])
    ):
        raise RefreshRejected("The application or its work settings changed.")
    return value


def old_reference(root: Path, request: dict[str, Any], current: dict[str, Any]) -> None:
    if request["previous_settings_ref"] is None:
        return
    previous_identity = {
        **request["expected_identity"],
        "bundle_sha256": request["previous_bundle_sha256"],
    }
    _, value = read_private(
        root, REFERENCES + "/" + request["previous_settings_ref"] + ".json"
    )
    expected = {
        "format": 1,
        "reference": request["previous_settings_ref"],
        "role": previous_identity["role"],
        "identity": previous_identity,
        "settings_fingerprint": current["settings_sha256"],
    }
    if previous_identity["role"] == "app-03":
        expected["scope"] = "E"
    if value != expected:
        raise RefreshRejected("Previous reference or application settings changed.")


def app_record(
    request: dict[str, Any], reference: str, current: dict[str, Any]
) -> dict[str, Any]:
    """Keep E-only work settings separate from release references and authorizations."""
    return {
        "format": 1,
        "scope": "E",
        "role": "app-03",
        "identity": request["expected_identity"],
        "reference": reference,
        "settings_fingerprint": current["settings_sha256"],
    }


def verify_created(
    root: Path, guest: SnapshotGuest, request: dict[str, Any], reference: str
) -> None:
    if request["expected_identity"]["role"] == "app-03":
        _, stored = read_private(root, REFERENCES + "/" + reference + ".json")
        if stored != app_record(request, reference, snapshot(guest, request)):
            raise RefreshRejected("The E work reference no longer verifies.")
        return
    guest.settings_ref = reference
    if guest.snapshot() != {
        "image_id": request["expected_image_id"],
        "version": request["expected_version"],
        "settings_ref": reference,
    }:
        raise RefreshRejected("The completed reference no longer verifies.")


def binding(request: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in request.items() if key != "action"}


def completed_reference(
    request: dict[str, Any],
    intent: dict[str, Any],
    journal: dict[str, Any],
    completed: dict[str, Any],
) -> str:
    """Require a complete, mutually consistent journal before read-only verify."""
    references = intent.get("references")
    recorded_snapshot = intent.get("snapshot")
    credential_hash = intent.get("credential_file_sha256")
    reference = completed.get("settings_ref")
    if (
        set(intent) != {"binding", "snapshot", "credential_file_sha256", "references"}
        or intent.get("binding") != binding(request)
        or not isinstance(references, dict)
        or (
            references != {}
            if request["previous_settings_ref"] is None
            else request["previous_settings_ref"] + ".json" not in references
        )
        or any(
            not isinstance(name, str)
            or not re.fullmatch(r"[a-f0-9]{64}\.json", name)
            or not isinstance(value, str)
            or not HEX.fullmatch(value)
            for name, value in references.items()
        )
        or not isinstance(recorded_snapshot, dict)
        or set(recorded_snapshot) != {"image_id", "version", "settings_sha256"}
        or recorded_snapshot.get("image_id") != request["expected_image_id"]
        or recorded_snapshot.get("version") != request["expected_version"]
        or not isinstance(recorded_snapshot.get("settings_sha256"), str)
        or not HEX.fullmatch(recorded_snapshot["settings_sha256"])
        or (
            credential_hash is not None
            if request["expected_identity"]["role"] == "app-03"
            else (
                not isinstance(credential_hash, str)
                or not HEX.fullmatch(credential_hash)
            )
        )
        or set(completed) != {"binding", "settings_ref", "status"}
        or completed.get("binding") != binding(request)
        or completed.get("status") != "complete"
        or not isinstance(reference, str)
        or not HEX.fullmatch(reference)
        or reference + ".json" in references
        or journal != {"settings_ref": reference}
    ):
        raise RefreshRejected("The stored preparation is incomplete or inconsistent.")
    return reference


def preserve(
    root: Path,
    guest: SnapshotGuest,
    request: dict[str, Any],
    before: dict[str, Any],
    new_reference: str | None,
) -> None:
    current_refs = reference_hashes(
        root, first=request["previous_settings_ref"] is None and new_reference is None
    )
    expected_names = set(before["references"])
    if new_reference is not None:
        expected_names.add(new_reference + ".json")
    if (
        credential_state(root, request) != before["credential_file_sha256"]
        or snapshot(guest, request) != before["snapshot"]
        or set(current_refs) != expected_names
        or any(
            current_refs.get(name) != value
            for name, value in before["references"].items()
        )
        or read_private(root, IDENTITY)[1] != request["expected_identity"]
    ):
        raise RefreshRejected("Existing private state or running application changed.")


def public_receipt(
    request: dict[str, Any], reference: str | None, *, created: bool
) -> dict[str, Any]:
    return {
        "status": "PASS",
        "action": request["action"],
        "role": request["expected_identity"]["role"],
        "run_id": request["run_id"],
        "created": created,
        "settings_ref": reference,
        "identity_verified": True,
        "application_settings_unchanged": True,
        "credentials_unchanged": True,
        "previous_references_unchanged": True,
        "active_authorizations": 0,
        "credential_exported": False,
        "login_or_business_execution": False,
    }


def run_refresh(
    request: dict[str, Any],
    root: Path,
    identity: dict[str, Any],
    guest: SnapshotGuest,
) -> dict[str, Any]:
    return run_with_loader(request, root, lambda: (identity, guest))


def run_with_loader(
    request: dict[str, Any],
    root: Path,
    loader: Callable[[], tuple[dict[str, Any], SnapshotGuest]],
) -> dict[str, Any]:
    """Load reviewed runtime code only while the exclusive maintenance lock is held.

    The trusted runner's loader checks the installed bundle and observes the actual
    guest identity; it must not install code or authorize a business operation.
    """
    request = validate_request(request)
    # Fail before exclusive() can provision lock files when no reviewed hold exists.
    helper_gate.require_hold(
        root,
        request["run_id"],
        request["expected_identity"],
        request["previous_bundle_sha256"],
        request["expected_identity"]["bundle_sha256"],
    )
    with helper_gate.exclusive(root):
        helper_gate.require_hold(
            root,
            request["run_id"],
            request["expected_identity"],
            request["previous_bundle_sha256"],
            request["expected_identity"]["bundle_sha256"],
        )
        identity, guest = loader()
        if validate_identity(identity) != request["expected_identity"]:
            raise RefreshRejected("The actual guest differs from the reviewed edge.")
        return _run_locked(request, root, guest)


def _run_locked(
    request: dict[str, Any], root: Path, guest: SnapshotGuest
) -> dict[str, Any]:
    if read_private(root, IDENTITY)[1] != request["expected_identity"]:
        raise RefreshRejected("The installed guest identity changed.")
    current = snapshot(guest, request)
    old_reference(root, request, current)
    original_credentials = credential_state(root, request)
    first = request["previous_settings_ref"] is None
    references = reference_hashes(root, first=first)
    if first and references and request["action"] != "verify":
        raise RefreshRejected(
            "Preserve existing references. First enrollment is no longer allowed."
        )
    work_name = STATE + "/" + request["run_id"]
    work = secure_path(root, work_name)
    if request["action"] == "inspect":
        result = public_receipt(request, None, created=False)
        result["preparation_present"] = work.exists()
        result["mutated"] = False
        return result
    if request["action"] == "verify":
        _, intent = read_private(root, work_name + "/intent.json")
        _, journal = read_private(root, work_name + "/reference.json")
        _, completed = read_private(root, work_name + "/receipt.json")
        reference = completed_reference(request, intent, journal, completed)
        preserve(root, guest, request, intent, reference)
        verify_created(root, guest, request, reference)
        return public_receipt(request, reference, created=False)
    if work.exists():
        raise RefreshRejected(
            "Preserve previous or incomplete refresh; inspect before retry."
        )
    before = {
        "binding": binding(request),
        "snapshot": current,
        "credential_file_sha256": original_credentials,
        "references": references,
    }
    # A created work directory is a durable no-retry fence, even if intent storage fails.
    work.mkdir(parents=True, mode=0o700, exist_ok=False)
    try:
        secure_path(root, work_name)
        fsync_directory(work.parent)
        write_exclusive(work / "intent.json", before)
        preserve(root, guest, request, before, None)
        if request["expected_identity"]["role"] == "app-03":
            directory = secure_path(root, REFERENCES)
            directory.mkdir(mode=0o700, exist_ok=True)
            reference = secrets.token_hex(32)
            write_exclusive(
                secure_path(root, REFERENCES + "/" + reference + ".json"),
                app_record(request, reference, current),
            )
        else:
            reference = guest.prepare_settings_reference()
        if (
            not isinstance(reference, str)
            or not HEX.fullmatch(reference)
            or reference + ".json" in references
        ):
            raise RefreshRejected("The new reference was not confirmed.")
        # Persist the directory entry before recording successful reference creation.
        fsync_directory(secure_path(root, REFERENCES))
        write_exclusive(work / "reference.json", {"settings_ref": reference})
        preserve(root, guest, request, before, reference)
        verify_created(root, guest, request, reference)
        result = public_receipt(request, reference, created=True)
        write_exclusive(
            work / "receipt.json",
            {
                "binding": binding(request),
                "settings_ref": reference,
                "status": "complete",
            },
        )
        return result
    except BaseException:
        raise RefreshUncertain(
            "Reference preparation requires reconciliation; do not retry."
        ) from None
