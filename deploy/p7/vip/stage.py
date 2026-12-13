"""Standalone reviewed bootstrap: stage a separate VIP bundle, never a service.

Only standard-library imports are allowed here: this file can be sent to the
existing root Python interpreter before the reviewed VIP package is installed.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
import re
import socket
import stat
import subprocess
import tarfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any
from uuid import UUID

PREFIX = "/opt/campus-meals/vip-tools"
LIMIT = 8_000_000
REQUIRED = {
    "deploy/p7/vip/rpc.py",
    "deploy/p7/vip/entry.py",
    "deploy/p7/vip/stage.py",
    "deploy/p7/vip/keepalived.conf.in",
}


class Rejected(ValueError):
    """Fixed rejection; do not include raw command output or packet contents."""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(value: Any) -> str:
    return sha(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    )


def filename(name: str) -> bool:
    return (
        isinstance(name, str)
        and bool(re.fullmatch(r"deploy/[A-Za-z0-9_./-]+", name))
        and PurePosixPath(name).as_posix() == name
        and ".." not in PurePosixPath(name).parts
        and (name.endswith(".py") or name == "deploy/p7/vip/keepalived.conf.in")
    )


def unpack(
    archive: bytes, expected_archive: str, expected_bundle: str
) -> dict[str, bytes]:
    if len(archive) > LIMIT or sha(archive) != expected_archive:
        raise Rejected("Reviewed archive differs or is too large.")
    files: dict[str, bytes] = {}
    size = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        for member in tar:
            size += member.size
            if (
                len(files) >= 300
                or size > LIMIT
                or member.size < 0
                or not member.isfile()
                or not filename(member.name)
                or member.name in files
                or member.pax_headers
            ):
                raise Rejected("Unreviewed archive member.")
            stream = tar.extractfile(member)
            if stream is None:
                raise Rejected("Missing source data.")
            data = stream.read(LIMIT + 1)
            if len(data) != member.size:
                raise Rejected("Incomplete source data.")
            files[member.name] = data
    if (
        not REQUIRED <= files.keys()
        or digest({k: v.hex() for k, v in files.items()}) != expected_bundle
    ):
        raise Rejected("Reviewed source bundle differs.")
    return files


def validate(review: dict[str, Any], now: float) -> None:
    if set(review) != {
        "format",
        "action",
        "role",
        "identity",
        "protected_vm_ids",
        "protected_vm_ids_sha256",
        "boot_sha256",
        "bundle_sha256",
        "archive_sha256",
        "bootstrap_sha256",
        "operator_reviewed",
        "reviewed_epoch",
        "expires_epoch",
        "payload_sha256",
    }:
        raise Rejected("Use the exact staging review.")
    if (
        type(review["format"]) is not int
        or review["format"] != 1
        or review["action"] != "stage"
        or review["role"] not in ("edge-app-01", "edge-app-02")
        or review["operator_reviewed"] is not True
    ):
        raise Rejected("Only explicitly reviewed project edge staging is allowed.")
    identity = review["identity"]
    if (
        set(identity) != {"vm_id", "network_id", "hostname", "ip"}
        or identity["hostname"] != "campus-meals-" + review["role"]
    ):
        raise Rejected("Invalid staging identity.")
    protected = review["protected_vm_ids"]
    if (
        not isinstance(protected, list)
        or not protected
        or not all(isinstance(item, str) for item in protected)
        or len(set(protected)) != len(protected)
        or identity["vm_id"] in protected
        or review["protected_vm_ids_sha256"]
        != hashlib.sha256("\n".join(sorted(protected)).encode("utf-8")).hexdigest()
    ):
        raise Rejected("Use the complete reviewed inventory of protected VMs.")
    for identifier in [identity["vm_id"], identity["network_id"], *protected]:
        if str(UUID(identifier)) != identifier:
            raise Rejected("Canonical resource UUIDs are required.")
    for key in (
        "boot_sha256",
        "bundle_sha256",
        "archive_sha256",
        "bootstrap_sha256",
        "payload_sha256",
    ):
        if not isinstance(review[key], str) or not re.fullmatch(
            r"[a-f0-9]{64}", review[key]
        ):
            raise Rejected("Invalid review fingerprint.")
    if (
        any(
            type(review[k]) not in (int, float) or not math.isfinite(review[k])
            for k in ("reviewed_epoch", "expires_epoch")
        )
        or not review["reviewed_epoch"]
        <= now
        < review["expires_epoch"]
        <= review["reviewed_epoch"] + 3600
        or review["payload_sha256"]
        != digest({k: v for k, v in review.items() if k != "payload_sha256"})
    ):
        raise Rejected("Staging review expired or changed.")


def secure(root: Path, absolute: str) -> Path:
    path = root / absolute.lstrip("/")
    if ".." in Path(absolute).parts or not absolute.startswith("/"):
        raise Rejected("Invalid fixed path.")
    for part in (path, *path.parents):
        if not part.is_relative_to(root):
            break
        if part.is_symlink() or part.is_junction():
            raise Rejected("Linked paths are forbidden.")
        if part.exists() and os.name != "nt":
            info = part.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise Rejected("Root-controlled paths are required.")
    return path


def observed(root: Path) -> dict[str, Any]:
    if root != Path("/") or os.name == "nt" or os.geteuid() != 0:
        raise Rejected("Production staging requires a Linux root guest.")
    identity = json.loads(
        secure(root, "/etc/campus-meals/remote/identity.json").read_bytes()
    )
    value = {key: identity[key] for key in ("vm_id", "network_id", "hostname", "ip")}
    result = subprocess.run(
        ["/usr/sbin/ip", "-j", "-4", "address", "show"],
        capture_output=True,
        timeout=10,
        check=True,
    )
    addresses = {
        a["local"]
        for row in json.loads(result.stdout)
        for a in row.get("addr_info", [])
    }
    if (
        value["hostname"] != socket.gethostname().split(".")[0]
        or value["vm_id"]
        != secure(root, "/var/lib/cloud/data/instance-id").read_text().strip()
        or value["ip"] not in addresses
    ):
        raise Rejected("Live guest identity differs.")
    return {
        "identity": value,
        "boot_sha256": sha(
            secure(root, "/proc/sys/kernel/random/boot_id").read_bytes()
        ),
    }


def attest_bundle(root: Path, bundle: str) -> Path:
    if not re.fullmatch(r"[a-f0-9]{64}", bundle):
        raise Rejected("Invalid bundle identity.")
    path = secure(root, PREFIX + "/" + bundle)
    manifest = json.loads(
        secure(root, PREFIX + "/" + bundle + "/manifest.json").read_bytes()
    )
    if (
        set(manifest) != {"format", "bundle_sha256", "files"}
        or manifest["format"] != 1
        or manifest["bundle_sha256"] != bundle
    ):
        raise Rejected("Invalid installed manifest.")
    files = manifest["files"]
    if not REQUIRED <= files.keys() or not all(filename(n) for n in files):
        raise Rejected("Invalid installed source list.")
    actual = {p.relative_to(path).as_posix() for p in path.rglob("*") if p.is_file()}
    if actual != set(files) | {"manifest.json"}:
        raise Rejected("Unexpected installed source files.")
    contents = {}
    for name, expected in files.items():
        p = secure(root, PREFIX + "/" + bundle + "/" + name)
        info = p.stat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or sha(p.read_bytes()) != expected
        ):
            raise Rejected("Installed source changed.")
        contents[name] = p.read_bytes().hex()
    if digest(contents) != bundle:
        raise Rejected("Installed bundle changed.")
    return path


def _stage(
    review: dict[str, Any],
    archive: bytes,
    bootstrap_sha256: str,
    *,
    root: Path = Path("/"),
    now: float | None = None,
    observation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    validate(review, time.time() if now is None else now)
    files = unpack(archive, review["archive_sha256"], review["bundle_sha256"])
    if (
        bootstrap_sha256 != review["bootstrap_sha256"]
        or sha(files["deploy/p7/vip/stage.py"]) != bootstrap_sha256
    ):
        raise Rejected("Bootstrap source differs from the review.")
    live = observed(root) if observation is None else observation
    if live != {k: review[k] for k in ("identity", "boot_sha256")}:
        raise Rejected("Staging guest or boot changed.")
    for name in (
        "/var/lib/campus-meals/remote/operation.lock",
        "/var/lib/campus-meals/remote/helper-maintenance.json",
    ):
        if secure(root, name).exists():
            raise Rejected("Guest maintenance is active or unresolved.")
    parent = secure(root, PREFIX)
    destination = secure(root, PREFIX + "/" + review["bundle_sha256"])
    temporary = secure(root, PREFIX + "/" + review["bundle_sha256"] + ".staging")
    if destination.exists() or temporary.exists():
        raise Rejected("Preserve existing complete or partial staging.")
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary.mkdir(mode=0o700)
    for name, data in sorted(files.items()):
        path = temporary / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    manifest = {
        "format": 1,
        "bundle_sha256": review["bundle_sha256"],
        "files": {n: sha(v) for n, v in files.items()},
    }
    with (temporary / "manifest.json").open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    (temporary / "manifest.json").chmod(0o600)
    os.rename(temporary, destination)
    attest_bundle(root, review["bundle_sha256"])
    return {
        "status": "PASS",
        "phase": "staged",
        "role": review["role"],
        "bundle_sha256": review["bundle_sha256"],
        "files": len(files),
        "service_changes": 0,
    }


@contextmanager
def exclusive(root: Path) -> Iterator[None]:
    if os.name == "nt":
        raise Rejected("Staging requires POSIX guest locks.")
    import fcntl

    descriptors = []
    try:
        for name in ("helper-maintenance.flock", "business-scope-update.lock"):
            path = secure(root, "/var/lib/campus-meals/remote/" + name)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            descriptors.append(fd)
            info = os.fstat(fd)
            if (
                info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
                or not stat.S_ISREG(info.st_mode)
            ):
                raise Rejected("The existing root-private guest gate is required.")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        for fd in descriptors:
            os.close(fd)


def stage(
    review: dict[str, Any],
    archive: bytes,
    bootstrap_sha256: str,
    *,
    root: Path = Path("/"),
    now: float | None = None,
    observation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    validate(review, time.time() if now is None else now)
    with exclusive(root):
        return _stage(
            review,
            archive,
            bootstrap_sha256,
            root=root,
            now=now,
            observation=observation,
        )


def bootstrap(envelope: dict[str, Any], bootstrap_sha256: str) -> dict[str, Any]:
    if (
        set(envelope) != {"request_id", "review", "archive_base64"}
        or str(UUID(envelope["request_id"])) != envelope["request_id"]
    ):
        raise Rejected("Invalid staging envelope.")
    if (
        not isinstance(envelope["archive_base64"], str)
        or len(envelope["archive_base64"]) > LIMIT * 2
    ):
        raise Rejected("Oversized staging envelope.")
    result = stage(
        envelope["review"],
        base64.b64decode(envelope["archive_base64"], validate=True),
        bootstrap_sha256,
    )
    return {"request_id": envelope["request_id"], "ok": True, "result": result}
