"""Guest-local helper replacement with preserved originals and explicit recovery.

This module is deliberately outside the replaceable helper bundle. It never
opens SSH, restarts a service, invokes Docker mutations, or removes a tree.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import stat
import subprocess
import tarfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any
from uuid import UUID, uuid4

TREE = "/opt/campus-meals/remote"
IDENTITY = "/etc/campus-meals/remote/identity.json"
STATE = "/var/lib/campus-meals/helper-updates"
REFERENCES = "/var/lib/campus-meals/remote/settings-references"
CREDENTIALS = "/etc/campus-meals/remote/release-business.json"
ROLES = {"ops-01", "db-primary", "db-replica", "edge-app-01", "edge-app-02", "app-03"}
EDGES = {"edge-app-01", "edge-app-02"}
HEX = re.compile(r"[a-f0-9]{64}")
RUN = re.compile(r"helper-update-[a-z0-9][a-z0-9-]{7,63}")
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
MAX_ARCHIVE = 8 * 1024**2
MAX_TOTAL = 16 * 1024**2
MAX_FILE = 2 * 1024**2
MAX_FILES = 250


class UpdateError(RuntimeError):
    """A checked rejection before changing the active installation."""


class UpdateUncertain(BaseException):
    """Keep every hold and artifact; do not retry or recover automatically."""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_object(data: bytes) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise UpdateError("Duplicate JSON field")
            result[key] = value
        return result

    value = json.loads(data, object_pairs_hook=pairs)
    if not isinstance(value, dict):
        raise UpdateError("Expected a JSON object")
    return value


def secure(root: Path, absolute: str, *, file: bool = False) -> Path:
    if not absolute.startswith("/"):
        raise UpdateError("Only fixed absolute guest paths are allowed")
    path = root / absolute.lstrip("/")
    if not path.is_relative_to(root):
        raise UpdateError("Guest path escaped its root")
    for candidate in (path, *path.parents):
        if not candidate.is_relative_to(root):
            break
        if candidate.is_symlink() or candidate.is_junction():
            raise UpdateError("Linked guest paths are forbidden")
        if candidate.exists():
            meta = candidate.stat()
            if os.name != "nt" and (meta.st_uid != 0 or meta.st_mode & 0o022):
                raise UpdateError("Guest paths must be root controlled")
    if file:
        meta = path.stat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            raise UpdateError("Expected a non-linked regular file")
    return path


def public_name(name: str) -> bool:
    path = PurePosixPath(name)
    if (
        not name
        or path.is_absolute()
        or path.as_posix() != name
        or any(part in {"", ".", ".."} for part in name.split("/"))
        or any(re.fullmatch(r"[A-Za-z0-9_.-]+", part) is None for part in path.parts)
        or "\\" in name
        or ":" in name
    ):
        return False
    if name == "bundle-manifest.json":
        return True
    if name == "deploy/maintenance/helper_gate.py":
        return True
    prefixes = (
        "deploy/remote/",
        "deploy/p4/",
        "deploy/p5/",
        "deploy/p7/",
        "deploy/p8/",
        "recovery/",
    )
    if not name.startswith(prefixes) or any(
        part.startswith(".") for part in path.parts
    ):
        return False
    if path.suffix == ".sql":
        return name in {
            "recovery/counts.sql",
            "recovery/fixture.sql",
            "recovery/verify-ledger.sql",
        }
    return path.suffix in {".py", ".sh", ".yaml", ".yml", ".in"}


def manifest_files(data: bytes, expected_hash: str) -> dict[str, str]:
    if sha(data) != expected_hash:
        raise UpdateError("The reviewed bundle manifest changed")
    manifest = json_object(data)
    hashes = manifest.get("files")
    if (
        set(manifest) != {"format", "files"}
        or type(manifest["format"]) is not int
        or manifest["format"] != 1
        or not isinstance(hashes, dict)
        or not 1 <= len(hashes) <= MAX_FILES
        or len({name.casefold() for name in hashes}) != len(hashes)
        or not {"deploy/remote/guest.py", "deploy/remote/core.py"} <= hashes.keys()
        or any(
            not public_name(name)
            or name == "bundle-manifest.json"
            or not isinstance(value, str)
            or HEX.fullmatch(value) is None
            for name, value in hashes.items()
        )
    ):
        raise UpdateError("The helper manifest is outside its public scope")
    return dict(hashes)


def unpack(data: bytes, archive_hash: str, bundle_hash: str) -> dict[str, bytes]:
    if (
        not isinstance(data, bytes)
        or len(data) > MAX_ARCHIVE
        or sha(data) != archive_hash
    ):
        raise UpdateError("Unreviewed or oversized helper archive")
    files: dict[str, bytes] = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            if (
                not member.isfile()
                or not public_name(member.name)
                or member.name in files
                or member.size < 0
                or member.size > MAX_FILE
                or member.mode != 0o444
                or member.uid != 0
                or member.gid != 0
                or len(files) >= MAX_FILES + 1
            ):
                raise UpdateError("Unsafe helper archive member")
            total += member.size
            if total > MAX_TOTAL:
                raise UpdateError("Expanded helper archive exceeds its limit")
            reader = archive.extractfile(member)
            if reader is None:
                raise UpdateError("Unreadable helper archive member")
            content = reader.read(MAX_FILE + 1)
            if len(content) != member.size:
                raise UpdateError("Truncated helper archive")
            files[member.name] = content
    hashes = manifest_files(files.get("bundle-manifest.json", b""), bundle_hash)
    if set(files) != set(hashes) | {"bundle-manifest.json"} or any(
        sha(files[name]) != value for name, value in hashes.items()
    ):
        raise UpdateError("Helper archive source set or content differs")
    return files


def checked_tree(root: Path, absolute: str, bundle_hash: str) -> dict[str, bytes]:
    tree = secure(root, absolute)
    if os.name != "nt" and stat.S_IMODE(tree.stat().st_mode) != 0o755:
        raise UpdateError("Unexpected helper directory mode")
    manifest_path = secure(root, absolute + "/bundle-manifest.json", file=True)
    hashes = manifest_files(manifest_path.read_bytes(), bundle_hash)
    directories = {
        parent.as_posix()
        for name in hashes
        for parent in PurePosixPath(name).parents
        if parent.as_posix() != "."
    }
    cache_directories = {
        (PurePosixPath(name).parent / "__pycache__").as_posix()
        for name in hashes
        if name.endswith(".py")
    }
    files: dict[str, bytes] = {}
    total = 0
    for candidate in tree.rglob("*"):
        relative = candidate.relative_to(tree).as_posix()
        secure(root, absolute + "/" + relative)
        if candidate.is_dir():
            if relative not in directories | cache_directories:
                raise UpdateError("Unexpected installed helper directory")
            if os.name != "nt" and stat.S_IMODE(candidate.stat().st_mode) != 0o755:
                raise UpdateError("Unexpected helper directory mode")
            continue
        path = secure(root, absolute + "/" + relative, file=True)
        cache = derived_cache(relative, hashes)
        override = relative == "release-override.json"
        if (
            relative not in set(hashes) | {"bundle-manifest.json"}
            and not cache
            and not override
        ):
            raise UpdateError("Unexpected installed helper file")
        meta = path.stat()
        allowed_modes = {0o600} if override else {0o444, 0o644} if cache else {0o444}
        if meta.st_size > MAX_FILE or (
            os.name != "nt" and stat.S_IMODE(meta.st_mode) not in allowed_modes
        ):
            raise UpdateError("Installed helper permissions or size differ")
        total += meta.st_size
        if total > MAX_TOTAL or len(files) >= MAX_FILES * 4:
            raise UpdateError("Installed helper tree exceeds its bound")
        files[relative] = path.read_bytes()
        if override:
            validate_release_override(files[relative])
    if not set(hashes) | {"bundle-manifest.json"} <= set(files) or any(
        sha(files[name]) != value for name, value in hashes.items()
    ):
        raise UpdateError("Installed helper source set or content differs")
    return files


def validate_release_override(data: bytes) -> None:
    """Preserve only the existing C image/version record, never arbitrary Compose."""
    try:
        value = json_object(data)
        web = value["services"]["web"]
        image = web["image"]
        version = web["environment"]["APP_VERSION"]
    except (KeyError, TypeError, ValueError):
        raise UpdateError("Invalid existing C release override") from None
    if (
        value
        != {
            "services": {
                "web": {"image": image, "environment": {"APP_VERSION": version}}
            }
        }
        or not isinstance(image, str)
        or re.fullmatch(r"sha256:[a-f0-9]{64}", image) is None
        or not isinstance(version, str)
        or re.fullmatch(r"p4-[a-f0-9]{16}", version) is None
    ):
        raise UpdateError("Invalid existing C release override")


def derived_cache(name: str, public_files: dict[str, str]) -> bool:
    """Only regular CPython cache names for declared source paths are retained."""
    path = PurePosixPath(name)
    if path.parent.name != "__pycache__":
        return False
    match = re.fullmatch(r"(.+)\.cpython-[0-9]{2,3}(?:\.opt-[0-2])?\.pyc", path.name)
    if match is None:
        return False
    return (path.parent.parent / (match[1] + ".py")).as_posix() in public_files


def verify_original_files(files: dict[str, bytes], before: dict[str, Any]) -> None:
    if {name: sha(data) for name, data in files.items()} != before["original_files"]:
        raise UpdateError("Preserved original helper bytes changed")


def fsync_directory(path: Path) -> None:
    if os.name != "nt":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def write_new(path: Path, data: bytes, mode: int) -> None:
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode
    )
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)
    fsync_directory(path.parent)


def save_state(path: Path, value: dict[str, Any]) -> None:
    part = path.with_name(path.name + "." + uuid4().hex + ".part")
    write_new(
        part,
        (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode(),
        0o600,
    )
    os.replace(part, path)
    fsync_directory(path.parent)


def write_tree(root: Path, absolute: str, files: dict[str, bytes]) -> None:
    tree = secure(root, absolute)
    tree.mkdir(mode=0o755, exist_ok=False)
    for name, data in files.items():
        path = secure(root, absolute + "/" + name)
        path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
        write_new(path, data, 0o600 if name == "release-override.json" else 0o444)
    fsync_directory(tree)


def validate(request: object) -> dict[str, Any]:
    fields = {
        "format",
        "action",
        "run_id",
        "expected_identity",
        "old_bundle_sha256",
        "new_bundle_sha256",
        "archive_sha256",
    }
    if not isinstance(request, dict) or set(request) != fields:
        raise UpdateError("Use the exact reviewed helper update request")
    if (
        type(request["format"]) is not int
        or request["format"] != 1
        or request["action"]
        not in {"inspect", "stage", "activate", "verify", "restore"}
        or not isinstance(request["run_id"], str)
        or len(request["run_id"]) > 64
        or RUN.fullmatch(request["run_id"]) is None
        or any(
            not isinstance(request[name], str) or HEX.fullmatch(request[name]) is None
            for name in ("old_bundle_sha256", "new_bundle_sha256", "archive_sha256")
        )
        or request["old_bundle_sha256"] == request["new_bundle_sha256"]
    ):
        raise UpdateError("The helper update is outside its reviewed scope")
    identity = request["expected_identity"]
    if (
        not isinstance(identity, dict)
        or set(identity) != IDENTITY_FIELDS
        or any(not isinstance(value, str) or not value for value in identity.values())
        or identity["role"] not in ROLES
        or identity["hostname"] != "campus-meals-" + identity["role"]
        or identity["bundle_sha256"] != request["old_bundle_sha256"]
        or re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", identity["instance_id"]) is None
    ):
        raise UpdateError("Use the exact old project guest identity")
    try:
        for name in ("account_id", "zone_id", "network_id", "vm_id"):
            if str(UUID(identity[name])) != identity[name]:
                raise ValueError
        if not ipaddress.IPv4Address(identity["ip"]).is_private:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise UpdateError("Invalid reviewed project guest identity") from None
    return request


def production_observe(root: Path) -> dict[str, Any]:
    if root != Path("/") or os.name == "nt" or os.geteuid() != 0:
        raise UpdateError("Production observation requires a Linux root guest")

    def read(args: list[str]) -> str:
        result = subprocess.run(
            args, capture_output=True, text=True, timeout=30, check=False
        )
        if result.returncode:
            raise UpdateError("Fixed guest observation failed; output withheld")
        return result.stdout

    addresses = {
        item["local"]
        for row in json.loads(read(["ip", "-j", "-4", "address", "show"]))
        for item in row.get("addr_info", [])
        if item.get("family") == "inet"
    }
    containers = {}
    for identifier in read(["docker", "ps", "-aq"]).split():
        if re.fullmatch(r"[a-f0-9]{12,64}", identifier) is None:
            raise UpdateError("Invalid observed container identity")
        containers[identifier] = read(
            [
                "docker",
                "inspect",
                "--format",
                "{{.Id}}|{{.Image}}|{{.State.StartedAt}}|{{.RestartCount}}|{{.State.Status}}",
                identifier,
            ]
        ).strip()
    return {
        "hostname": socket.gethostname().split(".")[0],
        "instance_id": secure(root, "/var/lib/cloud/data/instance-id", file=True)
        .read_text()
        .strip(),
        "addresses": sorted(addresses),
        "boot_id": secure(root, "/proc/sys/kernel/random/boot_id", file=True)
        .read_text()
        .strip(),
        "containers": containers,
    }


def private_file(root: Path, absolute: str) -> bytes:
    path = secure(root, absolute, file=True)
    if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) != 0o600:
        raise UpdateError("Expected a root-private regular file")
    return path.read_bytes()


def protected_path(root: Path, absolute: str, role: str, *, file: bool = False) -> Path:
    """Accept only the installer's fixed service-owned leaves, never ancestors."""
    owners = {
        ("ops-01", "/etc/campus-meals/observability/admin-password"): 472,
        ("edge-app-01", "/etc/campus-meals/p4/runtime-db"): 65534,
        ("edge-app-02", "/etc/campus-meals/p4/runtime-db"): 65534,
        ("app-03", "/etc/campus-meals/p4/runtime-db"): 65534,
        **{
            (app, "/etc/campus-meals/benchmark/db-password"): 65534
            for app in EDGES | {"app-03"}
        },
    }
    owner = owners.get((role, absolute))
    if owner is None:
        return secure(root, absolute, file=file)
    name = PurePosixPath(absolute)
    parent = secure(root, name.parent.as_posix())
    path = parent / name.name
    if path.is_symlink() or path.is_junction():
        raise UpdateError("Linked service-owned configuration is forbidden")
    if (
        not file
        and not path.exists()
        and absolute == "/etc/campus-meals/benchmark/db-password"
    ):
        return path
    # prepare-cloud.sh sets only the UID on the two original edge hosts.
    groups = {owner}
    if role in EDGES and absolute == "/etc/campus-meals/benchmark/db-password":
        groups.add(0)
    info = path.stat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_size > MAX_FILE
        or (
            os.name != "nt"
            and (
                info.st_uid != owner
                or info.st_gid not in groups
                or stat.S_IMODE(info.st_mode) != 0o400
            )
        )
    ):
        raise UpdateError("Unexpected service-owned configuration metadata")
    return path


def protected_fingerprint(path: Path) -> str:
    info = path.stat()
    metadata = f"{info.st_uid}:{info.st_gid}:{stat.S_IMODE(info.st_mode)}\0".encode()
    return sha(metadata + path.read_bytes())


def protected_files(root: Path, role: str) -> dict[str, str]:
    """Private fingerprints stay only in the guest-private update state."""
    files: dict[str, str] = {}
    paths = [
        "/etc/ssh/sshd_config",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/gshadow",
        "/etc/sudoers",
        "/opt/campus-meals/p4/edge.yaml",
        "/opt/campus-meals/p4/primary.yaml",
    ]
    directories = [
        "/etc/campus-meals/p4",
        "/etc/campus-meals/p5",
        "/etc/campus-meals/p6",
        "/etc/campus-meals/p7",
        "/etc/campus-meals/ingress",
        "/etc/campus-meals/observability",
        "/etc/sudoers.d",
        REFERENCES,
    ]
    if role == "db-replica":
        paths.append("/opt/campus-meals/p7/replica.yaml")
        ram = secure(root, "/run")
        if ram.exists():
            for directory in ram.glob("campus-meals-restore-*"):
                if (
                    re.fullmatch(
                        r"campus-meals-restore-[0-9]{8}T[0-9]{6}Z", directory.name
                    )
                    is None
                ):
                    raise UpdateError("Review unexpected replica recovery RAM path")
                directories.append("/run/" + directory.name)
    if role in EDGES | {"app-03"}:
        paths.extend(
            (
                "/opt/campus-meals/p8/benchmark.yaml",
                "/etc/campus-meals/benchmark/db-password",
                "/etc/campus-meals/remote/e-approved.json",
            )
        )
        if role in EDGES:
            paths.append("/etc/campus-meals/remote/e-ingress-open.conf")
        elif any(
            secure(root, name).exists()
            for name in (
                CREDENTIALS,
                TREE + "/release-override.json",
                "/etc/campus-meals/remote/e-ingress-open.conf",
            )
        ):
            raise UpdateError(
                "App-only maintenance cannot enroll release or ingress state"
            )
    if role in EDGES:
        credential = private_file(root, CREDENTIALS)
        value = json_object(credential)
        if (
            set(value) != {"format", "synthetic_student", "authorizations"}
            or type(value.get("format")) is not int
            or value["format"] != 1
            or value.get("authorizations") != {}
            or not isinstance(value.get("synthetic_student"), dict)
            or value["synthetic_student"].get("synthetic") is not True
        ):
            raise UpdateError("Business authorizations must remain inactive")
        paths.append(CREDENTIALS)
    if role in {"edge-app-01", "edge-app-02"}:
        paths.append(TREE + "/release-override.json")
    for absolute in directories:
        directory = secure(root, absolute)
        if directory.exists():
            for candidate in directory.rglob("*"):
                name = "/" + candidate.relative_to(root).as_posix()
                protected_path(root, name, role)
                if not candidate.is_dir():
                    paths.append(name)
    for name in paths:
        path = protected_path(root, name, role)
        if path.exists():
            path = protected_path(root, name, role, file=True)
            if path.stat().st_size > MAX_FILE:
                raise UpdateError("Protected configuration exceeds its bound")
            if name.startswith(REFERENCES + "/"):
                private_file(root, name)
            files[name] = protected_fingerprint(path)
    key_name = "/home/mealsops/.ssh/authorized_keys"
    key = root / key_name.lstrip("/")
    if key.exists() or key.is_symlink():
        # A normal SSH home is owned by mealsops, not root. It is read-only here
        # and never restored or chmodded by this tool.
        for candidate in (key, *key.parents):
            if not candidate.is_relative_to(root):
                break
            if candidate.is_symlink() or candidate.is_junction():
                raise UpdateError("Linked SSH identity path")
            metadata = candidate.stat()
            if os.name != "nt":
                if metadata.st_mode & 0o022:
                    raise UpdateError("Untrusted SSH identity permissions")
                if metadata.st_uid != 0:
                    import pwd

                    if metadata.st_uid != pwd.getpwnam("mealsops").pw_uid:
                        raise UpdateError("Unexpected SSH identity owner")
        metadata = key.stat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_size > MAX_FILE
        ):
            raise UpdateError("Invalid SSH authorized key file")
        files[key_name] = protected_fingerprint(key)
    return files


def verify_protected(before: dict[str, str], after: dict[str, str]) -> None:
    if any(after.get(name) != value for name, value in before.items()):
        raise UpdateError("Original credentials, references or configuration changed")
    for name in after.keys() - before.keys():
        if (
            not name.startswith(REFERENCES + "/")
            or re.fullmatch(r"[a-f0-9]{64}\.json", name.rsplit("/", 1)[1]) is None
        ):
            raise UpdateError("Unreviewed configuration appeared during maintenance")


def retire_app_reference(
    root: Path, work: Path, state: dict[str, Any], before: dict[str, Any]
) -> None:
    """Quarantine only the E reference created by this exact app-only update."""
    from deploy.maintenance import settings_refresh as refresh

    extra = protected_files(root, "app-03").keys() - before["protected"].keys()
    if not extra:
        return
    folder = refresh.STATE + "/" + state["run_id"]
    intent = json_object(private_file(root, folder + "/intent.json"))
    request = refresh.validate_request({**intent["binding"], "action": "verify"})
    reference = refresh.completed_reference(
        request,
        intent,
        json_object(private_file(root, folder + "/reference.json")),
        json_object(private_file(root, folder + "/receipt.json")),
    )
    name = REFERENCES + "/" + reference + ".json"
    retired = work / "retired-e-reference.json"
    if (
        request["run_id"] != state["run_id"]
        or request["expected_identity"] != state["new_identity"]
        or request["previous_bundle_sha256"] != state["old_identity"]["bundle_sha256"]
        or extra != {name}
        or retired.exists()
        or retired.is_symlink()
        or json_object(private_file(root, name))
        != refresh.app_record(request, reference, intent["snapshot"])
    ):
        raise UpdateError("Cannot attribute the new E reference to this update.")
    original = secure(root, name, file=True)
    original.rename(retired)
    fsync_directory(work)
    fsync_directory(original.parent)


def verify_observation(observed: dict[str, Any], identity: dict[str, Any]) -> None:
    if (
        observed.get("hostname") != identity["hostname"]
        or observed.get("instance_id") != identity["instance_id"]
        or identity["ip"] not in observed.get("addresses", [])
    ):
        raise UpdateError("The live guest is not the reviewed target")
    if (
        not isinstance(observed.get("boot_id"), str)
        or not observed["boot_id"]
        or not isinstance(observed.get("containers"), dict)
    ):
        raise UpdateError("The live guest observation is incomplete")


@contextmanager
def maintenance_guard(root: Path, request: dict[str, Any]) -> Iterator[None]:
    """The caller's active maintenance fence must be verified independently."""
    from deploy.maintenance.helper_gate import begin_hold, exclusive, require_hold

    arguments = (
        root,
        request["run_id"],
        request["expected_identity"],
        request["old_bundle_sha256"],
        request["new_bundle_sha256"],
    )
    if request["action"] == "inspect":
        if secure(
            root, "/var/lib/campus-meals/remote/helper-maintenance.json"
        ).exists():
            require_hold(*arguments)
        elif secure(root, "/var/lib/campus-meals/remote/operation.lock").exists():
            raise UpdateError("Another or unresolved operation owns the guest")
        yield
        return
    with exclusive(root):
        if request["action"] == "stage":
            begin_hold(*arguments)
        else:
            require_hold(*arguments)
        yield


def execute(
    request: dict[str, Any],
    archive: bytes | None,
    *,
    root: Path = Path("/"),
    observer: Callable[[Path], dict[str, Any]] = production_observe,
) -> dict[str, Any]:
    """Only explicitly reviewed, locally fenced guest work enters this function."""
    request = validate(request)
    root = root.absolute()
    old_identity = request["expected_identity"]
    new_identity = {**old_identity, "bundle_sha256": request["new_bundle_sha256"]}
    role = old_identity["role"]
    observed = observer(root)
    verify_observation(observed, old_identity)
    work_name = STATE + "/" + request["run_id"]
    work = secure(root, work_name)
    tree = secure(root, TREE)
    identity_path = secure(root, IDENTITY, file=True)
    current_identity = json_object(private_file(root, IDENTITY))
    action = request["action"]
    proposed = (
        unpack(archive, request["archive_sha256"], request["new_bundle_sha256"])
        if archive is not None
        else None
    )
    if action in {"inspect", "stage"} and proposed is None:
        raise UpdateError("The reviewed public archive is required")
    if current_identity not in (old_identity, new_identity):
        raise UpdateError("Installed identity differs from the reviewed old/new state")
    with maintenance_guard(root, request):
        current_identity = json_object(private_file(root, IDENTITY))
        if current_identity not in (old_identity, new_identity):
            raise UpdateError("Installed identity changed while acquiring the hold")
        observed = observer(root)
        verify_observation(observed, old_identity)
        if action == "inspect":
            checked_tree(root, TREE, current_identity["bundle_sha256"])
            protected_files(root, role)
            return {
                "status": "PASS",
                "action": action,
                "role": role,
                "mutated": False,
                "run_present": work.exists(),
            }
        if action == "stage":
            if current_identity != old_identity or work.exists():
                raise UpdateError("Preserve existing or incomplete update evidence")
            assert proposed is not None
            old_files = checked_tree(root, TREE, request["old_bundle_sha256"])
            if "release-override.json" in old_files:
                if role not in {"edge-app-01", "edge-app-02"}:
                    raise UpdateError("Only app guests may retain a C release override")
                proposed = {
                    **proposed,
                    "release-override.json": old_files["release-override.json"],
                }
            protected = protected_files(root, role)
            before: dict[str, Any] = {
                "observation": observed,
                "protected": protected,
                "original_files": {name: sha(data) for name, data in old_files.items()},
                "original_identity_sha256": sha(identity_path.read_bytes()),
            }
            state = {
                "format": 1,
                "run_id": request["run_id"],
                "old_identity": old_identity,
                "new_identity": new_identity,
                "archive_sha256": request["archive_sha256"],
                "status": "staging",
            }
            try:
                work.mkdir(parents=True, mode=0o700, exist_ok=False)
                work.chmod(0o700)
                write_new(
                    work / "before.json",
                    json.dumps(before, sort_keys=True).encode(),
                    0o600,
                )
                write_new(work / "old-identity.json", identity_path.read_bytes(), 0o600)
                save_state(work / "state.json", state)
                write_tree(root, work_name + "/backup-tree", old_files)
                verify_original_files(
                    checked_tree(
                        root, work_name + "/backup-tree", request["old_bundle_sha256"]
                    ),
                    before,
                )
                write_tree(root, work_name + "/candidate-tree", proposed)
                checked_tree(
                    root, work_name + "/candidate-tree", request["new_bundle_sha256"]
                )
                if observer(root) != observed:
                    raise UpdateError("Guest runtime changed during staging")
                verify_protected(protected, protected_files(root, role))
                state["status"] = "staged"
                save_state(work / "state.json", state)
            except BaseException:
                raise UpdateUncertain(
                    "Staging outcome requires inspection; maintenance hold retained"
                ) from None
        else:
            state = json_object(private_file(root, work_name + "/state.json"))
            expected = {
                "run_id": request["run_id"],
                "old_identity": old_identity,
                "new_identity": new_identity,
                "archive_sha256": request["archive_sha256"],
            }
            if any(state.get(key) != value for key, value in expected.items()):
                raise UpdateError("The update run belongs to another review")
            before = json_object(private_file(root, work_name + "/before.json"))
            if observer(root) != before["observation"]:
                raise UpdateError("Guest runtime differs from the protected baseline")
            verify_protected(before["protected"], protected_files(root, role))
            original_identity = private_file(root, work_name + "/old-identity.json")
            if (
                json_object(original_identity) != old_identity
                or sha(original_identity) != before["original_identity_sha256"]
            ):
                raise UpdateError("The saved original identity changed")
            if action == "verify":
                expected_identity = (
                    new_identity
                    if state["status"] == "active"
                    else old_identity
                    if state["status"] == "restored"
                    else None
                )
                if expected_identity is None or current_identity != expected_identity:
                    raise UpdateError("The update is not in a completed state")
                live_files = checked_tree(
                    root, TREE, expected_identity["bundle_sha256"]
                )
                if (
                    state["status"] == "active"
                    or {name: sha(data) for name, data in live_files.items()}
                    != before["original_files"]
                ):
                    verify_original_files(
                        checked_tree(
                            root,
                            work_name + "/backup-tree",
                            request["old_bundle_sha256"],
                        ),
                        before,
                    )
            elif action == "activate":
                if state["status"] != "staged" or current_identity != old_identity:
                    raise UpdateError("Activation needs the original staged state")
                verify_original_files(
                    checked_tree(root, TREE, request["old_bundle_sha256"]), before
                )
                verify_original_files(
                    checked_tree(
                        root, work_name + "/backup-tree", request["old_bundle_sha256"]
                    ),
                    before,
                )
                checked_tree(
                    root, work_name + "/candidate-tree", request["new_bundle_sha256"]
                )
                if (work / "retired-tree").exists():
                    raise UpdateError("Preserve the previous replacement outcome")
                try:
                    state["status"] = "activating"
                    save_state(work / "state.json", state)
                    os.rename(tree, work / "retired-tree")
                    os.rename(work / "candidate-tree", tree)
                    fsync_directory(tree.parent)
                    save_state(identity_path, new_identity)
                    checked_tree(root, TREE, request["new_bundle_sha256"])
                    verify_protected(before["protected"], protected_files(root, role))
                    if observer(root) != before["observation"]:
                        raise UpdateError("Guest runtime changed during activation")
                    state["status"] = "active"
                    save_state(work / "state.json", state)
                except BaseException:
                    raise UpdateUncertain(
                        "Activation outcome requires inspection; do not retry automatically"
                    ) from None
            elif action == "restore":
                if state["status"] not in {
                    "staging",
                    "staged",
                    "activating",
                    "active",
                    "restoring",
                }:
                    raise UpdateError(
                        "Explicit restoration needs an activated or partial run"
                    )
                if state["status"] in {"staging", "staged"}:
                    if current_identity != old_identity:
                        raise UpdateError(
                            "Staging unexpectedly changed the live identity"
                        )
                    verify_original_files(
                        checked_tree(root, TREE, request["old_bundle_sha256"]), before
                    )
                    try:
                        state["status"] = "restored"
                        save_state(work / "state.json", state)
                    except BaseException:
                        raise UpdateUncertain(
                            "Restoration receipt failed; preserve the maintenance hold"
                        ) from None
                    return {
                        "status": "PASS",
                        "action": action,
                        "role": role,
                        "run_id": request["run_id"],
                        "phase": "restored",
                        "originals_preserved": True,
                        "runtime_unchanged": True,
                        "maintenance_hold_retained": True,
                        "credentials_exported": False,
                        "services_restarted": False,
                    }
                backup = checked_tree(
                    root, work_name + "/backup-tree", request["old_bundle_sha256"]
                )
                verify_original_files(backup, before)
                # Accept only reviewed whole trees, including a missing live tree
                # after the first rename. Never erase an unexpected installation.
                if tree.exists():
                    tree_hash = sha((tree / "bundle-manifest.json").read_bytes())
                    if tree_hash not in {
                        request["old_bundle_sha256"],
                        request["new_bundle_sha256"],
                    }:
                        raise UpdateError("Unexpected live helper prevents restoration")
                    checked_tree(root, TREE, tree_hash)
                if (work / "restored-tree").exists() or (
                    work / "displaced-tree"
                ).exists():
                    raise UpdateError("Inspect the previous restoration outcome")
                try:
                    state["status"] = "restoring"
                    save_state(work / "state.json", state)
                    if role == "app-03":
                        retire_app_reference(root, work, state, before)
                    # Preserve prior caches in backup/retired evidence, but never
                    # execute a copied bytecode cache after restoring public code.
                    restored = {
                        name: data
                        for name, data in backup.items()
                        if "/__pycache__/" not in name
                    }
                    write_tree(root, work_name + "/restored-tree", restored)
                    checked_tree(
                        root, work_name + "/restored-tree", request["old_bundle_sha256"]
                    )
                    if tree.exists():
                        os.rename(tree, work / "displaced-tree")
                    os.rename(work / "restored-tree", tree)
                    fsync_directory(tree.parent)
                    part = identity_path.with_name(
                        identity_path.name + ".restore-" + uuid4().hex + ".part"
                    )
                    write_new(
                        part,
                        private_file(root, work_name + "/old-identity.json"),
                        0o600,
                    )
                    os.replace(part, identity_path)
                    fsync_directory(identity_path.parent)
                    checked_tree(root, TREE, request["old_bundle_sha256"])
                    verify_protected(before["protected"], protected_files(root, role))
                    if observer(root) != before["observation"]:
                        raise UpdateError("Guest runtime changed during restoration")
                    state["status"] = "restored"
                    save_state(work / "state.json", state)
                except BaseException:
                    raise UpdateUncertain(
                        "Restoration outcome requires inspection; preserve all evidence"
                    ) from None
    return {
        "status": "PASS",
        "action": action,
        "role": role,
        "run_id": request["run_id"],
        "phase": state["status"],
        "originals_preserved": True,
        "runtime_unchanged": True,
        "maintenance_hold_retained": True,
        "credentials_exported": False,
        "services_restarted": False,
    }
