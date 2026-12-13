"""Guest-local C scope activation/revocation; never log in or place orders."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator
from uuid import UUID

from deploy.maintenance import helper_gate, helper_update

BUNDLE = "/opt/campus-meals/remote"
CREDENTIALS = "/etc/campus-meals/remote/release-business.json"
STATE = "/var/lib/campus-meals/remote/business-scopes"
LOCK = "/var/lib/campus-meals/remote/business-scope-update.lock"
RUN = re.compile(r"[a-z0-9][a-z0-9-]{7,63}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
EDGES = {"edge-app-01", "edge-app-02"}
VERSIONS = {"release": "p4-f91b259f74366367", "rollback": "p4-3ab24cba1bff709e"}
IMAGES = {
    VERSIONS[
        "rollback"
    ]: "sha256:4082d0c310fe08a0837b80b76c2c3ab9e59de4ed2a49ffa1c1732e56096ab4a6",
    VERSIONS[
        "release"
    ]: "sha256:37a92b6d763d4c0c36871dfef5b9b3c524881adf9f0daefc4fbf9fd1b87c8c5d",
}
OVERRIDE = "release-override.json"
WEB_FORMAT = (
    "{{json .Image}}\n{{json .State.Running}}\n"
    '{{json (index .Config.Labels "com.docker.compose.project")}}\n'
    '{{json (index .Config.Labels "com.docker.compose.service")}}\n'
    "{{json .Config.User}}\n{{json .HostConfig.Privileged}}\n"
    '{{range .Config.Env}}{{if or (eq (index (split . "=") 0) "APP_VERSION") '
    '(eq (index (split . "=") 0) "APP_NODE")}}{{println .}}{{end}}{{end}}'
)
IDENTITY = {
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
SCOPE = {
    "operation",
    "role",
    "vm_id",
    "version",
    "inventory_id",
    "menu_id",
    "service_date",
    "quantity",
    "max_orders",
    "expires_epoch",
}


class ScopeError(RuntimeError):
    """Only fixed safe reason codes are used."""


def require(value: object, reason: str) -> None:
    if not value:
        raise ScopeError(reason)


def validate_identity(value: object) -> dict[str, Any]:
    require(isinstance(value, dict), "IDENTITY_SHAPE")
    assert isinstance(value, dict)
    require(
        set(value) == IDENTITY
        and all(isinstance(v, str) and v for v in value.values()),
        "IDENTITY_SHAPE",
    )
    require(
        value["role"] in EDGES and HEX.fullmatch(value["bundle_sha256"]),
        "IDENTITY_SCOPE",
    )
    try:
        for key in ("account_id", "zone_id", "network_id", "vm_id", "instance_id"):
            require(str(UUID(value[key])) == value[key], "IDENTITY_UUID")
        address = ipaddress.IPv4Address(value["ip"])
        require(
            any(
                address in ipaddress.IPv4Network(network)
                for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            ),
            "IDENTITY_ADDRESS",
        )
    except (ValueError, TypeError):
        raise ScopeError("IDENTITY_VALUE") from None
    require(value["hostname"] == "campus-meals-" + value["role"], "IDENTITY_HOSTNAME")
    return value


def validate_scope(
    value: object, identity: dict[str, Any], now: float
) -> dict[str, Any]:
    require(isinstance(value, dict), "SCOPE_SHAPE")
    assert isinstance(value, dict)
    require(set(value) == SCOPE, "SCOPE_SHAPE")
    operation = value["operation"]
    require(isinstance(operation, str) and operation in VERSIONS, "SCOPE_OPERATION")
    require(
        value["role"] == identity["role"]
        and value["vm_id"] == identity["vm_id"]
        and value["version"] == VERSIONS[operation],
        "SCOPE_TARGET",
    )
    require(
        all(
            type(value[k]) is int and value[k] > 0 for k in ("inventory_id", "menu_id")
        ),
        "SCOPE_INVENTORY",
    )
    require(
        type(value["quantity"]) is int
        and value["quantity"] == 1
        and type(value["max_orders"]) is int
        and value["max_orders"] == 1,
        "SCOPE_LIMIT",
    )
    expiry = value["expires_epoch"]
    require(
        type(expiry) in (int, float)
        and math.isfinite(expiry)
        and math.isfinite(now)
        and 0 < expiry - now <= 3600,
        "SCOPE_EXPIRY",
    )
    today = (
        datetime.fromtimestamp(now, UTC)
        .astimezone(timezone(timedelta(hours=9)))
        .date()
        .isoformat()
    )
    require(value["service_date"] == today, "SCOPE_DATE")
    return value


def validate_request(value: object, now: float) -> dict[str, Any]:
    require(isinstance(value, dict), "REQUEST_SHAPE")
    assert isinstance(value, dict)
    base = {"format", "action", "run_id", "expected_identity"}
    require(
        value.get("action") in {"inspect", "prepare", "activate", "revoke"},
        "REQUEST_ACTION",
    )
    require(
        set(value) == base | ({"scope"} if value["action"] == "activate" else set()),
        "REQUEST_FIELDS",
    )
    require(type(value["format"]) is int and value["format"] == 1, "REQUEST_FORMAT")
    require(
        isinstance(value["run_id"], str) and RUN.fullmatch(value["run_id"]),
        "REQUEST_RUN",
    )
    identity = validate_identity(value["expected_identity"])
    if value["action"] == "activate":
        validate_scope(value["scope"], identity, now)
    return value


def secure(
    root: Path, absolute: str, *, private: bool = False, directory: bool = False
) -> Path:
    path = root / absolute.lstrip("/")
    require(path.resolve().is_relative_to(root.resolve()), "PATH_ESCAPE")
    for item in (path, *path.parents):
        require(not item.is_symlink() and not item.is_junction(), "PATH_LINK")
        if item.exists():
            meta = item.stat()
            require(
                os.name == "nt" or (meta.st_uid == 0 and not meta.st_mode & 0o022),
                "PATH_OWNERSHIP",
            )
    if private:
        meta = path.stat()
        require(
            stat.S_ISREG(meta.st_mode)
            and (os.name == "nt" or stat.S_IMODE(meta.st_mode) == 0o600)
            and meta.st_nlink == 1,
            "PRIVATE_FILE_MODE",
        )
    if directory:
        meta = path.stat()
        require(
            stat.S_ISDIR(meta.st_mode)
            and (os.name == "nt" or stat.S_IMODE(meta.st_mode) == 0o700),
            "DIRECTORY_MODE",
        )
    return path


def read_bytes(root: Path, name: str) -> bytes:
    path = secure(root, name, private=True)
    require(path.stat().st_size <= 131072, "PRIVATE_FILE_SIZE")
    return path.read_bytes()


def read_json(root: Path, name: str) -> dict[str, Any]:
    value = json.loads(read_bytes(root, name))
    require(isinstance(value, dict), "PRIVATE_RECORD_SHAPE")
    assert isinstance(value, dict)
    return value


def document(raw: bytes) -> dict[str, Any]:
    value = json.loads(raw)
    require(
        isinstance(value, dict)
        and set(value) == {"format", "synthetic_student", "authorizations"},
        "CREDENTIAL_SHAPE",
    )
    require(
        type(value["format"]) is int
        and value["format"] == 1
        and isinstance(value["authorizations"], dict),
        "CREDENTIAL_SHAPE",
    )
    student = value["synthetic_student"]
    require(
        isinstance(student, dict)
        and set(student) == {"id", "username", "password", "synthetic"},
        "SYNTHETIC_SHAPE",
    )
    require(
        type(student["id"]) is int
        and student["id"] > 0
        and student["username"] == "student"
        and student["synthetic"] is True
        and isinstance(student["password"], str)
        and HEX.fullmatch(student["password"]),
        "SYNTHETIC_SCOPE",
    )
    return dict(value)


def encoded(value: dict[str, Any]) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    ).encode()


def fsync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def save(root: Path, name: str, content: bytes) -> None:
    path = secure(root, name)
    descriptor = os.open(
        path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600
    )
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    secure(root, name, private=True)
    fsync_directory(path.parent)


def replace_exact(
    root: Path, expected: bytes, desired: bytes, run_id: str, phase: str
) -> None:
    target = secure(root, CREDENTIALS, private=True)
    require(target.read_bytes() == expected, "CREDENTIAL_CONCURRENT_CHANGE")
    temporary_name = "/etc/campus-meals/remote/.scope-" + run_id + "-" + phase + ".tmp"
    save(root, temporary_name, desired)
    require(read_bytes(root, CREDENTIALS) == expected, "CREDENTIAL_CONCURRENT_CHANGE")
    os.replace(secure(root, temporary_name, private=True), target)
    fsync_directory(target.parent)
    require(read_bytes(root, CREDENTIALS) == desired, "CREDENTIAL_WRITE_UNCONFIRMED")


@contextmanager
def mutation_lock(root: Path) -> Iterator[None]:
    # Same order as helper maintenance: gate, then business-scope lock.
    # Both locks are nonblocking: no reversed acquisition or waiting cycle.
    with helper_gate.file_lock(secure(root, LOCK), shared=False, create=True):
        yield


def receipt(
    request: dict[str, Any], count: int, own: bool, **fields: Any
) -> dict[str, Any]:
    return {
        "status": "PASS",
        "action": request["action"],
        "role": request["expected_identity"]["role"],
        "run_id": request["run_id"],
        "active_authorizations": count,
        "own_scope_present": own,
        "credential_values_or_hashes_exported": False,
        "login_order_or_service_calls": 0,
        **fields,
    }


def _process_locked(
    request: dict[str, Any], root: Path, actual: dict[str, Any], now: float
) -> dict[str, Any]:
    request = validate_request(request, now)
    require(actual == request["expected_identity"], "ACTUAL_IDENTITY_CHANGED")
    run_id = request["run_id"]
    folder = STATE + "/" + run_id
    action = request["action"]
    if action == "inspect":
        before = read_bytes(root, CREDENTIALS)
        current = document(before)
        statuses = {
            key: secure(root, folder + "/" + key + ".json").exists()
            for key in ("prepared", "intent", "activated", "revoke-intent", "revoked")
        }
        require(read_bytes(root, CREDENTIALS) == before, "CREDENTIAL_CONCURRENT_CHANGE")
        return receipt(
            request,
            len(current["authorizations"]),
            run_id in current["authorizations"],
            state=statuses,
            read_only=True,
        )
    with mutation_lock(root):
        current_raw = read_bytes(root, CREDENTIALS)
        current = document(current_raw)
        if action in {"prepare", "activate"}:
            require(current["authorizations"] == {}, "OTHER_OR_EXISTING_SCOPE")
            if secure(root, folder).exists():
                require(action == "activate", "PREVIOUS_RUN_STATE")
                require(
                    {
                        path.name
                        for path in secure(root, folder, directory=True).iterdir()
                    }
                    == {"original.json", "prepared.json"},
                    "PREVIOUS_RUN_STATE",
                )
                require(
                    read_bytes(root, folder + "/original.json") == current_raw,
                    "CREDENTIAL_CONCURRENT_CHANGE",
                )
                prepared = read_json(root, folder + "/prepared.json")
                require(
                    prepared == {"format": 1, "run_id": run_id, "identity": actual},
                    "PREPARED_IDENTITY_CHANGED",
                )
            else:
                parent = secure(root, STATE)
                parent.mkdir(mode=0o700, exist_ok=True)
                secure(root, STATE, directory=True)
                secure(root, folder).mkdir(mode=0o700, exist_ok=False)
                secure(root, folder, directory=True)
                save(root, folder + "/original.json", current_raw)
                save(
                    root,
                    folder + "/prepared.json",
                    encoded({"format": 1, "run_id": run_id, "identity": actual}),
                )
            if action == "prepare":
                return receipt(
                    request,
                    0,
                    False,
                    prepared=True,
                    original_retained_on_guest=True,
                    credentials_preserved=True,
                )
            intent = {
                "format": 1,
                "run_id": run_id,
                "identity": actual,
                "scope": request["scope"],
                "created_epoch": now,
            }
            save(root, folder + "/intent.json", encoded(intent))
            desired = {**current, "authorizations": {run_id: request["scope"]}}
            require(
                desired["synthetic_student"] == current["synthetic_student"],
                "SYNTHETIC_CHANGED",
            )
            replace_exact(root, current_raw, encoded(desired), run_id, "activate")
            save(
                root,
                folder + "/activated.json",
                encoded(
                    {
                        "format": 1,
                        "run_id": run_id,
                        "status": "ACTIVE",
                        "observed_epoch": now,
                    }
                ),
            )
            return receipt(
                request,
                1,
                True,
                original_retained_on_guest=True,
                credentials_preserved=True,
                activation_confirmed=True,
            )
        secure(root, folder, directory=True)
        original_raw = read_bytes(root, folder + "/original.json")
        original = document(original_raw)
        require(original["authorizations"] == {}, "ORIGINAL_SCOPE_NOT_EMPTY")
        intent = read_json(root, folder + "/intent.json")
        require(
            set(intent) == {"format", "run_id", "identity", "scope", "created_epoch"}
            and intent["format"] == 1
            and intent["run_id"] == run_id
            and intent["identity"] == actual,
            "RECORDED_IDENTITY_CHANGED",
        )
        require(type(intent["created_epoch"]) in (int, float), "RECORDED_TIME")
        validate_scope(intent["scope"], actual, intent["created_epoch"])
        activated = read_json(root, folder + "/activated.json")
        require(
            activated
            == {
                "format": 1,
                "run_id": run_id,
                "status": "ACTIVE",
                "observed_epoch": intent["created_epoch"],
            },
            "PARTIAL_ACTIVATION",
        )
        if secure(root, folder + "/revoked.json").exists():
            revoked = read_json(root, folder + "/revoked.json")
            require(
                revoked.get("run_id") == run_id
                and revoked.get("status") == "REVOKED"
                and current_raw == original_raw,
                "REVOKED_STATE_CHANGED",
            )
            return receipt(
                request,
                0,
                False,
                original_bytes_restored=True,
                credentials_preserved=True,
                already_revoked=True,
            )
        desired_active = encoded(
            {**original, "authorizations": {run_id: intent["scope"]}}
        )
        require(current_raw == desired_active, "ACTIVE_DOCUMENT_CHANGED")
        require(
            not secure(root, folder + "/revoke-intent.json").exists(),
            "PARTIAL_REVOCATION",
        )
        save(
            root,
            folder + "/revoke-intent.json",
            encoded({"format": 1, "run_id": run_id, "requested_epoch": now}),
        )
        replace_exact(root, desired_active, original_raw, run_id, "revoke")
        save(
            root,
            folder + "/revoked.json",
            encoded(
                {
                    "format": 1,
                    "run_id": run_id,
                    "status": "REVOKED",
                    "observed_epoch": now,
                }
            ),
        )
        return receipt(
            request,
            0,
            False,
            original_bytes_restored=True,
            credentials_preserved=True,
            already_revoked=False,
        )


def override_pair(raw: bytes) -> tuple[str, str]:
    require(len(raw) <= 4096, "OVERRIDE_SIZE")
    value = helper_update.json_object(raw)
    for version, image in IMAGES.items():
        if value == {
            "services": {
                "web": {"image": image, "environment": {"APP_VERSION": version}}
            }
        }:
            return image, version
    raise ScopeError("OVERRIDE_SCOPE")


def observe_web(root: Path) -> dict[str, str]:
    """Only two non-secret environment entries may cross the Docker boundary."""
    require(
        root == Path("/") and os.name == "posix" and os.geteuid() == 0,
        "GUEST_ROOT_REQUIRED",
    )
    result = subprocess.run(
        [
            "docker",
            "--host",
            "unix:///var/run/docker.sock",
            "container",
            "inspect",
            "--format",
            WEB_FORMAT,
            "campus-meals-web",
        ],
        capture_output=True,
        timeout=20,
        check=False,
        env={
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        },
    )
    require(
        result.returncode == 0 and len(result.stdout) <= 4096,
        "WEB_OBSERVATION_FAILED",
    )
    lines = result.stdout.decode().strip().splitlines()
    require(len(lines) == 8, "WEB_OBSERVATION_SHAPE")
    fields = [json.loads(line) for line in lines[:6]]
    require(
        fields[1] is True
        and fields[2:5] == ["campus-meals-edge", "web", "65534:65534"]
        and fields[5] is False,
        "WEB_OWNERSHIP",
    )
    environment = [line.split("=", 1) for line in lines[6:]]
    require(
        all(len(item) == 2 for item in environment)
        and {item[0] for item in environment} == {"APP_VERSION", "APP_NODE"},
        "WEB_ENVIRONMENT",
    )
    values = dict(environment)
    require(isinstance(fields[0], str), "WEB_OBSERVATION_SHAPE")
    return {
        "image": fields[0],
        "version": values["APP_VERSION"],
        "role": values["APP_NODE"],
    }


def checked_release_tree(root: Path, expected: dict[str, Any]) -> dict[str, bytes]:
    """Keep the immutable source contract, excluding one validated runtime file."""
    override_path = helper_update.secure(root, BUNDLE + "/" + OVERRIDE)
    if not override_path.exists():
        return helper_update.checked_tree(root, BUNDLE, expected["bundle_sha256"])
    raw = helper_update.private_file(root, BUNDLE + "/" + OVERRIDE)
    image, version = override_pair(raw)
    tree = helper_update.secure(root, BUNDLE)
    require(
        os.name == "nt" or stat.S_IMODE(tree.stat().st_mode) == 0o755,
        "BUNDLE_DIRECTORY_MODE",
    )
    manifest = helper_update.secure(root, BUNDLE + "/bundle-manifest.json", file=True)
    hashes = helper_update.manifest_files(
        manifest.read_bytes(), expected["bundle_sha256"]
    )
    directories = {
        parent.as_posix()
        for name in hashes
        for parent in PurePosixPath(name).parents
        if parent.as_posix() != "."
    }
    caches = {
        (PurePosixPath(name).parent / "__pycache__").as_posix()
        for name in hashes
        if name.endswith(".py")
    }
    files: dict[str, bytes] = {}
    total = len(raw)
    for candidate in tree.rglob("*"):
        relative = candidate.relative_to(tree).as_posix()
        path = helper_update.secure(root, BUNDLE + "/" + relative)
        if relative == OVERRIDE:
            continue
        if path.is_dir():
            require(relative in directories | caches, "BUNDLE_EXTRA_DIRECTORY")
            require(
                os.name == "nt" or stat.S_IMODE(path.stat().st_mode) == 0o755,
                "BUNDLE_DIRECTORY_MODE",
            )
            continue
        path = helper_update.secure(root, BUNDLE + "/" + relative, file=True)
        cache = helper_update.derived_cache(relative, hashes)
        require(
            relative in set(hashes) | {"bundle-manifest.json"} or cache,
            "BUNDLE_EXTRA_FILE",
        )
        meta = path.stat()
        require(
            meta.st_size <= helper_update.MAX_FILE
            and (
                os.name == "nt"
                or stat.S_IMODE(meta.st_mode) in ({0o444, 0o644} if cache else {0o444})
            ),
            "BUNDLE_FILE_MODE_OR_SIZE",
        )
        total += meta.st_size
        require(
            total <= helper_update.MAX_TOTAL
            and len(files) < helper_update.MAX_FILES * 4,
            "BUNDLE_SIZE",
        )
        files[relative] = path.read_bytes()
    require(
        set(hashes) | {"bundle-manifest.json"} <= files.keys()
        and helper_update.sha(files["bundle-manifest.json"])
        == expected["bundle_sha256"]
        and all(
            helper_update.sha(files[name]) == digest for name, digest in hashes.items()
        ),
        "BUNDLE_SOURCE_CHANGED",
    )
    require(
        observe_web(root)
        == {"image": image, "version": version, "role": expected["role"]},
        "OVERRIDE_RUNTIME_MISMATCH",
    )
    require(
        helper_update.private_file(root, BUNDLE + "/" + OVERRIDE) == raw,
        "OVERRIDE_CONCURRENT_CHANGE",
    )
    return files


def verified_identity(
    expected: dict[str, Any], root: Path = Path("/")
) -> dict[str, Any]:
    """Verify the exact reviewed installed manifest; never accept a count alone."""
    installed = read_json(root, "/etc/campus-meals/remote/identity.json")
    require(installed == expected, "INSTALLED_IDENTITY_CHANGED")
    files = checked_release_tree(root, expected)
    require(
        {
            "deploy/remote/guest.py",
            "deploy/p4/release_business.py",
            "deploy/maintenance/helper_gate.py",
        }
        <= files.keys(),
        "BUNDLE_MEMBERS",
    )
    helper_update.verify_observation(helper_update.production_observe(root), expected)
    return dict(installed)


def run_with_loader(
    request: dict[str, Any],
    root: Path,
    loader: Callable[[], dict[str, Any]],
    *,
    now: float | None = None,
) -> dict[str, Any]:
    observed = time.time() if now is None else now
    request = validate_request(request, observed)
    with helper_gate.shared(root):
        # Check the installed identity and complete tree only after the shared gate.
        actual = loader()
        require(actual == request["expected_identity"], "ACTUAL_IDENTITY_CHANGED")
        return _process_locked(request, root, actual, observed)


def process(
    request: dict[str, Any], root: Path, actual: dict[str, Any], now: float
) -> dict[str, Any]:
    """Synthetic adapter; production supplies the verified loader instead."""
    return run_with_loader(request, root, lambda: actual, now=now)


def main(request: object = None) -> int:
    try:
        require(os.name == "posix" and os.geteuid() == 0, "GUEST_ROOT_REQUIRED")
        if request is None:
            raw = sys.stdin.buffer.read(65537)
            require(len(raw) <= 65536, "REQUEST_TOO_LARGE")
            request = json.loads(raw)
        now = time.time()
        checked = validate_request(request, now)
        result = run_with_loader(
            checked,
            Path("/"),
            lambda: verified_identity(checked["expected_identity"]),
            now=now,
        )
    except Exception as error:
        result = {
            "status": "STOPPED",
            "reason": str(error)
            if isinstance(error, ScopeError)
            else "PRIVATE_DETAILS_WITHHELD",
            "reconciliation_required": True,
            "automatic_retry": False,
            "credential_values_or_hashes_exported": False,
            "login_order_or_service_calls": 0,
        }
    result["observed_utc"] = datetime.now(UTC).isoformat()
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main(globals().get("REQUEST")))
