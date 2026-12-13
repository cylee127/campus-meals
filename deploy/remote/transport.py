"""Explicit SSH transport; the default mode cannot launch a process."""

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from deploy.remote.core import (
    ROLES,
    RemoteError,
    RemoteUncertain,
    atomic_json,
    private_path,
    validate_inventory,
)

GUEST_COMMAND = (
    "sudo -n /usr/bin/python3 -I -B /opt/campus-meals/remote/deploy/remote/guest.py"
)
Runner = Callable[..., subprocess.CompletedProcess[str]]


def ssh_runtime() -> tuple[str, dict[str, str]]:
    """Select compatible child tools without changing the caller's environment."""
    environment = dict(os.environ)
    if sys.platform != "win32":
        return "ssh", environment

    candidates: list[Path] = []
    bash = shutil.which("bash")
    git = shutil.which("git")
    if bash:
        directory = Path(bash).resolve().parent
        if directory.name == "bin" and directory.parent.name == "usr":
            candidates.append(directory)
    if git:
        directory = Path(git).resolve().parent
        if directory.name in {"cmd", "bin"}:
            root = directory.parent
            if root.name in {"mingw64", "mingw32"}:
                root = root.parent
            candidates.append(root / "usr" / "bin")
    for directory in candidates:
        root = directory.parent.parent
        git_files = (root / "cmd" / "git.exe", root / "bin" / "git.exe")
        if not any(path.is_file() for path in git_files) or not all(
            (directory / name).is_file()
            for name in ("bash.exe", "ssh.exe", "msys-2.0.dll")
        ):
            continue
        environment["SHELL"] = "/usr/bin/bash"
        environment["PATH"] = (
            directory.as_posix() + os.pathsep + environment.get("PATH", "")
        )
        return (directory / "ssh.exe").as_posix(), environment
    raise RemoteError("Use an installed Git Bash bash/ssh runtime on Windows.")


def quoted_path(path: Path) -> str:
    value = private_path(path).as_posix()
    if any(char in value for char in ('"', "\n", "\r", "\x00")):
        raise RemoteError("Unsafe SSH configuration path.")
    return '"' + value + '"'


def connection_texts(
    inventory: dict[str, Any],
    directory: Path,
    *,
    user: str,
    bastion_host: str,
    identity_file: Path,
) -> tuple[str, str]:
    """Render only fixed directives; never trust hand-written SSH directives."""
    inventory = validate_inventory(inventory)
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
        raise RemoteError("Invalid SSH account name.")
    try:
        bastion = ipaddress.IPv4Address(bastion_host)
    except ipaddress.AddressValueError:
        raise RemoteError("Use the reviewed Source NAT IPv4 address.") from None
    if bastion.is_unspecified or bastion.is_loopback or bastion.is_multicast:
        raise RemoteError("Invalid Source NAT address.")
    directory = private_path(directory)
    key_path = quoted_path(identity_file)
    known_hosts = directory / "known_hosts"
    lines = [
        "Host *",
        "    BatchMode yes",
        "    StrictHostKeyChecking yes",
        "    IdentitiesOnly yes",
        "    PasswordAuthentication no",
        "    KbdInteractiveAuthentication no",
        "    RequestTTY no",
        "    PermitLocalCommand no",
        "    ClearAllForwardings yes",
        "    ControlMaster no",
        "    ControlPath none",
        "    ConnectTimeout 6",
        "    ServerAliveInterval 5",
        "    ServerAliveCountMax 2",
        "    GlobalKnownHostsFile /dev/null",
        f"    UserKnownHostsFile {quoted_path(known_hosts)}",
        f"    IdentityFile {key_path}",
        f"    User {user}",
    ]
    pins = []
    for role in (*ROLES, *(("app-03",) if inventory.get("app_count") == 3 else ())):
        host = inventory["hosts"][role]
        alias = f"cm-{role}-{host['vm_id']}"
        pins.append(f"{alias} {host['host_key']}")
        lines += [
            f"Host {role}",
            f"    HostName {bastion if role == 'ops-01' else host['ip']}",
            f"    Port {2201 if role == 'ops-01' else 22}",
            f"    HostKeyAlias {alias}",
        ]
        if role != "ops-01":
            lines.append("    ProxyJump ops-01")
    return "\n".join(lines) + "\n", "\n".join(pins) + "\n"


def prepare_connection(
    inventory: dict[str, Any],
    directory: Path,
    *,
    user: str,
    bastion_host: str,
    identity_file: Path,
) -> Path:
    """Generate private settings and hashes without reading a key or contacting SSH."""
    inventory = validate_inventory(inventory)
    directory = private_path(directory)
    if directory.exists():
        raise RemoteError("Preserve previous connection settings.")
    config_text, pin_text = connection_texts(
        inventory,
        directory,
        user=user,
        bastion_host=bastion_host,
        identity_file=identity_file,
    )
    directory.mkdir(parents=True, mode=0o700)
    for path, text in (
        (directory / "ssh.conf", config_text),
        (directory / "known_hosts", pin_text),
    ):
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
    atomic_json(
        directory / "connection-manifest.json",
        {
            "format": 1,
            "user": user,
            "bastion_host": bastion_host,
            "identity_file": private_path(identity_file).as_posix(),
            "inventory_sha256": hashlib.sha256(
                json.dumps(inventory, sort_keys=True).encode()
            ).hexdigest(),
            "config_sha256": hashlib.sha256(config_text.encode()).hexdigest(),
            "known_hosts_sha256": hashlib.sha256(pin_text.encode()).hexdigest(),
        },
    )
    return directory / "ssh.conf"


class SshTransport:
    """Call only the installed fixed guest dispatcher, with JSON on stdin.

    Config must have been generated and reviewed by prepare_connection. The
    executable branch is intentionally not used by any local integration test.
    """

    def __init__(
        self,
        config: Path,
        *,
        inventory: dict[str, Any] | None = None,
        enabled: bool = False,
        timeout: float = 30.0,
        runner: Runner = subprocess.run,
    ) -> None:
        self.config = private_path(config)
        self.enabled = enabled
        self.inventory = (
            validate_inventory(inventory) if inventory is not None else None
        )
        self.manifest_sha256: str | None = None
        if not 1 <= timeout <= 600:
            raise RemoteError("Use a bounded SSH operation timeout.")
        self.timeout = timeout
        self.runner = runner
        if enabled:
            self.verify_settings()

    def verify_settings(self) -> None:
        if self.inventory is None:
            raise RemoteError("Bind SSH execution to the reviewed inventory.")
        manifest_path = private_path(self.config.parent / "connection-manifest.json")
        pins_path = private_path(self.config.parent / "known_hosts")
        if (
            self.config.name != "ssh.conf"
            or not self.config.is_file()
            or not manifest_path.is_file()
            or not pins_path.is_file()
        ):
            raise RemoteError("Reviewed connection files are missing.")
        manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        if self.manifest_sha256 is not None and self.manifest_sha256 != manifest_hash:
            raise RemoteError("Connection settings changed after review.")
        try:
            value = json.loads(manifest_path.read_text(encoding="utf-8"))
            if (
                set(value)
                != {
                    "format",
                    "user",
                    "bastion_host",
                    "identity_file",
                    "inventory_sha256",
                    "config_sha256",
                    "known_hosts_sha256",
                }
                or value["format"] != 1
            ):
                raise ValueError("Invalid connection manifest")
            texts = connection_texts(
                self.inventory,
                self.config.parent,
                user=value["user"],
                bastion_host=value["bastion_host"],
                identity_file=Path(value["identity_file"]),
            )
        except (OSError, ValueError, TypeError, KeyError):
            raise RemoteError("Invalid reviewed connection manifest.") from None
        if (
            value["inventory_sha256"]
            != hashlib.sha256(
                json.dumps(self.inventory, sort_keys=True).encode()
            ).hexdigest()
        ):
            raise RemoteError("Connection settings belong to another inventory.")
        for path, expected, field in (
            (self.config, texts[0], "config_sha256"),
            (pins_path, texts[1], "known_hosts_sha256"),
        ):
            data = private_path(path).read_bytes()
            if (
                data != expected.encode()
                or hashlib.sha256(data).hexdigest() != value[field]
            ):
                raise RemoteError("SSH configuration or host-key pins changed.")
        self.manifest_sha256 = manifest_hash

    def send(self, role: str, envelope: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled:
            raise RemoteError("SSH execution is disabled; use offline review.")
        if (
            role not in ROLES
            and (
                role != "app-03"
                or not self.inventory
                or self.inventory.get("app_count") != 3
            )
        ) or envelope.get("role") != role:
            raise RemoteError("Unknown SSH target.")
        self.verify_settings()
        request = json.dumps(envelope, ensure_ascii=True, allow_nan=False)
        if len(request) > 1_000_000:
            raise RemoteError("Remote action payload is too large.")
        executable, environment = ssh_runtime()
        command = [executable, "-F", "ssh.conf", "-T", role, GUEST_COMMAND]
        try:
            process = self.runner(
                command,
                input=request,
                text=True,
                capture_output=True,
                timeout=self.timeout,
                check=False,
                cwd=self.config.parent,
                env=environment,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise RemoteUncertain(
                "SSH outcome is unknown; do not replay the action."
            ) from None
        try:
            response = json.loads(process.stdout)
        except (ValueError, TypeError):
            raise RemoteUncertain(
                "The guest response could not be authenticated by request ID."
            ) from None
        if (
            not isinstance(response, dict)
            or response.get("request_id") != envelope.get("request_id")
            or set(response) - {"request_id", "ok", "result", "error_type", "uncertain"}
        ):
            raise RemoteUncertain("The guest response does not match this request.")
        if response.get("uncertain") is True:
            raise RemoteUncertain("The guest action requires state reconciliation.")
        if response.get("ok") is False and process.returncode == 1:
            raise RemoteError(
                "The guest rejected the action; inspect the private journal."
            )
        if (
            process.returncode != 0
            or response.get("ok") is not True
            or not isinstance(response.get("result"), dict)
        ):
            raise RemoteUncertain(
                "SSH completion is ambiguous; preserve the operation lock."
            )
        return dict(response["result"])
