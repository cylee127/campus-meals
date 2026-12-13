"""VM-local temporary seed privileges; never copy credentials to a workstation.

Importing this module has no effects. The explicit Linux CLI requires a private,
reviewed contract, verifies the primary identity, and only changes existing
campus_seed privileges. It neither creates an account nor changes its password.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

SCHEMAS = (r"campus\_meals", r"campus\_meals\_bench")
GLOBAL = frozenset({"RELOAD", "BINLOG MONITOR"})
SCHEMA = frozenset({"SELECT", "SHOW VIEW", "TRIGGER"})
REQUIRED = frozenset(
    [("*", privilege) for privilege in GLOBAL]
    + [(schema, privilege) for schema in SCHEMAS for privilege in SCHEMA]
)
CONTAINER = "campus-meals-primary"
ROOT = Path("/var/lib/campus-meals/replica-transition")
TABLES = (
    "daily_inventory",
    "idempotency_requests",
    "menus",
    "order_events",
    "orders",
    "restaurants",
    "sessions",
    "users",
)


def private_peer(value: str) -> None:
    try:
        address = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        raise GrantError("Expected a canonical RFC1918 replica address.") from None
    if (
        not isinstance(value, str)
        or str(address) != value
        or not any(
            address in ipaddress.IPv4Network(network)
            for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        )
    ):
        raise GrantError("Expected a canonical RFC1918 replica address.")


class GrantError(ValueError):
    """A seed account change failed its narrow safety contract."""


@dataclass(frozen=True)
class SeedContract:
    run_id: str
    instance_id: str
    container_id: str
    replica_host: str
    expires_at: int

    def validate(self) -> None:
        if not all(
            isinstance(value, str)
            for value in (
                self.run_id,
                self.instance_id,
                self.container_id,
                self.replica_host,
            )
        ):
            raise GrantError("Seed identity fields must be strings.")
        private_peer(self.replica_host)
        try:
            instance = UUID(self.instance_id)
        except (ValueError, TypeError, AttributeError):
            raise GrantError("Invalid reviewed primary or replica identity.") from None
        if (
            not re.fullmatch(r"align-[0-9]{8}T[0-9]{6}Z", self.run_id)
            or str(instance) != self.instance_id
            or not re.fullmatch(r"[0-9a-f]{64}", self.container_id)
            or type(self.expires_at) is not int
            or self.expires_at <= 0
        ):
            raise GrantError("Invalid reviewed seed privilege contract.")


def parse_grants(raw: str, peer: str) -> frozenset[tuple[str, str]]:
    """Discard private authentication suffixes; return allowed privileges only.

    Unsupported roles, proxy grants, wildcard DBs, grant option, account identities,
    authentication forms, and object privileges fail closed. Error text is generic.
    """
    private_peer(peer)
    account = (
        rf"(?:`campus_seed`@`{re.escape(peer)}`|'campus_seed'@'{re.escape(peer)}')"
    )
    authentication = r"(?: IDENTIFIED BY PASSWORD '(?:\*[0-9A-Fa-f]{40}|)')?"
    pattern = re.compile(
        rf"GRANT ([A-Z ,]+) ON (\*\.\*|`[^`]+`\.\*) TO {account}{authentication}\Z"
    )
    found_global = False
    result: set[tuple[str, str]] = set()
    rows = raw.splitlines()
    if not rows or any(not row for row in rows):
        raise GrantError("Seed account grants are missing.")
    for row in rows:
        match = pattern.fullmatch(row)
        if not match:
            raise GrantError("Existing seed grants need separate review.")
        privileges = match[1].split(", ")
        if len(set(privileges)) != len(privileges):
            raise GrantError("Duplicate seed privilege entries.")
        scope = "*" if match[2] == "*.*" else match[2][1:-3]
        if scope == "*":
            if found_global:
                raise GrantError("Multiple global grant rows need review.")
            found_global = True
            if privileges == ["USAGE"]:
                continue
            allowed = GLOBAL
        elif scope in SCHEMAS:
            allowed = SCHEMA
        else:
            raise GrantError("Unrelated or wildcard seed schema privileges.")
        if not set(privileges) <= allowed:
            raise GrantError("Broader seed privileges need separate review.")
        for privilege in privileges:
            item = (scope, privilege)
            if item in result:
                raise GrantError("Duplicate seed privilege entries.")
            result.add(item)
    if not found_global:
        raise GrantError("Seed account global grant row is missing.")
    return frozenset(result)


def change_sql(verb: str, privileges: frozenset[tuple[str, str]], peer: str) -> str:
    if verb not in {"GRANT", "REVOKE"} or not privileges <= REQUIRED:
        raise GrantError("Only reviewed seed privilege deltas are supported.")
    private_peer(peer)
    lines = ["SET SESSION sql_log_bin=0;"]
    relation = "TO" if verb == "GRANT" else "FROM"
    for scope, privilege in sorted(privileges):
        target = "*.*" if scope == "*" else f"`{scope}`.*"
        lines.append(
            f"{verb} {privilege} ON {target} {relation} 'campus_seed'@'{peer}';"
        )
    return "\n".join(lines) + "\n"


class Adapter(Protocol):
    def identity(self, contract: SeedContract) -> None: ...

    def preflight(self, contract: SeedContract) -> None: ...

    def grants(self, contract: SeedContract) -> frozenset[tuple[str, str]]: ...

    def change(self, sql: str) -> None: ...


class Store(Protocol):
    def load(self) -> dict[str, Any] | None: ...

    def save(self, state: dict[str, Any]) -> None: ...


def decode_privileges(value: Any) -> frozenset[tuple[str, str]]:
    if not isinstance(value, list) or any(
        not isinstance(row, list)
        or len(row) != 2
        or not all(isinstance(item, str) for item in row)
        for row in value
    ):
        raise GrantError("Invalid private seed grant journal.")
    result = frozenset((row[0], row[1]) for row in value)
    if len(result) != len(value) or not result <= REQUIRED:
        raise GrantError("Unreviewed privilege in private journal.")
    return result


class GrantLifecycle:
    def __init__(self, adapter: Adapter, store: Store) -> None:
        self.adapter, self.store = adapter, store

    def prepare(self, contract: SeedContract, *, now: float | None = None) -> None:
        contract.validate()
        current_time = time.time() if now is None else now
        if not current_time < contract.expires_at <= current_time + 1800:
            raise GrantError("Seed grant approval expired or exceeds 30 minutes.")
        self.adapter.identity(contract)
        if self.store.load() is not None:
            raise GrantError("Existing seed journal requires restoration or review.")
        self.adapter.preflight(contract)
        original = self.adapter.grants(contract)
        if not original <= REQUIRED:
            raise GrantError("Unreviewed original seed privileges.")
        state = {
            "format": 1,
            "contract": asdict(contract),
            "original": [list(row) for row in sorted(original)],
            "added": [list(row) for row in sorted(REQUIRED - original)],
            "phase": "grant_pending",
            "primary_preflight_passed": True,
        }
        # A partial SQL failure remains recoverable using this durable intent.
        self.store.save(state)
        self.adapter.change(
            change_sql("GRANT", REQUIRED - original, contract.replica_host)
        )
        if self.adapter.grants(contract) != REQUIRED:
            raise GrantError("Seed grants did not reach the reviewed set.")
        state["phase"] = "granted"
        self.store.save(state)

    def restore(self, contract: SeedContract) -> None:
        # Expiration must never prevent removing the privileges we added.
        contract.validate()
        self.adapter.identity(contract)
        state = self.store.load()
        if (
            not state
            or set(state)
            != {
                "format",
                "contract",
                "original",
                "added",
                "phase",
                "primary_preflight_passed",
            }
            or state["primary_preflight_passed"] is not True
            or type(state["format"]) is not int
            or state["format"] != 1
            or state["contract"] != asdict(contract)
            or state["phase"]
            not in {"grant_pending", "granted", "restore_pending", "restored"}
        ):
            raise GrantError("Seed grant journal does not match this reviewed run.")
        original = decode_privileges(state["original"])
        added = decode_privileges(state["added"])
        if added != REQUIRED - original:
            raise GrantError("Seed journal privilege delta is inconsistent.")
        current = self.adapter.grants(contract)
        if not original <= current <= original | added:
            raise GrantError("Seed privileges drifted; refusing unrelated changes.")
        if state["phase"] == "restored":
            if current != original:
                raise GrantError("Seed privileges changed after restoration.")
            return
        state["phase"] = "restore_pending"
        self.store.save(state)
        self.adapter.change(
            change_sql("REVOKE", current - original, contract.replica_host)
        )
        if self.adapter.grants(contract) != original:
            raise GrantError("Seed privileges did not return to their original set.")
        state["phase"] = "restored"
        self.store.save(state)


def private_path(path: Path, *, exists: bool = True) -> Path:
    for parent in (path, *path.parents):
        if parent.is_symlink() or parent.is_junction():
            raise GrantError("Redirected private paths are forbidden.")
    if exists:
        info = path.stat()
        if info.st_uid != 0 or info.st_mode & 0o077 or not path.is_file():
            raise GrantError("Expected a root-only regular private file.")
    return path


class FileStore:
    def __init__(self, path: Path) -> None:
        self.path = private_path(path, exists=False)

    def load(self) -> dict[str, Any] | None:
        if not self.path.exists():
            return None
        private_path(self.path)
        value: Any = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise GrantError("Invalid private seed journal.")
        return value

    def save(self, state: dict[str, Any]) -> None:
        private_path(self.path, exists=self.path.exists())
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.path.parent.stat()
        if info.st_uid != 0 or info.st_mode & 0o077:
            raise GrantError("Seed journal directory must be root-only.")
        descriptor, temporary = tempfile.mkstemp(dir=self.path.parent)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(state, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.path)
            directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            Path(temporary).unlink(missing_ok=True)


class LinuxSeedAdapter:
    def __init__(self, runner: Callable[..., Any] = subprocess.run) -> None:
        self.runner = runner

    def command(self, *args: str, body: str | None = None) -> str:
        try:
            result = self.runner(
                ["docker", "--host", "unix:///var/run/docker.sock", *args],
                input=body,
                text=True,
                capture_output=True,
                timeout=30,
                check=False,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
            )
        except (OSError, subprocess.TimeoutExpired):
            raise GrantError(
                "Seed command result is uncertain; inspect private journal."
            ) from None
        if result.returncode:
            raise GrantError("Seed command failed; inspect private journal.")
        return str(result.stdout)

    def identity(self, contract: SeedContract) -> None:
        if (
            sys.platform != "linux"
            or os.geteuid() != 0
            or socket.gethostname().split(".")[0] != "campus-meals-db-primary"
        ):
            raise GrantError(
                "Seed helper may run only as root on the approved primary."
            )
        instance = Path("/var/lib/cloud/data/instance-id")
        if (
            instance.is_symlink()
            or instance.read_text().strip() != contract.instance_id
        ):
            raise GrantError(
                "Primary instance identity differs from the reviewed contract."
            )
        info = json.loads(self.command("container", "inspect", CONTAINER))
        if (
            not isinstance(info, list)
            or len(info) != 1
            or not isinstance(info[0], dict)
            or info[0].get("Id") != contract.container_id
            or info[0].get("Name") != "/" + CONTAINER
            or info[0].get("State", {}).get("Running") is not True
        ):
            raise GrantError("Primary container identity or state changed.")

    def preflight(self, contract: SeedContract) -> None:
        # Root observes objects the deliberately narrow seed account cannot see.
        # This is a point-in-time proof, not a replacement for the writer barrier.
        scope = "('campus_meals','campus_meals_bench')"
        raw = self.sql(
            "SELECT 'TABLE',TABLE_SCHEMA,TABLE_NAME,TABLE_TYPE,COALESCE(ENGINE,'') "
            "FROM information_schema.tables WHERE TABLE_SCHEMA IN "
            + scope
            + " ORDER BY BINARY TABLE_SCHEMA,BINARY TABLE_NAME;\n"
            "SELECT 'TRIGGERS',COUNT(*) FROM information_schema.triggers WHERE TRIGGER_SCHEMA IN "
            + scope
            + ";\n"
            "SELECT 'ROUTINES',COUNT(*) FROM information_schema.routines WHERE ROUTINE_SCHEMA IN "
            + scope
            + ";\n"
            "SELECT 'EVENTS',COUNT(*) FROM information_schema.events;\n"
            "SELECT 'TRANSACTIONS',COUNT(*) FROM information_schema.innodb_trx;\n"
        )
        validate_primary_preflight(raw)

    def sql(self, query: str) -> str:
        return self.command(
            "exec",
            "-i",
            CONTAINER,
            "sh",
            "-ec",
            'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot --batch --skip-column-names --raw',
            body=query,
        )

    def grants(self, contract: SeedContract) -> frozenset[tuple[str, str]]:
        # SHOW GRANTS (including any authentication suffix) stays in VM memory.
        raw = self.sql(f"SHOW GRANTS FOR 'campus_seed'@'{contract.replica_host}';\n")
        return parse_grants(raw.rstrip("\n"), contract.replica_host)

    def change(self, sql: str) -> None:
        self.sql(sql)


def validate_primary_preflight(raw: str) -> None:
    expected = [
        f"TABLE\t{database}\t{table}\tBASE TABLE\tInnoDB"
        for database in ("campus_meals", "campus_meals_bench")
        for table in TABLES
    ] + ["TRIGGERS\t0", "ROUTINES\t0", "EVENTS\t0", "TRANSACTIONS\t0"]
    if raw.splitlines() != expected:
        raise GrantError(
            "Primary schema, objects or active transactions need separate review."
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "restore"))
    parser.add_argument("--contract", required=True, type=Path)
    parser.add_argument(
        "--execute-reviewed-seed-grants", action="store_true", required=True
    )
    args = parser.parse_args()
    try:
        if sys.platform != "linux" or os.geteuid() != 0:
            raise GrantError(
                "This CLI is a Linux root guest helper, not a workstation command."
            )
        path = private_path(args.contract)
        raw = path.read_bytes()
        value = json.loads(raw)
        contract = SeedContract(**value)
        contract.validate()
        # One lock across all run IDs; use kernel ownership, never stale PID guesses.
        import fcntl

        private_path(ROOT, exists=False)
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        if ROOT.stat().st_uid != 0 or ROOT.stat().st_mode & 0o077:
            raise GrantError("Private seed state directory permissions differ.")
        lock = private_path(ROOT / "seed.lock", exists=False)
        descriptor = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            lifecycle = GrantLifecycle(
                LinuxSeedAdapter(), FileStore(ROOT / f"seed-{contract.run_id}.json")
            )
            if args.action == "prepare":
                lifecycle.prepare(contract)
            else:
                lifecycle.restore(contract)
        finally:
            os.close(descriptor)
        print(
            json.dumps(
                {
                    "action": args.action,
                    "status": "PASS",
                    "contract_sha256": hashlib.sha256(raw).hexdigest(),
                }
            )
        )
    except (ValueError, OSError, TypeError, KeyError, AttributeError):
        print(
            "Seed privilege operation refused or incomplete; review its private journal.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
