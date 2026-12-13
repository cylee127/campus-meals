"""Linux guest adapter for the reviewed, locally tested two-schema transition.

This module has no SSH transport or credential export. Importing it does nothing.
Only the controller may call its mutation methods after its approval/journal gate.
Large SQL files stay in a root-only disk directory on the replica VM.
"""

from __future__ import annotations

import configparser
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from deploy.p7.replica_transition import (
    DATABASES,
    FILTERS,
    OLD,
    OLD_VOLUME,
    Contract,
    TransitionError,
)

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
SECRET_DIR = "/etc/campus-meals/p7"
STATE_DIR = "/var/lib/campus-meals/replica-transition"
DOCKER = ["docker", "-H", "unix:///var/run/docker.sock"]


def parse_replication_status(text: str) -> dict[str, str]:
    """Keep blank vertical fields and reject multiple channels rather than merge."""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        key = key.strip()
        if not separator or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", key):
            continue
        if key in fields:
            raise TransitionError("Multiple replication status rows require review.")
        fields[key] = value.strip()
    return fields


class Runner(Protocol):
    def __call__(
        self,
        args: list[str],
        *,
        stdin: bytes | None = None,
        output: Path | None = None,
    ) -> str: ...


def execute(
    args: list[str],
    *,
    stdin: bytes | None = None,
    output: Path | None = None,
    timeout: float = 120,
) -> str:
    """Never include commands, stderr or credential-bearing SQL in exceptions."""
    environment = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    try:
        if output is not None:
            with output.open("xb") as stream:
                os.chmod(output, 0o600)
                result = subprocess.run(
                    args,
                    input=stdin,
                    stdout=stream,
                    stderr=subprocess.DEVNULL,
                    timeout=timeout,
                    check=False,
                    env=environment,
                )
            if result.returncode:
                raise TransitionError("Guest command failed; inspect privately.")
            return ""
        result = subprocess.run(
            args,
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
            env=environment,
        )
        if result.returncode or len(result.stdout) > 2 * 1024 * 1024:
            raise TransitionError("Guest command failed or exceeded the output limit.")
        return result.stdout.decode("utf-8", errors="strict").strip()
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        raise TransitionError("Guest command did not complete safely.") from None


class GuestAdapter:
    def __init__(
        self,
        runner: Runner | None = None,
        root: Path = Path("/"),
        now: Callable[[], float] = time.time,
        sleeper: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.runner = runner
        self.root = root
        self.now = now
        self.sleep = sleeper
        self.monotonic = monotonic
        self.deadline: float | None = None
        self.recovering = False

    def run(
        self, args: list[str], *, stdin: bytes | None = None, output: Path | None = None
    ) -> str:
        if self.deadline is None or self.monotonic() >= self.deadline:
            raise TransitionError("No remaining reviewed command budget.")
        remaining = self.deadline - self.monotonic()
        if self.runner is not None:
            return self.runner(args, stdin=stdin, output=output)
        return execute(
            args,
            stdin=stdin,
            output=output,
            timeout=min(remaining, 600 if output else 120),
        )

    def path(self, value: str) -> Path:
        return self.root / value.lstrip("/")

    def guard(self, c: Contract, *, recovery: bool = False) -> None:
        if not re.fullmatch(r"align-[0-9]{8}T[0-9]{6}Z", c.run_id):
            raise TransitionError("Invalid transition identity.")
        if not recovery and self.now() >= c.expires_at:
            raise TransitionError("The reviewed transition window has expired.")
        if recovery and not self.recovering:
            self.deadline = self.monotonic() + 600
            self.recovering = True
        elif not recovery:
            limit = self.monotonic() + c.expires_at - self.now()
            self.deadline = (
                min(self.deadline, limit) if self.deadline is not None else limit
            )
        if self.root == Path("/") and (
            platform.system() != "Linux"
            or getattr(os, "geteuid", lambda: -1)() != 0
            or socket.gethostname().split(".")[0] != "campus-meals-db-replica"
        ):
            raise TransitionError("Only the assigned Linux replica root may execute.")
        identity = self.path("/var/lib/cloud/data/instance-id")
        if not identity.is_file() or identity.read_text().strip() != c.instance_id:
            raise TransitionError("Replica instance identity does not match.")

    def private(self, path: Path, *, directory: bool = False) -> None:
        if any(item.is_symlink() for item in (path, *path.parents)) or not (
            path.is_dir() if directory else path.is_file()
        ):
            raise TransitionError("A private guest path is missing or unsafe.")
        info = path.stat()
        if self.root == Path("/") and (info.st_uid != 0 or info.st_mode & 0o077):
            raise TransitionError("A guest path must be root-owned and private.")

    def directory(self, c: Contract) -> Path:
        parent = self.path(STATE_DIR)
        # Refuse symlinks at every ancestor, even if the final path is private.
        for item in (parent, *parent.parents):
            if item.is_symlink():
                raise TransitionError("A transition path ancestor is a symlink.")
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.private(parent, directory=True)
        path = parent / c.run_id
        path.mkdir(mode=0o700, exist_ok=True)
        self.private(path, directory=True)
        return path

    def docker(self, *args: str, stdin: bytes | None = None) -> str:
        return self.run([*DOCKER, *args], stdin=stdin)

    def inspect(self, name: str) -> dict[str, Any]:
        try:
            rows = json.loads(self.docker("container", "inspect", name))
            if not isinstance(rows, list) or len(rows) != 1:
                raise ValueError
            row = rows[0]
            if not isinstance(row, dict):
                raise ValueError
            return row
        except (ValueError, TypeError):
            raise TransitionError("Container inspection is incomplete.") from None

    def sql(self, name: str, query: str, *, source: bool = False) -> str:
        option = "source.cnf" if source else "replica-admin.cnf"
        return self.docker(
            "exec",
            "-i",
            name,
            "mariadb",
            f"--defaults-extra-file=/run/secrets/{option}",
            *([] if source else ["--protocol=tcp", "--host=127.0.0.1"]),
            "--batch",
            *([] if query.rstrip().endswith(r"\G") else ["--skip-column-names"]),
            "--raw",
            stdin=(query.rstrip() + "\n").encode(),
        )

    def state(self, c: Contract) -> dict[str, Any]:
        path = self.directory(c) / "guest.json"
        if not path.exists():
            return {}
        self.private(path)
        try:
            data = json.loads(path.read_text())
            if not isinstance(data, dict) or data.get("run_id") != c.run_id:
                raise ValueError
            return data
        except (ValueError, TypeError):
            raise TransitionError("Private guest journal is invalid.") from None

    def save(self, c: Contract, **changes: Any) -> None:
        path = self.directory(c) / "guest.json"
        data = self.state(c)
        data.update(changes, run_id=c.run_id)
        pending = path.with_suffix(".pending")
        if pending.exists() or pending.is_symlink():
            raise TransitionError("An interrupted journal write requires review.")
        with pending.open("x", encoding="utf-8") as handle:
            os.chmod(pending, 0o600)
            json.dump(data, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        pending.replace(path)
        if os.name != "nt":
            descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    def inventory(self, c: Contract, name: str, *, candidate: bool) -> dict[str, Any]:
        row = self.inspect(name)
        mounts = row.get("Mounts", [])
        data = [m for m in mounts if m.get("Destination") == "/var/lib/mysql"]
        volume = c.new_volume if candidate else OLD_VOLUME
        if (
            row.get("Image") != c.image_id
            or len(data) != 1
            or data[0].get("Type") != "volume"
            or data[0].get("Name") != volume
            or not data[0].get("RW")
            or (not candidate and row.get("Id") != c.old_id)
        ):
            raise TransitionError("Container image, identity or volume mismatch.")
        labels = row.get("Config", {}).get("Labels", {}) or {}
        if labels.get("campus-meals.role") != "replica":
            raise TransitionError("Container role label is not the reviewed replica.")
        if candidate and labels.get("campus-meals.transition") != c.run_id:
            raise TransitionError("Candidate ownership label does not match.")
        if candidate:
            filters = [
                value.removeprefix("--replicate-wild-do-table=")
                for value in row.get("Config", {}).get("Cmd", [])
                if value.startswith("--replicate-wild-do-table=")
            ]
            args = row.get("Config", {}).get("Cmd", [])
            if sorted(filters) != sorted(FILTERS) or any(
                required not in args for required in ("--server-id=2", "--read-only=1")
            ):
                raise TransitionError(
                    "Candidate persistent replication settings differ."
                )
        return row

    def credentials(self, c: Contract) -> None:
        base = self.path(SECRET_DIR)
        self.private(base, directory=True)
        for name in (
            "source.cnf",
            "replica-admin.cnf",
            "replica-root",
            "replica-password",
        ):
            self.private(base / name)
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read(base / "source.cnf")
            if (
                parser.sections() != ["client"]
                or set(parser["client"]) != {"host", "user", "password"}
                or parser.defaults()
                or parser["client"].get("host") != c.primary_host
                or parser["client"].get("user") != "campus_seed"
                or not parser["client"].get("password")
            ):
                raise ValueError
        except (configparser.Error, ValueError):
            raise TransitionError(
                "Existing source credentials need private review."
            ) from None
        if not re.fullmatch(
            r"[0-9a-f]{48,96}", (base / "replica-password").read_text().strip()
        ):
            raise TransitionError("Existing replication secret format is unsupported.")
        admin = configparser.ConfigParser(interpolation=None)
        try:
            admin.read(base / "replica-admin.cnf")
            root_password = (base / "replica-root").read_text().strip()
            if (
                not re.fullmatch(r"[0-9a-f]{48,96}", root_password)
                or admin.sections() != ["client"]
                or admin.defaults()
                or set(admin["client"]) != {"user", "password"}
                or admin["client"].get("user") != "root"
                or admin["client"].get("password") != root_password
            ):
                raise ValueError
        except (configparser.Error, ValueError):
            raise TransitionError(
                "Existing admin credentials need private review."
            ) from None

    def coordinate(self, name: str) -> tuple[str, int]:
        fields = self.sql(name, "SHOW MASTER STATUS;", source=True).split()
        if (
            len(fields) < 2
            or not re.fullmatch(r"[A-Za-z0-9_.-]+", fields[0])
            or not fields[1].isdigit()
            or int(fields[1]) < 4
        ):
            raise TransitionError("Primary binlog coordinate is invalid.")
        return fields[0], int(fields[1])

    def caught_up(self, name: str, file: str, position: int) -> None:
        result = self.sql(name, f"SELECT MASTER_POS_WAIT('{file}',{position},30);")
        if not result.isdigit():
            raise TransitionError(
                "Replica did not reach the captured primary position."
            )

    def retained_binlog(self, c: Contract, file: str) -> None:
        # A short-lived client, never a second MariaDB server. Only source.cnf is
        # mounted; source password remains in that existing guest-only file.
        listing = self.docker(
            "run",
            "--rm",
            "--pull=never",
            "--network",
            "bridge",
            "-i",
            "--mount",
            f"type=bind,src={SECRET_DIR}/source.cnf,dst=/source.cnf,readonly",
            "--entrypoint",
            "mariadb",
            c.image_id,
            "--defaults-extra-file=/source.cnf",
            "--batch",
            "--skip-column-names",
            stdin=b"SHOW BINARY LOGS;",
        )
        if file not in {
            line.split()[0] for line in listing.splitlines() if line.split()
        }:
            raise TransitionError("The original replica binlog is no longer retained.")

    def replication(self, c: Contract, name: str) -> dict[str, str]:
        status = self.sql(name, "SHOW SLAVE STATUS\\G")
        values = parse_replication_status(status)
        expected = {
            "Master_Host": c.primary_host,
            "Master_User": "campus_repl",
            "Slave_IO_Running": "Yes",
            "Slave_SQL_Running": "Yes",
            "Last_IO_Errno": "0",
            "Last_SQL_Errno": "0",
        }
        if any(values.get(key) != value for key, value in expected.items()):
            raise TransitionError(
                "Replica channel is not healthy or has a wrong source."
            )
        return values

    def schema(
        self, name: str, *, source: bool, databases: tuple[str, ...] = DATABASES
    ) -> None:
        for database in databases:
            rows = self.sql(
                name,
                "SELECT CONCAT(TABLE_NAME,':',TABLE_TYPE,':',COALESCE(ENGINE,'')) "
                "FROM information_schema.tables "
                f"WHERE TABLE_SCHEMA='{database}' ORDER BY BINARY TABLE_NAME;",
                source=source,
            ).splitlines()
            if rows != [f"{table}:BASE TABLE:InnoDB" for table in TABLES]:
                raise TransitionError("The reviewed eight InnoDB tables are required.")
            for catalog, column in (
                ("triggers", "TRIGGER_SCHEMA"),
                ("routines", "ROUTINE_SCHEMA"),
                ("events", "EVENT_SCHEMA"),
            ):
                if (
                    self.sql(
                        name,
                        f"SELECT COUNT(*) FROM information_schema.{catalog} "
                        f"WHERE {column}='{database}';",
                        source=source,
                    )
                    != "0"
                ):
                    raise TransitionError("Unreviewed database objects require review.")

    def fingerprints(
        self,
        c: Contract,
        name: str,
        *,
        source: bool,
        databases: tuple[str, ...] = DATABASES,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        option = "source.cnf" if source else "replica-admin.cnf"
        self.schema(name, source=source, databases=databases)
        for database in databases:
            counts = {}
            for table in TABLES:
                value = self.sql(
                    name, f"SELECT COUNT(*) FROM `{database}`.`{table}`;", source=source
                )
                if not value.isdigit():
                    raise TransitionError("Invalid table count.")
                counts[table] = int(value)
            common = [
                *DOCKER,
                "exec",
                name,
                "mariadb-dump",
                f"--defaults-extra-file=/run/secrets/{option}",
                *([] if source else ["--protocol=tcp", "--host=127.0.0.1"]),
                "--skip-comments",
                "--skip-lock-tables",
                "--skip-add-drop-table",
                "--no-tablespaces",
                "--hex-blob",
            ]
            schema = self.run([*common, "--no-data", database, *TABLES])
            # Normalize only InnoDB table options, never default strings or comments.
            normalized = re.sub(
                r"(?m)^(\) ENGINE=InnoDB )AUTO_INCREMENT=[0-9]+(?= DEFAULT CHARSET=)",
                r"\g<1>AUTO_INCREMENT=0",
                schema,
            )
            counters: dict[str, dict[str, int]] = {}
            for table in ("users", "restaurants", "menus", "daily_inventory", "orders"):
                value = self.sql(
                    name,
                    "SELECT AUTO_INCREMENT FROM information_schema.tables "
                    f"WHERE TABLE_SCHEMA='{database}' AND TABLE_NAME='{table}';",
                    source=source,
                )
                maximum = self.sql(
                    name,
                    f"SELECT COALESCE(MAX(id),0) FROM `{database}`.`{table}`;",
                    source=source,
                )
                if (
                    not value.isdigit()
                    or not maximum.isdigit()
                    or int(value) <= int(maximum)
                ):
                    raise TransitionError(
                        "Invalid AUTO_INCREMENT metadata requires review."
                    )
                counters[table] = {"next": int(value), "maximum": int(maximum)}
            path = self.directory(c) / f"hash-{database}.sql"
            if path.exists() or path.is_symlink():
                raise TransitionError(
                    "A prior fingerprint file requires private review."
                )
            self.run(
                [
                    *common,
                    "--no-create-info",
                    "--skip-extended-insert",
                    "--skip-add-locks",
                    "--skip-disable-keys",
                    "--skip-triggers",
                    "--order-by-primary",
                    database,
                    *TABLES,
                ],
                output=path,
            )
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
            path.unlink()
            result[database] = {
                "counts": counts,
                "rows_sha256": digest.hexdigest(),
                "schema_sha256": hashlib.sha256(normalized.encode()).hexdigest(),
                "schema_live_sha256": hashlib.sha256(schema.encode()).hexdigest(),
                "counters": counters,
            }
        return result

    @staticmethod
    def equivalent(expected: dict[str, Any], actual: dict[str, Any]) -> bool:
        if set(expected) != set(actual):
            return False
        for database, before in expected.items():
            after = actual[database]
            if any(
                before.get(key) != after.get(key)
                for key in ("counts", "rows_sha256", "schema_sha256")
            ):
                return False
            original = before.get("counters", {})
            current = after.get("counters", {})
            if set(original) != set(current):
                return False
            for table, counter in original.items():
                candidate = current[table]
                if candidate != counter and not (
                    candidate["maximum"] == counter["maximum"]
                    and candidate["next"] == candidate["maximum"] + 1
                    and counter["next"] > candidate["next"]
                ):
                    return False
            if original == current and before.get("schema_live_sha256") != after.get(
                "schema_live_sha256"
            ):
                return False
        return True

    def preflight(self, c: Contract) -> dict[str, Any]:
        self.guard(c)
        self.credentials(c)
        if self.state(c):
            raise TransitionError("An existing transition requires explicit recovery.")
        if c.new_volume == OLD_VOLUME or c.saved_name == OLD:
            raise TransitionError("Old and new resource names overlap.")
        names = self.docker(
            "container", "ls", "-a", "--format", "{{.Names}}"
        ).splitlines()
        volumes = self.docker("volume", "ls", "--format", "{{.Name}}").splitlines()
        if c.saved_name in names or c.new_volume in volumes:
            raise TransitionError("Transition resources already exist.")
        info = self.inventory(c, OLD, candidate=False)
        if info.get("State", {}).get("Running") is not True:
            raise TransitionError("Existing replica must be running for preflight.")
        if self.sql(OLD, "SELECT CONCAT(@@server_id,':',@@read_only+0);") != "2:1":
            raise TransitionError("Existing replica role mismatch.")
        if (
            self.sql(
                OLD,
                "SELECT CONCAT(@@server_id,':',@@log_bin+0,':',@@binlog_format);",
                source=True,
            )
            != "1:1:ROW"
        ):
            raise TransitionError("Primary binlog role mismatch.")
        self.replication(c, OLD)
        available = shutil.disk_usage(self.directory(c)).free
        docker_root = self.docker("info", "--format", "{{.DockerRootDir}}")
        if not docker_root.startswith("/") or ".." in Path(docker_root).parts:
            raise TransitionError("Docker data directory is invalid.")
        docker_path = self.path(docker_root)
        if not docker_path.is_dir() or any(
            item.is_symlink() for item in (docker_path, *docker_path.parents)
        ):
            raise TransitionError("Docker data directory needs private review.")
        docker_available = shutil.disk_usage(docker_path).free
        if min(available, docker_available) < c.minimum_free_bytes:
            raise TransitionError("Insufficient reviewed disk headroom.")
        fingerprint = self.fingerprints(c, OLD, source=True)
        file, position = self.coordinate(OLD)
        self.caught_up(OLD, file, position)
        work = self.fingerprints(c, OLD, source=False, databases=(DATABASES[0],))
        if not self.equivalent({DATABASES[0]: fingerprint[DATABASES[0]]}, work):
            raise TransitionError(
                "Existing work replica is not a verified recovery copy."
            )
        self.retained_binlog(c, file)
        return {
            "source": fingerprint,
            "old_id": c.old_id,
            "old_volume": OLD_VOLUME,
            "file": file,
            "position": position,
            "available_bytes": available,
            "docker_available_bytes": docker_available,
            "capacity_budget": "externally-reviewed-minimum",
        }

    def preserve(self, c: Contract, b: dict[str, Any]) -> None:
        self.guard(c)
        self.inventory(c, OLD, candidate=False)
        if self.fingerprints(c, OLD, source=True) != b["source"]:
            raise TransitionError("Source changed after the approved frozen baseline.")
        file, position = self.coordinate(OLD)
        self.caught_up(OLD, file, position)
        work = self.fingerprints(c, OLD, source=False, databases=(DATABASES[0],))
        if not self.equivalent({DATABASES[0]: b["source"][DATABASES[0]]}, work):
            raise TransitionError("Existing work replica changed before preservation.")
        self.retained_binlog(c, file)
        self.save(
            c,
            preservation_pending=True,
            old_id=c.old_id,
            old_volume=OLD_VOLUME,
            old_file=file,
            old_position=position,
        )
        # A timeout must never escalate to SIGKILL: wait indefinitely inside Docker,
        # while the bounded client call fails closed if the operation is unknown.
        self.docker("stop", "--timeout", "-1", OLD)
        info = self.inventory(c, OLD, candidate=False)
        if (
            info.get("State", {}).get("Running")
            or info.get("State", {}).get("ExitCode") != 0
        ):
            raise TransitionError("Existing replica did not stop cleanly.")
        self.docker("rename", OLD, c.saved_name)
        self.inventory(c, c.saved_name, candidate=False)
        self.save(c, preserved=True, preservation_pending=False)

    def seed(self, c: Contract, b: dict[str, Any]) -> None:
        self.guard(c)
        self.credentials(c)
        state = self.state(c)
        old = self.inventory(c, c.saved_name, candidate=False)
        if (
            not state.get("preserved")
            or state.get("candidate_started")
            or old["State"]["Running"]
        ):
            raise TransitionError("The old replica must remain stopped and preserved.")
        names = self.docker(
            "container", "ls", "-a", "--format", "{{.Names}}"
        ).splitlines()
        volumes = self.docker("volume", "ls", "--format", "{{.Name}}").splitlines()
        if OLD in names or c.new_volume in volumes:
            raise TransitionError("Candidate resources must be new; never reseed.")
        self.save(c, candidate_pending=True)
        self.docker(
            "volume",
            "create",
            "--label",
            f"campus-meals.transition={c.run_id}",
            "--label",
            "campus-meals.role=replica",
            c.new_volume,
        )
        self.docker(
            "run",
            "-d",
            "--pull=never",
            "--name",
            OLD,
            "--restart",
            "unless-stopped",
            "--label",
            "campus-meals.role=replica",
            "--label",
            f"campus-meals.transition={c.run_id}",
            "-e",
            "MARIADB_ROOT_PASSWORD_FILE=/run/secrets/replica-root",
            "--mount",
            f"type=bind,src={SECRET_DIR},dst=/run/secrets,readonly",
            "--mount",
            f"type=volume,src={c.new_volume},dst=/var/lib/mysql",
            "--mount",
            f"type=bind,src={STATE_DIR}/{c.run_id},dst=/transition",
            c.image_id,
            "--server-id=2",
            "--read-only=1",
            "--relay-log=replica-relay",
            *["--replicate-wild-do-table=" + item for item in FILTERS],
        )
        candidate = self.inventory(c, OLD, candidate=True)
        self.save(c, candidate_id=candidate["Id"], candidate_started=True)
        for _ in range(60):
            try:
                if self.sql(OLD, "SELECT 1;") == "1":
                    break
            except TransitionError:
                pass
            self.sleep(1)
        else:
            raise TransitionError("Candidate readiness deadline expired.")
        if self.sql(OLD, "SHOW SLAVE STATUS\\G"):
            raise TransitionError("Candidate already has a replication channel.")
        for database in DATABASES:
            if (
                self.sql(
                    OLD,
                    "SELECT COUNT(*) FROM information_schema.schemata "
                    f"WHERE schema_name='{database}';",
                )
                != "0"
            ):
                raise TransitionError("Candidate schemas must be absent before import.")
        self.schema(OLD, source=True)
        if self.fingerprints(c, OLD, source=True) != b["source"]:
            raise TransitionError("Source data changed before the snapshot.")
        dump = self.directory(c) / "seed.sql"
        self.run(
            [
                *DOCKER,
                "exec",
                OLD,
                "mariadb-dump",
                "--defaults-extra-file=/run/secrets/source.cnf",
                "--single-transaction",
                "--master-data=2",
                "--quick",
                "--skip-add-drop-table",
                "--no-tablespaces",
                "--hex-blob",
                "--databases",
                *DATABASES,
            ],
            output=dump,
        )
        coordinates = []
        with dump.open("r", encoding="utf-8") as handle:
            for line in handle:
                match = re.fullmatch(
                    r"-- CHANGE MASTER TO MASTER_LOG_FILE='([A-Za-z0-9_.-]+)', MASTER_LOG_POS=([0-9]+);\n?",
                    line,
                )
                if match:
                    coordinates.append((match[1], int(match[2])))
        if len(coordinates) != 1 or coordinates[0][1] < 4:
            raise TransitionError("Snapshot must contain exactly one valid coordinate.")
        file, position = coordinates[0]
        self.save(c, dump_file=file, dump_position=position)
        self.docker(
            "exec",
            OLD,
            "sh",
            "-ec",
            "exec mariadb --defaults-extra-file=/run/secrets/replica-admin.cnf --protocol=tcp --host=127.0.0.1 < /transition/seed.sql",
        )
        password = (self.path(SECRET_DIR) / "replica-password").read_text().strip()
        self.sql(
            OLD,
            f"CHANGE MASTER TO MASTER_HOST='{c.primary_host}', MASTER_PORT=3306, "
            f"MASTER_USER='campus_repl', MASTER_PASSWORD='{password}', "
            f"MASTER_LOG_FILE='{file}', MASTER_LOG_POS={position}, MASTER_USE_GTID=no;\n"
            "START SLAVE;\n",
        )
        self.save(c, seeded=True, candidate_pending=False)

    def verify(self, c: Contract, b: dict[str, Any]) -> dict[str, Any]:
        self.guard(c)
        state = self.state(c)
        candidate = self.inventory(c, OLD, candidate=True)
        old = self.inventory(c, c.saved_name, candidate=False)
        if (
            not state.get("seeded")
            or candidate.get("Id") != state.get("candidate_id")
            or old["State"]["Running"]
        ):
            raise TransitionError("Candidate or preserved replica state is invalid.")
        if self.sql(OLD, "SELECT CONCAT(@@server_id,':',@@read_only+0);") != "2:1":
            raise TransitionError("Candidate is not the read-only replica.")
        filters = self.sql(OLD, "SELECT @@global.replicate_wild_do_table;").split(",")
        if sorted(filters) != sorted(FILTERS):
            raise TransitionError("Runtime replication filters differ.")
        file, position = self.coordinate(OLD)
        self.caught_up(OLD, file, position)
        self.replication(c, OLD)
        primary = self.fingerprints(c, OLD, source=True)
        replica = self.fingerprints(c, OLD, source=False)
        if primary != b["source"] or not self.equivalent(primary, replica):
            raise TransitionError(
                "Frozen primary or replica data differs from baseline."
            )
        self.save(c, verified=True)
        return {
            "verified": True,
            "schemas": list(DATABASES),
            "data_preserved": True,
            "caught_up": True,
            "filters": list(FILTERS),
            "new_write_test": False,
        }

    def restart(self, c: Contract, b: dict[str, Any]) -> None:
        self.guard(c)
        self.verify(c, b)
        self.inventory(c, OLD, candidate=True)
        self.docker("stop", "--timeout", "-1", OLD)
        if self.inspect(OLD)["State"].get("ExitCode") != 0:
            raise TransitionError("Candidate did not stop cleanly.")
        self.docker("start", OLD)
        for _ in range(60):
            try:
                self.replication(c, OLD)
                break
            except TransitionError:
                self.sleep(1)
        else:
            raise TransitionError("Candidate restart did not recover replication.")
        self.verify(c, b)
        self.save(c, restart_verified=True)

    def rollback(self, c: Contract, b: dict[str, Any]) -> None:
        self.guard(c, recovery=True)
        self.credentials(c)
        state = self.state(c)
        self.retained_binlog(c, str(state.get("old_file", b["file"])))
        names = self.docker(
            "container", "ls", "-a", "--format", "{{.Names}}"
        ).splitlines()
        if OLD in names:
            current = self.inspect(OLD)
            if current.get("Id") == c.old_id:
                self.inventory(c, OLD, candidate=False)
            else:
                candidate = self.inventory(c, OLD, candidate=True)
                if candidate.get("Id") != state.get("candidate_id"):
                    raise TransitionError("Unknown candidate cannot be stopped.")
                failed = f"{OLD}-failed-{c.run_id}"
                if failed in names:
                    raise TransitionError("Failed-candidate name is already occupied.")
                self.docker("stop", "--timeout", "-1", OLD)
                stopped = self.inspect(OLD)["State"]
                if stopped.get("Running") or stopped.get("ExitCode") != 0:
                    raise TransitionError("Candidate stop is not confirmed.")
                self.docker("rename", OLD, failed)
                old = self.inventory(c, c.saved_name, candidate=False)
                if old["State"]["Running"]:
                    raise TransitionError("Preserved replica unexpectedly running.")
                self.docker("rename", c.saved_name, OLD)
        elif c.saved_name in names:
            self.inventory(c, c.saved_name, candidate=False)
            self.docker("rename", c.saved_name, OLD)
        else:
            raise TransitionError("Preserved original replica is missing.")
        current = self.inventory(c, OLD, candidate=False)
        if not current["State"]["Running"]:
            self.docker("start", OLD)
        for _ in range(60):
            try:
                self.replication(c, OLD)
                break
            except TransitionError:
                self.sleep(1)
        else:
            raise TransitionError("Original work replica requires private recovery.")
        file, position = self.coordinate(OLD)
        self.caught_up(OLD, file, position)
        primary_work = self.fingerprints(c, OLD, source=True, databases=(DATABASES[0],))
        replica_work = self.fingerprints(
            c, OLD, source=False, databases=(DATABASES[0],)
        )
        if not self.equivalent(primary_work, replica_work):
            raise TransitionError(
                "Restored work replica does not match current primary."
            )
        self.save(c, rolled_back=True, aligned=False)
