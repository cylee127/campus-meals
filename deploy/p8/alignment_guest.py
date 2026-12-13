"""Fixed Linux E actions behind the shared identity/operation-lock dispatcher.

The root-owned e-approved.json is staged and reviewed before enabling remote
execution. No credentials, arbitrary command, database name or path is accepted
from a request. Reading this module never starts a process.
"""

import gzip
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from deploy.p4.release_runtime import PROCESS_PROBE
from deploy.p8.conditions import PROFILES, digest, validate_baseline, validate_profile
from deploy.p8.prepare import KEY_PATH, restricted_ingress
from deploy.remote.core import RemoteError, RemoteRejected, RemoteUncertain

if TYPE_CHECKING:
    from deploy.remote.guest import GuestContext

EDGES = ("edge-app-01", "edge-app-02")
TABLES = (
    "users",
    "sessions",
    "restaurants",
    "menus",
    "daily_inventory",
    "orders",
    "idempotency_requests",
    "order_events",
)
UNITS = ("campus-meals-backup", "campus-meals-backup-benchmark")
PROFILE_ENV = {"DB_NAME", "DB_USER", "DB_PASSWORD_FILE", "APP_VERSION"}
SECRETS = {
    "work": "/etc/campus-meals/p4/runtime-db",
    "benchmark": "/etc/campus-meals/benchmark/db-password",
}
SECRET_MOUNTS = {"/run/secrets/runtime-db", "/run/secrets/bench-db"}
CACHE_PATTERN = "campus-meals:campus_meals_bench:public-menu:v2:*"


def object_digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def app_sockets_idle(rows: list[str], address: str) -> bool:
    listeners = 0
    for row in rows:
        fields = row.split()
        if len(fields) < 5 or fields[3] != f"{address}:15050":
            raise RemoteError("Unexpected app socket or listener.")
        if fields[0] == "LISTEN":
            listeners += 1
            if fields[1] != "0":
                return False
        elif fields[0] != "TIME-WAIT":
            return False
    return listeners == 1


class LinuxActions:
    """Production commands are fixed; tests inject only the process runner."""

    def __init__(
        self, context: "GuestContext", runner: Callable[..., Any] = subprocess.run
    ) -> None:
        self.context = context
        self.root = context.root.resolve()
        self.role = context.role
        self.runner = runner
        self.config = self.read_json("/etc/campus-meals/remote/e-approved.json")
        if self.config.get("format") != 1:
            raise RemoteError("Stage a reviewed E contract first.")
        self.state_path = self.path(
            "/var/lib/campus-meals/remote/" + context.run_id + "/e-state.json"
        )

    def path(self, absolute: str) -> Path:
        if absolute != KEY_PATH and not absolute.startswith(
            ("/etc/campus-meals/", "/opt/campus-meals/", "/var/lib/campus-meals/")
        ):
            raise RemoteError("Path is outside the reviewed project directories.")
        path = self.root / absolute.lstrip("/")
        for candidate in (path, *path.parents):
            if candidate.is_symlink() or candidate.is_junction():
                raise RemoteError("Redirected E paths are refused.")
        if not path.resolve().is_relative_to(self.root):
            raise RemoteError("E path escaped its root.")
        return path

    def read_json(self, absolute: str) -> dict[str, Any]:
        path = self.path(absolute)
        if self.root == Path("/") and (
            path.stat().st_uid != 0 or path.stat().st_mode & 0o077
        ):
            raise RemoteError("Private E configuration must be root-only.")
        value: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        return value

    def state(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return {}
        value: dict[str, Any] = json.loads(self.state_path.read_text(encoding="utf-8"))
        return value

    def save(self, value: dict[str, Any]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor, temporary = tempfile.mkstemp(dir=self.state_path.parent)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(value, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.state_path)
        finally:
            Path(temporary).unlink(missing_ok=True)

    def command(
        self, args: list[str], *, body: str | None = None, timeout: float = 60
    ) -> str:
        try:
            result = self.runner(
                args,
                input=body,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise RemoteUncertain("Guest command completion is unknown.") from None
        if result.returncode:
            # Docker/SQL errors can include private environment or authentication.
            raise RemoteError("A fixed guest action failed; inspect private state.")
        return str(result.stdout).strip()

    def docker(self, *args: str, body: str | None = None, timeout: float = 60) -> str:
        return self.command(["docker", *args], body=body, timeout=timeout)

    def sql(self, query: str) -> str:
        container = (
            "campus-meals-primary"
            if self.role == "db-primary"
            else "campus-meals-replica"
        )
        secret = (
            "/run/secrets/primary-root"
            if self.role == "db-primary"
            else "/run/secrets/replica-root"
        )
        # MariaDB also removes vertical field labels with --skip-column-names.
        # Keep them for the fixed replication-status parser; scalar queries stay
        # headerless so their existing contracts remain unchanged.
        flags = (
            "--batch --raw"
            if query.strip() == "SHOW SLAVE STATUS\\G"
            else "--batch --skip-column-names --raw"
        )
        return self.docker(
            "exec",
            "-i",
            container,
            "sh",
            "-ec",
            'MYSQL_PWD="$(cat "$1")" exec mariadb -uroot ' + flags,
            "sh",
            secret,
            body=query,
            timeout=180,
        )

    def snapshot(self) -> dict[str, str]:
        info = json.loads(self.docker("container", "inspect", "campus-meals-web"))[0]
        env = dict(item.split("=", 1) for item in info["Config"]["Env"])
        profile = next(
            (
                key
                for key, database in PROFILES.items()
                if env.get("DB_NAME") == database
            ),
            "",
        )
        if not profile:
            raise RemoteError("Unexpected application database.")
        expected_user = "meals_runtime" if profile == "work" else "meals_bench"
        expected_secret = (
            "/run/secrets/runtime-db" if profile == "work" else "/run/secrets/bench-db"
        )
        if (
            env.get("DB_USER") != expected_user
            or env.get("DB_PASSWORD_FILE") != expected_secret
        ):
            raise RemoteError(
                "Application profile credentials are not the reviewed role."
            )
        mounts = [
            row for row in info["Mounts"] if row["Destination"] == expected_secret
        ]
        if (
            len(mounts) != 1
            or mounts[0].get("RW") is not False
            or mounts[0].get("Source") != SECRETS[profile]
        ):
            raise RemoteError(
                "Application credential mount differs from its reviewed source."
            )
        fixed = {
            "environment": {
                key: value for key, value in env.items() if key not in PROFILE_ENV
            },
            "command": info["Config"]["Cmd"],
            "mounts": sorted(
                (
                    {
                        key: row.get(key)
                        for key in ("Source", "Destination", "RW", "Type")
                    }
                    for row in info["Mounts"]
                    if row["Destination"] not in SECRET_MOUNTS
                ),
                key=lambda row: str(row["Destination"]),
            ),
            "read_only": info["HostConfig"]["ReadonlyRootfs"],
            "network_mode": info["HostConfig"]["NetworkMode"],
        }
        return {
            "profile": profile,
            "database": PROFILES[profile],
            "image_id": info["Image"],
            "version": env["APP_VERSION"],
            "fixed_settings_sha256": object_digest(fixed),
            "profile_settings_sha256": self.approved(profile),
        }

    def approved(self, profile: str) -> str:
        validate_profile(profile)
        return object_digest(
            {
                "database": PROFILES[profile],
                "user": "meals_runtime" if profile == "work" else "meals_bench",
                "secret_sha256": hashlib.sha256(
                    self.path(SECRETS[profile]).read_bytes()
                ).hexdigest(),
            }
        )

    def file_hash(self, path: str, field: str) -> None:
        if hashlib.sha256(self.path(path).read_bytes()).hexdigest() != digest(
            self.config[field]
        ):
            raise RemoteError("A staged E input differs from its review.")

    def ingress_config(self) -> tuple[Path, str, str]:
        opened = self.path("/etc/campus-meals/remote/e-ingress-open.conf").read_text(
            encoding="utf-8"
        )
        self.file_hash("/etc/campus-meals/remote/e-ingress-open.conf", "ingress_sha256")
        marker = "        location / {\n            proxy_http_version 1.1;"
        if opened.count(marker) != 1:
            raise RemoteError("Unsupported ingress layout.")
        closed = opened.replace(
            marker,
            "        location / {\n            return 503;\n            proxy_http_version 1.1;",
        )
        return self.path("/etc/campus-meals/ingress/nginx.conf"), opened, closed

    def benchmark_ingress(self) -> str:
        _, opened, _ = self.ingress_config()
        return restricted_ingress(opened, self.config.get("benchmark_source_ip"))

    def restore_key(self) -> Path:
        if self.config.get("restore_key_path") != KEY_PATH:
            raise RemoteError("Review the fixed RAM-only restore key path.")
        path = self.path(KEY_PATH)
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or not 1 <= info.st_size <= 16384
        ):
            raise RemoteError("A private regular restore key is required.")
        if self.root == Path("/"):
            parent = path.parent.stat()
            if (
                info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o600
                or parent.st_uid != 0
                or stat.S_IMODE(parent.st_mode) != 0o700
            ):
                raise RemoteError("Restore key and its directory must be root-private.")
            filesystem = self.command(
                ["findmnt", "-n", "-o", "FSTYPE", "-T", str(path)]
            )
            if filesystem not in {"tmpfs", "ramfs"}:
                raise RemoteError("Restore keys must remain on a RAM filesystem.")
        return path

    def processes(self) -> tuple[set[str], set[str]]:
        master: set[str] = set()
        workers: set[str] = set()
        for line in self.docker(
            "exec", "campus-meals-ingress", "sh", "-c", PROCESS_PROBE
        ).splitlines():
            kind, pid, birth = line.split()
            (master if kind == "master" else workers).add(pid + ":" + birth)
        if len(master) != 1 or not workers:
            raise RemoteError("Incomplete ingress process identity.")
        return master, workers

    def reload(self, content: str) -> None:
        path, _, _ = self.ingress_config()
        candidate = path.with_name("e-candidate.conf")
        candidate.write_text(content, encoding="utf-8")
        self.docker(
            "exec",
            "campus-meals-ingress",
            "nginx",
            "-c",
            "/etc/campus-ingress/e-candidate.conf",
            "-t",
        )
        os.replace(candidate, path)
        self.docker(
            "exec",
            "campus-meals-ingress",
            "nginx",
            "-c",
            "/etc/campus-ingress/nginx.conf",
            "-s",
            "reload",
        )

    def block(self) -> dict[str, Any]:
        path, opened, closed = self.ingress_config()
        current = path.read_text(encoding="utf-8")
        restricted = self.benchmark_ingress()
        if current not in {opened, closed, restricted}:
            raise RemoteError("External ingress changes must not be overwritten.")
        state = self.state()
        if current in {opened, restricted}:
            master, workers = self.processes()
            state.update(master=sorted(master), workers=sorted(workers), blocked=True)
            self.save(state)
            self.reload(closed)
        elif not state.get("blocked"):
            raise RemoteError("Maintenance belongs to an unreviewed operation.")
        return {"blocked": True}

    def drain_app(self) -> dict[str, Any]:
        """Both ingress barriers precede this additional app-only socket check."""
        if self.role != "app-03":
            raise RemoteError("Expected the application-only node.")
        self.verify(self.snapshot()["profile"])
        address = str(ipaddress.IPv4Address(self.context.inventory_identity["ip"]))
        deadline = time.monotonic() + 20
        idle = 0
        while time.monotonic() < deadline:
            rows = self.command(
                ["ss", "-Hant", "sport", "=", ":15050"], timeout=3
            ).splitlines()
            if app_sockets_idle(rows, address):
                idle += 1
            else:
                idle = 0
            if idle == 3 and time.monotonic() < deadline:
                state = self.state()
                state["drained"] = True
                self.save(state)
                return {"idle": True}
            time.sleep(0.5)
        raise RemoteError(
            "Third app still has pending connections. Stop before switching."
        )

    def drain(self) -> dict[str, Any]:
        state = self.state()
        path, _, closed = self.ingress_config()
        if not state.get("blocked") or path.read_text(encoding="utf-8") != closed:
            raise RemoteError("Ingress is not under this operation's barrier.")
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            master, workers = self.processes()
            if master != set(state["master"]):
                raise RemoteError("Ingress master changed while draining.")
            if not workers.intersection(state["workers"]):
                state["drained"] = True
                self.save(state)
                return {"idle": True}
            time.sleep(0.1)
        raise RemoteError("Old ingress workers are still active.")

    def backup_pause(self) -> dict[str, Any]:
        state = self.state()
        if "timers" not in state:
            timers = {}
            for unit in UNITS:
                output = self.command(
                    [
                        "systemctl",
                        "show",
                        unit + ".timer",
                        "--property=ActiveState,UnitFileState",
                    ]
                )
                row = dict(line.split("=", 1) for line in output.splitlines())
                if row.get("ActiveState") not in {"active", "inactive"} or row.get(
                    "UnitFileState"
                ) not in {"enabled", "disabled"}:
                    raise RemoteError("Backup timer state needs review.")
                timers[unit] = row
            state["timers"] = timers
            self.save(state)
        for unit in UNITS:
            self.command(["systemctl", "stop", unit + ".timer"])
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            statuses = [
                self.command(
                    [
                        "systemctl",
                        "show",
                        unit + ".service",
                        "--property=ActiveState",
                        "--value",
                    ]
                )
                for unit in UNITS
            ]
            if all(status == "inactive" for status in statuses):
                state["paused"] = True
                self.save(state)
                return {"idle": True}
            if any(
                status not in {"active", "activating", "deactivating", "inactive"}
                for status in statuses
            ):
                raise RemoteError("Backup service is not in a healthy known state.")
            time.sleep(0.2)
        raise RemoteError("A running backup must finish before maintenance.")

    def backup_restore(self) -> dict[str, Any]:
        state = self.state()
        if not state.get("paused"):
            raise RemoteError("No verified backup pause is recorded.")
        for unit, original in state["timers"].items():
            current = self.command(
                [
                    "systemctl",
                    "show",
                    unit + ".timer",
                    "--property=UnitFileState",
                    "--value",
                ]
            )
            if current != original["UnitFileState"]:
                raise RemoteError("Backup enable state changed outside E.")
            self.command(
                [
                    "systemctl",
                    "start" if original["ActiveState"] == "active" else "stop",
                    unit + ".timer",
                ]
            )
        state["paused"] = False
        self.save(state)
        return {"restored": True}

    def writers(self) -> list[tuple[str, str, str]]:
        addresses = self.config.get("edge_ips", [])
        if len(addresses) not in (2, 3) or len(set(addresses)) != len(addresses):
            raise RemoteError(
                "Two or three reviewed application writer addresses are required."
            )
        for address in addresses:
            if not ipaddress.IPv4Address(address).is_private:
                raise RemoteError("Unexpected writer address.")
        return [
            (user, address, profile)
            for profile, user in (
                ("work", "meals_runtime"),
                ("benchmark", "meals_bench"),
            )
            for address in addresses
        ]

    def idle(self) -> dict[str, Any]:
        self.check_other_sessions()
        active = self.sql("SELECT COUNT(*) FROM information_schema.innodb_trx;")
        if active != "0":
            raise RemoteError("An active database transaction prevents maintenance.")
        return {"idle": True}

    def check_other_sessions(self) -> None:
        allowed = {user for user, _, _ in self.writers()} | {
            "system user",
            "campus_repl",
            "backup_work",
            "backup_bench",
            "campus_backup",
            "campus_backup_bench",
        }
        rows = self.sql(
            "SELECT USER,HOST FROM information_schema.processlist WHERE ID<>CONNECTION_ID();"
        )
        for row in rows.splitlines():
            user, host = row.split("\t", 1)
            if user == "healthcheck" and host.rsplit(":", 1)[0] in {
                "localhost",
                "127.0.0.1",
                "::1",
            }:
                self.check_healthcheck_reader()
                continue
            if user in {
                "backup_work",
                "backup_bench",
                "campus_backup",
                "campus_backup_bench",
            }:
                # Even known backup users cannot keep an active session during DDL.
                raise RemoteRejected(
                    "Wait for the backup connection to close before E."
                )
            if user not in allowed:
                raise RemoteRejected(
                    "An unregistered database session requires review."
                )
            if (
                user in {"meals_runtime", "meals_bench"}
                and host.rsplit(":", 1)[0] not in self.config["edge_ips"]
            ):
                raise RemoteRejected(
                    "An application writer has an unregistered address."
                )

    def check_healthcheck_reader(self) -> None:
        hosts = self.sql(
            "SELECT Host FROM mysql.user WHERE User='healthcheck';"
        ).splitlines()
        if not hosts or not set(hosts) <= {"localhost", "127.0.0.1", "::1"}:
            raise RemoteRejected("The local database healthcheck account needs review.")
        for host in hosts:
            grants = self.sql(f"SHOW GRANTS FOR 'healthcheck'@'{host}';")
            for row in grants.splitlines():
                prefix = row.split(" TO ", 1)[0]
                match = re.fullmatch(r"GRANT (.+) ON .+", prefix)
                if (
                    not match
                    or not set(match[1].split(", "))
                    <= {"USAGE", "SELECT", "REPLICA MONITOR", "BINLOG MONITOR"}
                    or "WITH GRANT OPTION" in row
                ):
                    raise RemoteRejected(
                        "A healthcheck account has unreviewed write or role grants."
                    )

    def writer_fence(self, restore: bool = False) -> dict[str, Any]:
        state = self.state()
        if restore and not state.get("fenced"):
            raise RemoteError("No writer fence belongs to this operation.")
        if not restore and not state.get("fenced"):
            self.check_other_sessions()
            self.check_grants()
            state["fenced"] = True
            self.save(state)
        for user, host, profile in self.writers():
            database = PROFILES[profile].replace("_", r"\_")
            verb, connector = ("GRANT", "TO") if restore else ("REVOKE", "FROM")
            self.sql(
                f"SET SESSION sql_log_bin=0; {verb} INSERT,UPDATE,DELETE ON `{database}`.* {connector} '{user}'@'{host}';"
            )
        if restore:
            state["fenced"] = False
            self.save(state)
            return {"restored": True}
        return {"fenced": True}

    def check_grants(self) -> None:
        for user, host, profile in self.writers():
            grants = self.sql(f"SHOW GRANTS FOR '{user}'@'{host}';")
            database = PROFILES[profile].replace("_", r"\_")
            prefixes = {line.split(" TO ", 1)[0] for line in grants.splitlines()}
            expected = {
                "GRANT USAGE ON *.*",
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON `{database}`.*",
            }
            if prefixes != expected or "WITH GRANT OPTION" in grants:
                raise RemoteError("Existing writer grants need a separate review.")

    def data_digest(self, profile: str) -> str:
        validate_profile(profile)
        container = (
            "campus-meals-primary"
            if self.role == "db-primary"
            else "campus-meals-replica"
        )
        secret = (
            "/run/secrets/primary-root"
            if self.role == "db-primary"
            else "/run/secrets/replica-root"
        )
        dump = self.docker(
            "exec",
            container,
            "bash",
            "-ec",
            'set -o pipefail; secret=$1; shift; MYSQL_PWD="$(cat "$secret")" mariadb-dump -uroot --single-transaction --quick --skip-lock-tables --skip-comments --no-create-info --skip-add-locks --skip-disable-keys --skip-triggers --skip-extended-insert --order-by-primary --no-tablespaces --hex-blob "$@" | sha256sum | cut -d " " -f 1',
            "bash",
            secret,
            PROFILES[profile],
            *TABLES,
            timeout=180,
        )
        violation = self.sql(
            "USE "
            + PROFILES[profile]
            + ";\n"
            + self.path(
                "/opt/campus-meals/remote/recovery/verify-ledger.sql"
            ).read_text(encoding="utf-8")
        )
        if violation != "0":
            raise RemoteError("Order/inventory invariants failed.")
        # Byte-for-byte definition shared with recovery/ledger-digest.sh; hash
        # inside the container to preserve the dump's final newline and encoding.
        return digest(dump)

    def verify(self, profile: str) -> dict[str, Any]:
        validate_profile(profile)
        snapshot = self.snapshot()
        if snapshot["profile"] != profile:
            raise RemoteError("Wrong running application profile.")
        program = (
            "from app.db import transaction\nwith transaction() as c:\n c.execute('SELECT DATABASE() name'); assert c.fetchone()['name']=="
            + repr(PROFILES[profile])
        )
        self.docker("exec", "campus-meals-web", "python", "-c", program)
        address = ipaddress.IPv4Address(self.context.inventory_identity["ip"])
        self.command(
            [
                "curl",
                "--fail",
                "--silent",
                "--max-time",
                "5",
                f"http://{address}:15050/readyz",
            ]
        )
        return {"ready": True}

    def preflight(self, payload: dict[str, Any]) -> dict[str, Any]:
        profile = str(payload["profile"])
        validate_profile(profile)
        if "baseline" in payload:
            validate_baseline(payload["baseline"])
        if self.role in (*EDGES, "app-03"):
            self.file_hash("/opt/campus-meals/p4/edge.yaml", "compose_sha256")
            self.file_hash("/opt/campus-meals/p8/benchmark.yaml", "override_sha256")
            self.file_hash("/etc/campus-meals/p4/network.env", "network_env_sha256")
            current = self.snapshot()
            approved = self.config.get("approved_releases")
            if approved is None:
                approved = [{key: self.config[key] for key in ("image_id", "version")}]
            if (
                not isinstance(approved, list)
                or not approved
                or any(
                    not isinstance(row, dict)
                    or set(row) != {"image_id", "version"}
                    or not isinstance(row["image_id"], str)
                    or not re.fullmatch(r"sha256:[a-f0-9]{64}", row["image_id"])
                    or not isinstance(row["version"], str)
                    or not re.fullmatch(r"p4-[a-f0-9]{16}", row["version"])
                    for row in approved
                )
            ):
                raise RemoteError("Reviewed immutable C release pairs are required.")
            if {
                key: current[key] for key in ("image_id", "version")
            } not in approved or current["fixed_settings_sha256"] != self.config[
                "fixed_settings_sha256"
            ]:
                raise RemoteError("Stage E against the current reviewed release.")
            self.approved("work")
            self.approved("benchmark")
            self.compose_args(profile)
            if self.role == "app-03":
                return {"ready": True}
            path, opened, closed = self.ingress_config()
            if path.read_text(encoding="utf-8") not in {
                opened,
                closed,
                self.benchmark_ingress(),
            }:
                raise RemoteError("Unreviewed ingress configuration.")
        elif self.role == "db-primary":
            self.check_other_sessions()
            # Repeated preflight runs while the operation-owned fence is active.
            if not self.state().get("fenced"):
                self.check_grants()
            if (
                self.sql(
                    "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name IN ('campus_meals','campus_meals_bench');"
                )
                != "2"
            ):
                raise RemoteError("Both prepared schemas are required.")
            if "baseline" in payload:
                self.authenticated_sql(payload["baseline"])
        elif self.role == "db-replica":
            info = json.loads(
                self.docker("container", "inspect", "campus-meals-replica")
            )[0]
            filters = sorted(
                item
                for item in info["Config"]["Cmd"]
                if item.startswith("--replicate-wild-do-table=")
            )
            expected = sorted(
                "--replicate-wild-do-table=" + database.replace("_", r"\_") + ".%"
                for database in PROFILES.values()
            )
            if filters != expected or self.sql("SELECT @@read_only;") != "1":
                raise RemoteError(
                    "Aligned read-only replica needs a separate migration."
                )
            replication = dict(
                (name.strip(), value.strip())
                for line in self.sql("SHOW SLAVE STATUS\\G").splitlines()
                if ": " in line
                for name, value in [line.split(":", 1)]
            )
            if any(
                replication.get(field) != "Yes"
                for field in ("Slave_IO_Running", "Slave_SQL_Running")
            ):
                raise RemoteError(
                    "Both replica threads must be healthy before maintenance."
                )
        elif self.role == "ops-01":
            if (
                self.config.get("ops_storage") != "docker-named-volumes-v1"
                or "ops_uuid" in self.config
            ):
                raise RemoteError("Review the named-volume ops storage contract first.")
            # The P6 installer owns these fixed helpers. A reviewed E contract
            # cannot substitute a program or silently retain the old disk mode.
            for name in ("check-volume.sh", "storage.py"):
                helper = self.path("/etc/campus-meals/observability/" + name)
                if not helper.is_file() or (
                    self.root == Path("/")
                    and (helper.stat().st_uid != 0 or helper.stat().st_mode & 0o022)
                ):
                    raise RemoteError(
                        "Install the reviewed root-owned storage helpers."
                    )
            self.command(
                ["bash", "/etc/campus-meals/observability/check-volume.sh", "ready"]
            )
            for unit in UNITS:
                loaded = self.command(
                    ["systemctl", "show", unit + ".timer", "--property=LoadState"]
                )
                if loaded != "LoadState=loaded":
                    raise RemoteError("Both reviewed backup timers must be installed.")
        if self.role == "db-primary" and len(self.config.get("edge_ips", [])) == 3:
            return {"ready": True, "writer_ips": self.config["edge_ips"]}
        return {"ready": True}

    def compose_args(self, profile: str) -> list[str]:
        """Read effective configuration before replacing either application."""
        validate_profile(profile)
        current = self.snapshot()
        args = [
            "compose",
            "--env-file",
            "/etc/campus-meals/p4/network.env",
            "-f",
            "/opt/campus-meals/p4/edge.yaml",
        ]
        override = "/opt/campus-meals/remote/release-override.json"
        if self.path(override).exists():
            expected = {
                "services": {
                    "web": {
                        "image": current["image_id"],
                        "environment": {"APP_VERSION": current["version"]},
                    }
                }
            }
            if json.loads(self.path(override).read_text(encoding="utf-8")) != expected:
                raise RemoteRejected(
                    "C release override differs from the reviewed running image."
                )
            args += ["-f", override]
        if profile == "benchmark":
            args += ["-f", "/opt/campus-meals/p8/benchmark.yaml"]
        rendered = json.loads(self.docker(*args, "config", "--format", "json"))[
            "services"
        ]["web"]
        observed = json.loads(self.docker("image", "inspect", rendered["image"]))[0][
            "Id"
        ]
        if (
            observed != current["image_id"]
            or rendered["environment"]["APP_VERSION"] != current["version"]
        ):
            raise RemoteRejected(
                "Effective Compose would change the reviewed C release."
            )
        return args

    def authenticated_sql(self, baseline: dict[str, Any]) -> str:
        validate_baseline(baseline)
        if (
            baseline != self.config.get("baseline")
            or self.config.get("isolated_restore_sha256") != baseline["ledger_sha256"]
        ):
            raise RemoteError("A matching independent restore receipt is required.")
        encrypted = self.path(
            "/etc/campus-meals/remote/benchmark-baseline/database.cms"
        )
        if (
            hashlib.sha256(encrypted.read_bytes()).hexdigest()
            != baseline["snapshot_sha256"]
        ):
            raise RemoteError("Frozen benchmark ciphertext changed.")
        # OpenSSL output is gzip data; capture bytes without decoding it as text.
        result = self.runner(
            [
                "openssl",
                "cms",
                "-decrypt",
                "-binary",
                "-inform",
                "DER",
                "-in",
                str(encrypted),
                "-recip",
                str(
                    self.path(
                        "/etc/campus-meals/remote/benchmark-baseline/recipient.crt"
                    )
                ),
                "-inkey",
                str(self.restore_key()),
            ],
            capture_output=True,
            timeout=60,
            check=False,
        )
        if result.returncode:
            raise RemoteError("Benchmark authentication failed.")
        sql = gzip.decompress(result.stdout).decode("utf-8")
        headers = sql.splitlines()[:4]
        expected = [
            "-- CAMPUS_BACKUP_PROFILE:benchmark",
            "-- CAMPUS_BACKUP_DATABASE:campus_meals_bench",
            "-- CAMPUS_BACKUP_SCHEMA_SHA256:" + baseline["schema_sha256"],
            "-- CAMPUS_BACKUP_REVISION:" + str(self.config["dataset_revision"]),
        ]
        if headers != expected:
            raise RemoteError("Authenticated snapshot profile or schema mismatch.")
        return sql

    def restore(self, baseline: dict[str, Any]) -> dict[str, Any]:
        if not self.state().get("fenced"):
            raise RemoteError("A registered-writer fence is required.")
        self.idle()
        sql = self.authenticated_sql(baseline)
        validate_baseline(baseline)
        self.sql(
            "DROP DATABASE campus_meals_bench; CREATE DATABASE campus_meals_bench CHARACTER SET utf8mb4;"
        )
        self.sql("USE campus_meals_bench;\n" + sql)
        return {"restored": True}

    def cache(self, clear: bool) -> dict[str, Any]:
        if clear and not self.state().get("drained"):
            raise RemoteError("Cache reset requires this operation's barrier.")
        code = (
            "from redis import Redis\nr=Redis.from_url('redis://127.0.0.1:6379/0'); keys=list(r.scan_iter(match="
            + repr(CACHE_PATTERN)
            + "))\n"
        )
        if clear:
            code += "\nif keys: r.delete(*keys)\n"
        code += "print(len(list(r.scan_iter(match=" + repr(CACHE_PATTERN) + "))))"
        count = int(self.docker("exec", "campus-meals-web", "python", "-c", code))
        return {"benchmark_keys": count}

    def dispatch(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        allowed_payload = {
            "e.preflight": {"profile", "baseline"},
            "e.approved": {"profile"},
            "e.switch": {"profile"},
            "e.verify": {"profile"},
            "e.resume": {"profile"},
            "e.restore": {"baseline"},
            "e.replica": {"profile", "file", "position", "sha256"},
        }
        if set(payload) - allowed_payload.get(action, set()):
            raise RemoteError("Unexpected E action fields.")
        if action == "e.preflight":
            return self.preflight(payload)
        if action == "e.snapshot":
            return dict(self.snapshot())
        if action == "e.approved":
            return {"sha256": self.approved(str(payload["profile"]))}
        if action == "e.block":
            return self.block()
        if action == "e.drain" and self.role == "app-03":
            return self.drain_app()
        if action == "e.drain":
            return self.drain()
        if action == "e.backup-pause":
            return self.backup_pause()
        if action == "e.backup-restore":
            return self.backup_restore()
        if action == "e.writer-fence":
            return self.writer_fence()
        if action == "e.writer-unfence":
            return self.writer_fence(restore=True)
        if action == "e.idle":
            return self.idle()
        if action in {"e.work-digest", "e.benchmark-digest"}:
            checksum = self.data_digest(
                "work" if action == "e.work-digest" else "benchmark"
            )
            coordinates = self.sql("SHOW MASTER STATUS;").split()
            return {
                "sha256": checksum,
                "file": coordinates[0],
                "position": int(coordinates[1]),
            }
        if action == "e.replica":
            profile = str(payload["profile"])
            validate_profile(profile)
            filename, position = payload["file"], payload["position"]
            if (
                not isinstance(filename, str)
                or not re.fullmatch(r"[a-zA-Z0-9_.-]+", filename)
                or type(position) is not int
                or position < 0
            ):
                raise RemoteError("Invalid replica coordinates.")
            value = self.sql(f"SELECT MASTER_POS_WAIT('{filename}',{position},30);")
            return {
                "matched": value.isdigit()
                and self.data_digest(profile) == digest(payload["sha256"])
            }
        if action == "e.restore":
            return self.restore(payload["baseline"])
        if action in {"e.cache-clear", "e.cache-verify"}:
            return self.cache(action == "e.cache-clear")
        if action == "e.verify":
            return self.verify(str(payload["profile"]))
        if action == "e.switch":
            profile = str(payload["profile"])
            validate_profile(profile)
            if not self.state().get("drained"):
                raise RemoteError(
                    "Both-ingress coordinator must drain this node first."
                )
            self.preflight({"profile": profile})
            args = self.compose_args(profile)
            self.docker(
                *args,
                "up",
                "-d",
                "--no-deps",
                "--force-recreate",
                "--pull",
                "never",
                "--wait",
                "web",
                timeout=120,
            )
            return {"switched": True}
        if action == "e.resume":
            self.verify(str(payload["profile"]))
            if self.role == "app-03":
                state = self.state()
                if not state.get("drained"):
                    raise RemoteError("App maintenance was not established.")
                state.update(drained=False)
                self.save(state)
                return {"resumed": True}
            path, opened, closed = self.ingress_config()
            if path.read_text(encoding="utf-8") != closed:
                raise RemoteError("Ingress reopening requires the recorded barrier.")
            self.reload(
                self.benchmark_ingress()
                if payload["profile"] == "benchmark"
                else opened
            )
            state = self.state()
            state.update(blocked=False, drained=False)
            self.save(state)
            return {"resumed": True}
        raise RemoteError("Unsupported E action.")


def handle(
    action: str, payload: dict[str, Any], context: "GuestContext"
) -> dict[str, Any]:
    return LinuxActions(context).dispatch(action, payload)
