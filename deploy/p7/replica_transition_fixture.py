"""Exercise the real guest adapter using isolated synthetic local MariaDB data.

Only desktop-linux Docker is supported. No SSH, cloud config, host port or real
credential is accepted. Source account '%' is limited to this disposable internal
network; production peer-grant correctness remains a separate unit/operating gate.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import subprocess
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from deploy.p7.replica_transition import (
    DATABASES,
    FILTERS,
    OLD,
    OLD_VOLUME,
    Contract,
    TransitionError,
)
from deploy.p7.replica_transition_guest import (
    DOCKER,
    SECRET_DIR,
    STATE_DIR,
    GuestAdapter,
    parse_replication_status,
)

PC = ["docker", "--context", "desktop-linux"]
IMAGE = "mariadb:11.4.8"
LABEL = "campus-meals.replica-fixture"


def safe_local_path(path: Path, parent: Path) -> None:
    if any(item.is_symlink() or item.is_junction() for item in (path, *path.parents)):
        raise TransitionError("Redirected fixture paths are forbidden.")
    if not path.resolve().is_relative_to(parent.resolve()):
        raise TransitionError("Fixture path escaped its owned directory.")


class LocalDocker:
    def __init__(self, output: Path) -> None:
        self.output = output
        self.root = output / "guest"
        self.prefix = "campus-replica-fixture-" + uuid.uuid4().hex[:12]
        self.network = self.prefix + "-net"
        self.primary = self.prefix + "-primary"
        self.containers: set[str] = set()
        self.volumes: set[str] = set()
        self.network_created = False
        self.mapping: dict[str, str] = {}
        self.contract: Contract | None = None
        self.client_counter = 0
        self.commands = 0
        self.endpoint: str | None = None
        self.diagnostics: dict[str, Any] = {}

    def pc(
        self,
        *args: str,
        stdin: bytes | None = None,
        output: Path | None = None,
    ) -> str:
        context_lookup = args == ("context", "inspect", "desktop-linux")
        if self.endpoint is None and not context_lookup:
            raise TransitionError("Validate the local Docker endpoint first.")
        prefix = PC if context_lookup else ["docker", "--host", str(self.endpoint)]
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.upper().startswith(("DOCKER_", "TF_", "CLOUDSTACK_"))
            and key.upper() not in {"BASH_ENV", "ENV"}
        }
        environment["MSYS_NO_PATHCONV"] = "1"
        try:
            if output is None:
                result = subprocess.run(
                    [*prefix, *args],
                    input=stdin,
                    capture_output=True,
                    env=environment,
                    timeout=120,
                    check=False,
                )
                if result.returncode:
                    raise TransitionError("Local fixture Docker command failed.")
                self.commands += 1
                return result.stdout.decode("utf-8").strip()
            with output.open("xb") as stream:
                result = subprocess.run(
                    [*prefix, *args],
                    input=stdin,
                    stdout=stream,
                    stderr=subprocess.DEVNULL,
                    env=environment,
                    timeout=600,
                    check=False,
                )
            if result.returncode:
                raise TransitionError("Local fixture streamed command failed.")
            self.commands += 1
            return ""
        except (OSError, subprocess.TimeoutExpired, UnicodeError):
            raise TransitionError("Local fixture command could not complete.") from None

    def exists(self, kind: str, name: str) -> bool:
        if kind not in {"container", "volume", "network"}:
            raise TransitionError("Unsupported fixture resource kind.")
        formatter = "{{.Names}}" if kind == "container" else "{{.Name}}"
        args = [
            kind,
            "ls",
            *(["-a"] if kind == "container" else []),
            "--format",
            formatter,
        ]
        return name in self.pc(*args).splitlines()

    def own_volume(self, name: str) -> None:
        if self.exists("volume", name):
            raise TransitionError("Fixture volume already exists.")
        self.volumes.add(name)
        self.pc("volume", "create", "--label", f"{LABEL}={self.prefix}", name)

    def run(self, name: str, *args: str) -> None:
        if self.exists("container", name):
            raise TransitionError("Fixture container already exists.")
        self.containers.add(name)
        self.pc(
            "run",
            "-d",
            "--name",
            name,
            "--pull=never",
            "--network",
            self.network,
            "--label",
            f"{LABEL}={self.prefix}",
            *args,
        )

    def sql(self, container: str, query: str, *, primary: bool = True) -> str:
        filename = "primary-admin.cnf" if primary else "replica-admin.cnf"
        return self.pc(
            "exec",
            "-i",
            container,
            "mariadb",
            f"--defaults-extra-file=/run/secrets/{filename}",
            "--protocol=tcp",
            "--host=127.0.0.1",
            "--batch",
            *([] if query.rstrip().endswith(r"\G") else ["--skip-column-names"]),
            "--raw",
            stdin=(query.rstrip() + "\n").encode(),
        )

    def ready(self, container: str, *, primary: bool) -> None:
        for _ in range(90):
            try:
                if self.sql(container, "SELECT 1;", primary=primary) == "1":
                    return
            except TransitionError:
                pass
            time.sleep(1)
        raise TransitionError("Local synthetic database did not become ready.")

    def translated(self, value: str) -> str:
        if value in self.mapping:
            return self.mapping[value]
        if value.startswith("type=volume,src="):
            for logical, actual in self.mapping.items():
                value = value.replace(f"src={logical},", f"src={actual},")
        if value.startswith("type=bind,src="):
            source = value.split("src=", 1)[1].split(",", 1)[0]
            if (
                source == SECRET_DIR
                or source == SECRET_DIR + "/source.cnf"
                or source.startswith(STATE_DIR + "/")
            ):
                native = (self.root / source.lstrip("/")).resolve().as_posix()
                value = value.replace("src=" + source + ",", "src=" + native + ",")
            else:
                raise TransitionError("Unreviewed guest bind refused by local fixture.")
        return value

    def __call__(
        self, args: list[str], *, stdin: bytes | None = None, output: Path | None = None
    ) -> str:
        if args[:3] != DOCKER:
            raise TransitionError(
                "Only the reviewed guest Docker commands are allowed."
            )
        command = [self.translated(value) for value in args[3:]]
        if not command:
            raise TransitionError("Empty guest command.")
        if command[0] == "info":
            # The local adapter's disk probe is synthetic: this path represents
            # its guest filesystem, not Docker Desktop's actual root disk.
            return "/var/lib/docker"
        if command[0] == "run":
            if "--network" in command:
                command[command.index("--network") + 1] = self.network
            else:
                command[1:1] = ["--network", self.network]
            command[1:1] = ["--label", f"{LABEL}={self.prefix}"]
            if "--name" not in command:
                self.client_counter += 1
                command[1:1] = ["--name", f"{self.prefix}-client-{self.client_counter}"]
            name = command[command.index("--name") + 1]
            if not name.startswith(self.prefix + "-"):
                raise TransitionError("Unowned fixture container name.")
            self.containers.add(name)
        if command[:2] == ["volume", "create"]:
            command[2:2] = ["--label", f"{LABEL}={self.prefix}"]
            self.volumes.add(command[-1])
        if command[0] == "rename":
            self.containers.add(command[2])
        value = self.pc(*command, stdin=stdin, output=output)
        if command[:2] == ["container", "inspect"]:
            rows = json.loads(value)
            reverse = {actual: logical for logical, actual in self.mapping.items()}
            for row in rows:
                for mount in row.get("Mounts", []):
                    mount["Name"] = reverse.get(mount.get("Name"), mount.get("Name"))
            return json.dumps(rows)
        if command[:2] in (["container", "ls"], ["volume", "ls"]):
            reverse = {actual: logical for logical, actual in self.mapping.items()}
            return "\n".join(reverse.get(line, line) for line in value.splitlines())
        return value

    def setup(self) -> tuple[Contract, GuestAdapter]:
        context = json.loads(self.pc("context", "inspect", "desktop-linux"))
        endpoint = context[0]["Endpoints"]["docker"]["Host"]
        if not isinstance(endpoint, str) or not (
            re.fullmatch(r"npipe:/{2,4}\./pipe/[A-Za-z0-9_.-]+", endpoint)
            or endpoint.startswith("unix:///")
            and ".." not in Path(endpoint[7:]).parts
        ):
            raise TransitionError("desktop-linux must resolve to a local pipe/socket.")
        self.endpoint = endpoint
        image = json.loads(self.pc("image", "inspect", IMAGE))[0]["Id"]
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise TransitionError("Pinned local MariaDB image is unavailable.")
        if self.exists("network", self.network):
            raise TransitionError("Fixture network already exists.")
        self.network_created = True
        self.pc(
            "network",
            "create",
            "--internal",
            "--label",
            f"{LABEL}={self.prefix}",
            self.network,
        )
        secret = self.root / SECRET_DIR.lstrip("/")
        secret.mkdir(parents=True, mode=0o700)
        for filename in (
            "primary-root",
            "replica-root",
            "replica-password",
            "seed-password",
        ):
            (secret / filename).write_text(secrets.token_hex(32), encoding="ascii")
        for role in ("primary", "replica"):
            password = (secret / f"{role}-root").read_text()
            (secret / f"{role}-admin.cnf").write_text(
                f"[client]\nuser=root\npassword={password}\n"
            )
        primary_volume = self.prefix + "-primary-data"
        old_volume = self.prefix + "-old-data"
        self.own_volume(primary_volume)
        self.own_volume(old_volume)
        secret_mount = (
            f"type=bind,src={secret.resolve().as_posix()},dst=/run/secrets,readonly"
        )
        self.run(
            self.primary,
            "--mount",
            secret_mount,
            "--mount",
            f"type=volume,src={primary_volume},dst=/var/lib/mysql",
            "-e",
            "MARIADB_ROOT_PASSWORD_FILE=/run/secrets/primary-root",
            image,
            "--server-id=1",
            "--log-bin=mysql-bin",
            "--binlog-format=ROW",
        )
        self.ready(self.primary, primary=True)
        primary_info = json.loads(self.pc("container", "inspect", self.primary))[0]
        primary_ip = primary_info["NetworkSettings"]["Networks"][self.network][
            "IPAddress"
        ]
        schema = (Path(__file__).resolve().parents[2] / "app/schema.sql").read_text()
        for database in DATABASES:
            self.sql(
                self.primary,
                f"CREATE DATABASE `{database}`; USE `{database}`;\n"
                + schema
                + "\n"
                + seed_rows(),
            )
        seed_password = (secret / "seed-password").read_text()
        repl_password = (secret / "replica-password").read_text()
        self.sql(
            self.primary,
            f"CREATE USER 'campus_seed'@'%' IDENTIFIED BY '{seed_password}';"
            "GRANT RELOAD, BINLOG MONITOR ON *.* TO 'campus_seed'@'%';"
            "GRANT SELECT, SHOW VIEW, TRIGGER ON `campus\\_meals`.* TO 'campus_seed'@'%';"
            "GRANT SELECT, SHOW VIEW, TRIGGER ON `campus\\_meals\\_bench`.* TO 'campus_seed'@'%';"
            f"CREATE USER 'campus_repl'@'%' IDENTIFIED BY '{repl_password}';"
            "GRANT REPLICATION SLAVE ON *.* TO 'campus_repl'@'%';",
        )
        (secret / "source.cnf").write_text(
            f"[client]\nhost={primary_ip}\nuser=campus_seed\npassword={seed_password}\n"
        )
        old = self.prefix + "-old"
        self.run(
            old,
            "--mount",
            secret_mount,
            "--mount",
            f"type=volume,src={old_volume},dst=/var/lib/mysql",
            "--mount",
            f"type=bind,src={self.output.resolve().as_posix()},dst=/fixture",
            "--label",
            "campus-meals.role=replica",
            "-e",
            "MARIADB_ROOT_PASSWORD_FILE=/run/secrets/replica-root",
            image,
            "--server-id=2",
            "--read-only=1",
            "--relay-log=replica-relay",
            "--replicate-wild-do-table=campus_meals.%",
        )
        self.ready(old, primary=False)
        dump = self.output / "initial-synthetic.sql"
        self.pc(
            "exec",
            old,
            "mariadb-dump",
            "--defaults-extra-file=/run/secrets/source.cnf",
            "--single-transaction",
            "--master-data=2",
            "--quick",
            "--databases",
            DATABASES[0],
            output=dump,
        )
        matches = re.findall(
            r"^-- CHANGE MASTER TO MASTER_LOG_FILE='([A-Za-z0-9_.-]+)', MASTER_LOG_POS=([0-9]+);$",
            dump.read_text(),
            flags=re.MULTILINE,
        )
        if len(matches) != 1:
            raise TransitionError("Fixture initial snapshot lacks one coordinate.")
        self.pc(
            "exec",
            old,
            "sh",
            "-ec",
            "mariadb --defaults-extra-file=/run/secrets/replica-admin.cnf --protocol=tcp -h127.0.0.1 < /fixture/initial-synthetic.sql",
        )
        file, position = matches[0]
        self.sql(
            old,
            f"CHANGE MASTER TO MASTER_HOST='{primary_ip}', MASTER_USER='campus_repl', MASTER_PASSWORD='{repl_password}', MASTER_LOG_FILE='{file}', MASTER_LOG_POS={position}, MASTER_USE_GTID=no; START SLAVE;",
            primary=False,
        )
        cutoff = time.monotonic() + 45
        while time.monotonic() < cutoff:
            report = self.sql(old, "SHOW SLAVE STATUS\\G", primary=False)
            if not report:
                terminated = self.sql(old, "SHOW SLAVE STATUS\\G\n", primary=False)
                self.diagnostics["vertical_eof_bytes"] = len(report)
                self.diagnostics["vertical_newline_bytes"] = len(terminated)
                report = terminated
            fields = parse_replication_status(report)
            self.diagnostics["initial_replication"] = {
                key: fields.get(key, "missing")
                for key in (
                    "Slave_IO_Running",
                    "Slave_SQL_Running",
                    "Last_IO_Errno",
                    "Last_SQL_Errno",
                )
            }
            if any(
                fields.get(key) not in {None, "0"}
                for key in ("Last_IO_Errno", "Last_SQL_Errno")
            ):
                raise TransitionError("Fixture initial replication reported an error.")
            if (
                fields.get("Slave_IO_Running")
                == fields.get("Slave_SQL_Running")
                == "Yes"
            ):
                waited = self.sql(
                    old,
                    f"SELECT MASTER_POS_WAIT('{file}',{position},5);",
                    primary=False,
                )
                if waited.isdigit():
                    break
            time.sleep(1)
        else:
            raise TransitionError("Fixture work-only replica did not catch up.")
        old_info = json.loads(self.pc("container", "inspect", old))[0]
        now = datetime.now(UTC)
        contract = Contract(
            "align-" + now.strftime("%Y%m%dT%H%M%SZ"),
            primary_ip,
            str(uuid.uuid4()),
            old_info["Id"],
            image,
            int(time.time()) + 1800,
            2 * 1024**3,
        )
        self.contract = contract
        self.mapping = {
            OLD: old,
            OLD_VOLUME: old_volume,
            contract.saved_name: self.prefix + "-saved",
            contract.new_volume: self.prefix + "-new-data",
            f"{OLD}-failed-{contract.run_id}": self.prefix + "-failed",
        }
        identity = self.root / "var/lib/cloud/data/instance-id"
        identity.parent.mkdir(parents=True)
        identity.write_text(contract.instance_id)
        (self.root / "var/lib/docker").mkdir()
        return contract, GuestAdapter(self, self.root)

    def cleanup(self) -> None:
        for name in sorted(self.containers):
            if not self.exists("container", name):
                continue
            raw = self.pc("container", "inspect", name)
            row = json.loads(raw)[0]
            if row.get("Config", {}).get("Labels", {}).get(
                LABEL
            ) != self.prefix or not name.startswith(self.prefix + "-"):
                raise TransitionError("Fixture cleanup container ownership mismatch.")
            self.pc("container", "rm", "-f", row["Id"])
        for name in sorted(self.volumes):
            if not self.exists("volume", name):
                continue
            raw = self.pc("volume", "inspect", name)
            row = json.loads(raw)[0]
            if row.get("Labels", {}).get(LABEL) != self.prefix or not name.startswith(
                self.prefix + "-"
            ):
                raise TransitionError("Fixture cleanup volume ownership mismatch.")
            self.pc("volume", "rm", name)
        if self.network_created:
            if self.exists("network", self.network):
                raw = self.pc("network", "inspect", self.network)
                row = json.loads(raw)[0]
                if row.get("Labels", {}).get(LABEL) != self.prefix:
                    raise TransitionError("Fixture cleanup network ownership mismatch.")
                self.pc("network", "rm", row["Id"])
        if self.endpoint is not None:
            for kind in ("container", "volume", "network"):
                command = [kind, "ls", "-q", "--filter", f"label={LABEL}={self.prefix}"]
                if kind == "container":
                    command.insert(2, "-a")
                if self.pc(*command):
                    raise TransitionError(
                        "Owned fixture resources remain after cleanup."
                    )
        # Delete only this run's synthetic files. The checked output parent is new.
        for path in self.root.rglob("*"):
            safe_local_path(path, self.root)
            if path.is_file():
                path.unlink()
        initial = self.output / "initial-synthetic.sql"
        safe_local_path(initial, self.output)
        if initial.is_file():
            initial.unlink()


def seed_rows() -> str:
    return """
INSERT INTO users (id,username,password_hash,role) VALUES (1,'fixture','synthetic','STUDENT');
INSERT INTO sessions (token_hash,user_id,csrf_token,expires_at) VALUES (REPEAT('a',64),1,'synthetic','2030-01-01');
INSERT INTO restaurants (id,name) VALUES (1,'fixture');
INSERT INTO menus (id,restaurant_id,name,description,price_won) VALUES (1,1,'fixture','AUTO_INCREMENT=777',1000);
INSERT INTO daily_inventory (id,menu_id,service_date,supply,remaining) VALUES (1,1,'2026-12-06',10,9);
INSERT INTO orders (id,user_id,inventory_id,quantity,unit_price_won,status) VALUES (1,1,1,1,1000,'PLACED');
INSERT INTO idempotency_requests (user_id,request_key,inventory_id,quantity,order_id) VALUES (1,'synthetic',1,1,1);
INSERT INTO order_events (order_id,status) VALUES (1,'PLACED');
"""


def exercise(output: Path) -> dict[str, Any]:
    output = output.absolute()
    safe_local_path(output, Path(__file__).resolve().parents[2] / ".local")
    if output.exists() or output.is_symlink():
        raise TransitionError("Use a new local fixture output directory.")
    output.mkdir(parents=True)
    docker = LocalDocker(output)
    result: dict[str, Any] = {
        "scope": "desktop-linux-only",
        "credential_scope": "isolated-synthetic-network",
        "production_exact_peer_grants_tested": False,
        "production_capacity_tested": False,
        "ssh": False,
        "cloud": False,
    }
    try:
        contract, guest = docker.setup()
        baseline = guest.preflight(contract)
        guest.preserve(contract, baseline)
        guest.seed(contract, baseline)
        guest.restart(contract, baseline)
        result["forward"] = guest.verify(contract, baseline)
        guest.rollback(contract, baseline)
        result["rollback"] = guest.state(contract)["rolled_back"]
        result["primary_unchanged"] = (
            guest.fingerprints(contract, OLD, source=True) == baseline["source"]
        )
        if not result["primary_unchanged"]:
            raise TransitionError("Fixture primary changed across transition/rollback.")
        result["baseline"] = baseline["source"]
        result["filters"] = list(FILTERS)
        result["passed"] = True
        return result
    finally:
        try:
            docker.cleanup()
            result["owned_resources_cleaned"] = True
        except TransitionError:
            result["owned_resources_cleaned"] = False
            raise
        finally:
            result["docker_commands"] = docker.commands
            result["diagnostics"] = docker.diagnostics
            (output / "result.json").write_text(
                json.dumps(result, indent=2) + "\n", encoding="utf-8"
            )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = exercise(args.output)
    except TransitionError as error:
        raise SystemExit(str(error)) from None
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
