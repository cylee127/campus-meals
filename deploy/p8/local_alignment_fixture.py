"""Run E against disposable local Docker services, never cloud inventories."""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from deploy.p4.release_manifest import source_manifest, verify_source_manifest
from deploy.p4.release_runtime import PROCESS_PROBE
from deploy.p8.conditions import (
    backup_due,
    build_conditions,
    compare_conditions,
    operation_lock,
    validate_baseline,
)
from deploy.p8.profile_transition import Controller, ProfileError
from deploy.p8.reset_fixture import reset_benchmark

DOCKER = ("docker", "--context", "desktop-linux")
LABEL = "campus-meals.alignment"
ROLES = ("edge-app-01", "edge-app-02")
DATABASES = {"work": "campus_meals", "benchmark": "campus_meals_bench"}


def hash_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def object_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def mount_hash(info: dict[str, Any]) -> str:
    mounts = [
        {key: item.get(key) for key in ("Type", "Source", "Destination", "RW")}
        for item in info["Mounts"]
    ]
    return object_hash(sorted(mounts, key=lambda item: str(item["Destination"])))


def save(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".part")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    os.replace(temporary, path)


class Fixture:
    def __init__(self, directory: Path, *, app_count: int = 2) -> None:
        if type(app_count) is not int or app_count not in (2, 3):
            raise ValueError("Expected two or three fixture applications.")
        self.applications: tuple[str, ...] = (
            (*ROLES, "app-03") if app_count == 3 else ROLES
        )
        self.repo = Path(__file__).resolve().parents[2]
        self.directory = directory.resolve()
        if not self.directory.is_relative_to(self.repo / ".local"):
            raise ValueError("Local E fixture output must stay inside project .local.")
        self.directory.mkdir(parents=True, exist_ok=False)
        self.run_id = "cm-alignment-" + uuid4().hex[:16]
        self.network = self.run_id + "-net"
        self.lock_path = self.directory / "operation.lock"
        self.shared = self.directory / "fixture"
        self.shared.mkdir()
        self.state = self.directory / "state"
        self.state.mkdir()
        self.containers: list[str] = []
        self.identities: dict[str, str] = {}
        self.mounts: dict[str, str] = {}
        self.network_id = ""
        self.images: list[str] = []
        self.steps: list[dict[str, Any]] = []
        self.passwords = {
            name: secrets.token_hex(24)
            for name in (
                "root",
                "work",
                "bench",
                "student",
                "staff",
                "bench_student",
                "replication",
            )
        }
        self.ips: dict[str, str] = {}
        self.image_id = ""
        self.version = ""
        self.profile = "work"
        self.maintenance = False
        self.write_fenced = False
        self.old_workers: set[str] = set()
        self.master: set[str] = set()
        self.fail_second = False
        self.reject_last = False
        self.baseline: dict[str, Any] = {}
        self.baseline_path = Path()

    def emit(self, step: str, **data: Any) -> None:
        row = dict(step=step, **data)
        self.steps.append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)

    def command(
        self,
        args: list[str],
        *,
        input_text: str | None = None,
        check: bool = True,
        timeout: float = 120,
    ) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            args,
            cwd=self.repo,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env={**os.environ, "MSYS_NO_PATHCONV": "1"},
        )
        if check and result.returncode:
            message = (result.stderr or result.stdout)[-3000:]
            for value in self.passwords.values():
                message = message.replace(value, "<fixture-secret>")
            raise RuntimeError(
                f"Local E command failed ({result.returncode}): {message}"
            )
        return result

    def docker(
        self,
        *args: str,
        input_text: str | None = None,
        check: bool = True,
        timeout: float = 120,
    ) -> str:
        if args and args[0] == "exec":
            target_index = 2 if args[1] == "-i" else 1
            self.owned(args[target_index])
        return self.command(
            [*DOCKER, *args], input_text=input_text, check=check, timeout=timeout
        ).stdout.strip()

    def inspect(self, name: str) -> dict[str, Any]:
        return dict(json.loads(self.docker("container", "inspect", name))[0])

    def owned(self, name: str) -> dict[str, Any]:
        info = self.inspect(name)
        network = json.loads(self.docker("network", "inspect", self.network))[0]
        checks = {
            "container_id": info["Id"] == self.identities.get(name),
            "container_label": info["Config"].get("Labels", {}).get(LABEL)
            == self.run_id,
            "attachment": set(info["NetworkSettings"]["Networks"]) == {self.network},
            "unpublished": not info["HostConfig"].get("PortBindings"),
            "unprivileged": not info["HostConfig"].get("Privileged"),
            "mounts": mount_hash(info) == self.mounts.get(name),
            "network_id": network["Id"] == self.network_id,
            "internal": network["Internal"],
            "network_label": network.get("Labels", {}).get(LABEL) == self.run_id,
        }
        failed = [key for key, passed in checks.items() if not passed]
        if failed:
            raise RuntimeError("Local fixture isolation changed: " + ",".join(failed))
        return info

    def run(self, name: str, *args: str) -> None:
        for index, argument in enumerate(args):
            if argument == "-v":
                source = args[index + 1].rsplit(":/", 1)[0]
                if not Path(source).resolve().is_relative_to(self.directory):
                    raise ValueError("Fixture host bind escaped its private directory.")
        if name not in self.containers:
            self.containers.append(name)
        self.docker(
            "run",
            "-d",
            "--name",
            name,
            "--label",
            f"{LABEL}={self.run_id}",
            "--network",
            self.network,
            *args,
        )
        info = self.inspect(name)
        self.identities[name] = info["Id"]
        self.mounts[name] = mount_hash(info)

    def env_file(self, path: Path, values: dict[str, str]) -> None:
        path.write_text(
            "".join(f"{key}={value}\n" for key, value in values.items()),
            encoding="utf-8",
            newline="\n",
        )
        path.chmod(0o600)

    def sql(self, node: str, sql: str, database: str = "") -> str:
        if node not in {"primary", "replica", "restore"} or database not in {
            "",
            *DATABASES.values(),
        }:
            raise ValueError("Unapproved local SQL endpoint.")
        name = self.run_id + "-" + node
        self.owned(name)
        args = [
            "exec",
            "-i",
            name,
            "mariadb",
            "--defaults-extra-file=/run/e/admin.cnf",
            "--batch",
            "--skip-column-names",
        ]
        if database:
            args.append(database)
        return self.docker(*args, input_text=sql)

    def client(
        self,
        action: str,
        *,
        profile: str = "work",
        database: str = "",
        node: str = "primary",
    ) -> dict[str, Any]:
        self.owned(self.run_id + "-client")
        output = self.docker(
            "exec",
            self.run_id + "-client",
            "python",
            "/fixture/alignment_fixture_client.py",
            action,
            "--profile",
            profile,
            "--database",
            database,
            "--node",
            node,
            timeout=240,
        )
        lines = [
            line.removeprefix("FIXTURE_RESULT=")
            for line in output.splitlines()
            if line.startswith("FIXTURE_RESULT=")
        ]
        if len(lines) != 1:
            raise RuntimeError(
                "The fixture helper did not return one structured result."
            )
        return dict(json.loads(lines[0]))

    def prepare(self) -> None:
        network_ids = self.docker("network", "ls", "--format", "{{.ID}}").splitlines()
        networks = json.loads(self.docker("network", "inspect", *network_ids))
        occupied = [
            ipaddress.ip_network(item["Subnet"], strict=False)
            for net in networks
            for item in (net.get("IPAM", {}).get("Config") or [])
            if item.get("Subnet")
        ]
        candidates = list(ipaddress.IPv4Network("10.240.0.0/12").subnets(new_prefix=24))
        offset = secrets.randbelow(len(candidates))
        subnet = next(
            net
            for net in candidates[offset:] + candidates[:offset]
            if not any(other.version == 4 and net.overlaps(other) for other in occupied)
        )
        self.network_id = self.docker(
            "network",
            "create",
            "--internal",
            "--subnet",
            str(subnet),
            "--label",
            f"{LABEL}={self.run_id}",
            self.network,
        )
        self.ips = {
            name: str(subnet[index])
            for name, index in {
                "primary": 21,
                "replica": 22,
                "restore": 23,
                "redis": 24,
                "edge-app-01": 11,
                "edge-app-02": 12,
                **({"app-03": 13} if len(self.applications) == 3 else {}),
                "ingress": 31,
            }.items()
        }
        for filename in ("alignment_fixture_client.py",):
            shutil.copyfile(Path(__file__).with_name(filename), self.shared / filename)
        shutil.copyfile(
            self.repo / "scenarios/seed_benchmark.py", self.shared / "seed_benchmark.py"
        )
        for filename in ("bootstrap-replica.sh", "backup.sh", "account-grants.sh"):
            shutil.copyfile(self.repo / "deploy/p7" / filename, self.shared / filename)
        for filename in ("restore-isolated.sh", "verify-ledger.sql"):
            shutil.copyfile(self.repo / "recovery" / filename, self.shared / filename)
        db_env = self.directory / "database.env"
        self.env_file(
            db_env,
            {"MARIADB_ROOT_PASSWORD": self.passwords["root"], "MARIADB_ROOT_HOST": "%"},
        )
        for node in ("primary", "replica", "restore"):
            flags = {
                "primary": [
                    "--server-id=1",
                    "--log-bin=mysql-bin",
                    "--binlog-format=ROW",
                ],
                "replica": [
                    "--server-id=2",
                    "--read-only=1",
                    "--relay-log=replica-relay",
                    r"--replicate-wild-do-table=campus\_meals.%",
                    r"--replicate-wild-do-table=campus\_meals\_bench.%",
                ],
                "restore": [],
            }[node]
            work = self.directory / node
            work.mkdir()
            (work / "admin.cnf").write_text(
                "[client]\nuser=root\npassword=" + self.passwords["root"] + "\n",
                encoding="ascii",
                newline="\n",
            )
            self.run(
                self.run_id + "-" + node,
                "--ip",
                self.ips[node],
                "--env-file",
                str(db_env),
                "-v",
                f"{work.as_posix()}:/work",
                "-v",
                f"{self.shared.as_posix()}:/fixture:ro",
                "--health-cmd",
                "healthcheck.sh --connect --innodb_initialized",
                "--health-interval",
                "1s",
                "--health-retries",
                "90",
                "mariadb:11.4.8",
                *flags,
            )
        self.run(
            self.run_id + "-redis", "--ip", self.ips["redis"], "redis:7.4.7-alpine"
        )
        if len(self.applications) == 3:
            for idx, role in enumerate(self.applications[1:], start=25):
                name = "redis-" + role
                self.ips[name] = str(subnet[idx])
                self.run(
                    self.run_id + "-" + name,
                    "--ip",
                    self.ips[name],
                    "redis:7.4.7-alpine",
                )
        source = source_manifest(self.repo)
        tag = "campus-meals-alignment:" + self.run_id
        self.images.append(tag)
        self.docker(
            "build",
            "--target",
            "runtime",
            "--label",
            f"{LABEL}={self.run_id}",
            "-t",
            tag,
            ".",
            timeout=300,
        )
        verify_source_manifest(self.repo, source)
        self.image_id = json.loads(self.docker("image", "inspect", tag))[0]["Id"]
        self.version = source["version"]
        save(self.directory / "source-manifest.json", source)
        tls = self.shared / "tls"
        tls.mkdir()
        openssl = shutil.which("openssl")
        if openssl is None:
            raise RuntimeError("Git Bash OpenSSL is required.")
        self.command(
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=campus-meals.test",
                "-addext",
                "subjectAltName=DNS:campus-meals.test",
                "-keyout",
                str(tls / "edge.key"),
                "-out",
                str(tls / "edge.crt"),
            ]
        )
        client_env = self.directory / "client.env"
        self.env_file(
            client_env,
            {
                "FIXTURE_RUN_ID": self.run_id,
                "ROOT_PASSWORD": self.passwords["root"],
                "BENCH_DB_PASSWORD": self.passwords["bench"],
                "WORK_DB_PASSWORD": self.passwords["work"],
                "REPLICATION_PASSWORD": self.passwords["replication"],
                "STUDENT_PASSWORD": self.passwords["student"],
                "STAFF_PASSWORD": self.passwords["staff"],
                "BENCH_STUDENT_PASSWORD": self.passwords["bench_student"],
                "REDIS_URL": f"redis://{self.ips['redis']}:6379/0",
                "INGRESS_IP": self.ips["ingress"],
                "FIXTURE_APPS": ",".join(self.applications),
                "FIXTURE_CACHES": ",".join(
                    dict.fromkeys(self.redis_url(r) for r in self.applications)
                ),
                "PYTHONPATH": "/srv:/fixture",
            },
        )
        self.run(
            self.run_id + "-client",
            "--user",
            "0:0",
            "--read-only",
            "--tmpfs",
            "/tmp",
            "--env-file",
            str(client_env),
            "-v",
            f"{self.shared.as_posix()}:/fixture:ro",
            "-v",
            f"{self.state.as_posix()}:/state",
            "--entrypoint",
            "sleep",
            self.image_id,
            "infinity",
        )
        deadline = time.monotonic() + 90
        while any(
            self.inspect(self.run_id + "-" + node)["State"]
            .get("Health", {})
            .get("Status")
            != "healthy"
            for node in ("primary", "replica", "restore")
        ):
            if time.monotonic() > deadline:
                raise RuntimeError("Local MariaDB initialization deadline.")
            time.sleep(0.5)
        for node in ("primary", "replica", "restore"):
            self.docker(
                "exec",
                self.run_id + "-" + node,
                "bash",
                "-ec",
                "install -d -m 0700 /run/e; install -m 0600 /work/admin.cnf /run/e/admin.cnf",
            )
        self.sql(
            "primary",
            "CREATE DATABASE campus_meals CHARACTER SET utf8mb4; CREATE DATABASE campus_meals_bench CHARACTER SET utf8mb4;",
        )
        for profile, user, pw in (
            ("work", "meals_work", self.passwords["work"]),
            ("benchmark", "meals_bench", self.passwords["bench"]),
        ):
            grant_database = "`" + DATABASES[profile].replace("_", r"\_") + "`"
            self.sql(
                "primary",
                f"CREATE USER '{user}'@'%' IDENTIFIED BY '{pw}'; GRANT SELECT,INSERT,UPDATE,DELETE ON {grant_database}.* TO '{user}'@'%';",
            )
        initialized = self.client("initialize")
        self.service_date = str(initialized["service_date"])
        self.emit("existing_seed_rejected", **self.client("reject-reseed"))
        for role in self.applications:
            self.start_app(role, "work")
        folder = self.directory / "ingress"
        folder.mkdir()
        config = (self.repo / "deploy/p5/nginx.conf.in").read_text(encoding="utf-8")
        for key, value in {
            "@NODE@": "edge-app-01",
            "@EDGE1@": self.ips[ROLES[0]],
            "@EDGE2@": self.ips[ROLES[1]],
            "@EXTRA_SERVER@": (
                f"server {self.ips['app-03']}:15050 max_fails=2 fail_timeout=5s;"
                if "app-03" in self.applications
                else ""
            ),
            "@ASSET@": "fixture",
        }.items():
            config = config.replace(key, value)
        config = config.replace(
            "access_log syslog:server=unix:/dev/log,nohostname,tag=campus_edge,severity=info meals;",
            "access_log off;",
        )
        self.open_config = config
        marker = "        location / {\n            proxy_http_version 1.1;"
        if config.count(marker) != 1:
            raise RuntimeError("Unexpected production ingress configuration.")
        self.closed_config = config.replace(
            marker,
            "        location / {\n            return 503;\n            proxy_http_version 1.1;",
        )
        self.config_path = folder / "nginx.conf"
        self.atomic_config(self.config_path, config)
        self.run(
            self.run_id + "-ingress",
            "--ip",
            self.ips["ingress"],
            "--read-only",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/var/cache/nginx",
            "-v",
            f"{folder.as_posix()}:/etc/campus-ingress:ro",
            "-v",
            f"{tls.as_posix()}:/run/tls:ro",
            "nginx:1.28-alpine",
            "nginx",
            "-c",
            "/etc/campus-ingress/nginx.conf",
            "-g",
            "daemon off;",
        )
        self.client("order")
        self.initialize_replication()
        self.sql(
            "primary",
            "CREATE DATABASE campusXmeals; CREATE TABLE campusXmeals.marker(id INT PRIMARY KEY); INSERT INTO campusXmeals.marker VALUES(1); CREATE DATABASE campus_mealsXbench; CREATE TABLE campus_mealsXbench.marker(id INT PRIMARY KEY); INSERT INTO campus_mealsXbench.marker VALUES(1);",
        )
        # Demonstrate subsequent writes for both schemas before fixing the protected baseline.
        for database in DATABASES.values():
            self.sql(
                "primary",
                "UPDATE daily_inventory SET supply=supply+1,remaining=remaining+1 WHERE id=(SELECT n.id FROM (SELECT MIN(id) id FROM daily_inventory) n);",
                database,
            )
        self.wait_replica()
        assert (
            self.sql(
                "replica",
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema IN ('campusXmeals','campus_mealsXbench');",
            )
            == "0"
        )
        self.emit("replication_allowlist", similar_name_tables_replicated=0)
        self.emit("database_privilege_allowlist", **self.client("privileges"))
        for profile in DATABASES:
            assert self.client("snapshot", profile=profile) == self.client(
                "snapshot", profile=profile, node="replica"
            )
        self.work_before = self.client("snapshot")
        self.benchmark_before = self.client("snapshot", profile="benchmark")
        assert self.benchmark_before["tables"]["orders"]["rows"] == 100000
        assert self.benchmark_before["tables"]["order_events"]["rows"] == 400000
        self.prepare_certificates()
        work_archive = self.backup("work")
        bench_archive = self.backup("benchmark")
        self.baseline_path = bench_archive
        self.baseline = {
            "format": 1,
            "profile": "benchmark",
            "database": "campus_meals_bench",
            "service_date": self.service_date,
            "snapshot_sha256": hash_file(bench_archive / "database.cms"),
            "ledger_sha256": self.benchmark_before["ledger_sha256"],
            "schema_sha256": hash_file(self.repo / "app/schema.sql"),
            "students": 1000,
            "historical_orders": 100000,
            "historical_events": 400000,
            "snapshot_id": bench_archive.name,
        }
        save(self.directory / "baseline.json", self.baseline)
        self.conditions = build_conditions(
            self.baseline, image_id=self.image_id, cache_ttl_ms=2000
        )
        save(self.directory / "conditions.json", self.conditions)
        save(
            self.directory / "execution-mode.json",
            {
                "mode": "local-alignment-verification",
                "declared_benchmark_conditions": "conditions.json",
                "actual_fixture_warmup": {
                    "menu_requests": 2,
                    "order_requests": 1,
                    "cancel_requests": 1,
                },
                "full_duration_performance_test": False,
            },
        )
        self.restore_and_compare(work_archive, "work", self.work_before)
        self.restore_and_compare(bench_archive, "benchmark", self.benchmark_before)
        self.emit(
            "fixture_ready",
            run_id=self.run_id,
            image_id=self.image_id,
            students=1000,
            historical_orders=100000,
            historical_events=400000,
            replicated_schemas=2,
            host_ports_published=0,
        )

    def redis_url(self, role: str) -> str:
        # Exercise one independently cleared cache per growth app.
        if len(self.applications) == 2 or role == ROLES[0]:
            name = "redis"
        else:
            name = "redis-" + role
        return f"redis://{self.ips[name]}:6379/0"

    def app_env(self, role: str, profile: str) -> dict[str, str]:
        if role not in self.applications or profile not in DATABASES:
            raise ValueError("Unapproved app/profile.")
        return {
            "DB_HOST": self.ips["primary"],
            "DB_PORT": "3306",
            "DB_NAME": DATABASES[profile],
            "DB_USER": "meals_work" if profile == "work" else "meals_bench",
            "DB_PASSWORD": self.passwords["work" if profile == "work" else "bench"],
            "REDIS_URL": self.redis_url(role),
            "SESSION_COOKIE_SECURE": "1",
            "TRUST_EDGE_PROXY": "1",
            "APP_NODE": role,
            "APP_VERSION": self.version,
        }

    def start_app(self, role: str, profile: str) -> None:
        path = self.directory / (role + ".env")
        self.env_file(path, self.app_env(role, profile))
        self.run(
            self.run_id + "-" + role,
            "--ip",
            self.ips[role],
            "--env-file",
            str(path),
            "--read-only",
            "--tmpfs",
            "/tmp",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            self.image_id,
            "gunicorn",
            "--bind",
            "0.0.0.0:15050",
            "--workers",
            "1",
            "--threads",
            "4",
            "app:create_app()",
        )
        self.verify(role, profile)

    def snapshot(self, role: str) -> dict[str, str]:
        info = self.owned(self.run_id + "-" + role)
        values = dict(entry.split("=", 1) for entry in info["Config"]["Env"])
        profile = next(
            (
                name
                for name, database in DATABASES.items()
                if database == values.get("DB_NAME")
            ),
            "",
        )
        fields = {
            key: values[key]
            for key in ("DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD")
        }
        fixed = {
            "environment": {k: v for k, v in values.items() if k not in fields},
            "command": info["Config"]["Cmd"],
            "user": info["Config"]["User"],
            "mounts": mount_hash(info),
            "readonly": info["HostConfig"]["ReadonlyRootfs"],
            "tmpfs": info["HostConfig"].get("Tmpfs"),
            "caps": info["HostConfig"].get("CapDrop"),
            "security": info["HostConfig"].get("SecurityOpt"),
        }
        return {
            "profile": profile,
            "database": values.get("DB_NAME", ""),
            "image_id": info["Image"],
            "version": values.get("APP_VERSION", ""),
            "fixed_settings_sha256": object_hash(fixed),
            "profile_settings_sha256": object_hash(fields),
        }

    def approved_profile_settings(self, role: str, profile: str) -> str:
        values = self.app_env(role, profile)
        return object_hash(
            {
                key: values[key]
                for key in ("DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD")
            }
        )

    def preflight(self, target: str | dict[str, Any]) -> None:
        network = json.loads(self.docker("network", "inspect", self.network))[0]
        if (
            not network["Internal"]
            or network.get("Labels", {}).get(LABEL) != self.run_id
        ):
            raise RuntimeError("The E fixture network is not owned and internal.")
        for name in self.identities:
            self.owned(name)
        rows = [self.snapshot(role) for role in self.applications]
        if len({row["profile"] for row in rows}) != 1:
            raise ValueError("Apps have mixed DB profiles.")
        if any(
            row["image_id"] != self.image_id
            or row["version"] != self.version
            or row["profile_settings_sha256"]
            != self.approved_profile_settings(role, row["profile"])
            for role, row in zip(self.applications, rows, strict=True)
        ):
            raise ValueError("App image or approved DB settings changed.")
        if isinstance(target, str):
            if target not in DATABASES:
                raise ValueError("Unapproved target profile.")
        else:
            validate_baseline(target)
            if rows[0]["profile"] != "benchmark" or target != self.baseline:
                raise ValueError("Unexpected baseline or active profile.")
            if (
                hash_file(self.baseline_path / "database.cms")
                != target["snapshot_sha256"]
            ):
                raise ValueError("Baseline encrypted snapshot changed.")
            # The immutable reference was previously restored and its ledger verified.
            self.docker(
                "exec",
                self.run_id + "-primary",
                "bash",
                "-ec",
                'set -o pipefail; cd "$1"; sha256sum --status -c SHA256SUMS; openssl cms -decrypt -binary -inform DER -in database.cms -recip /work/recipient.crt -inkey /work/recipient.key | gzip -dc > /work/reset.sql; test -s /work/reset.sql',
                "bash",
                "/work/archive/benchmark/" + self.baseline_path.name,
            )
            self.reset_sql_sha256 = hash_file(self.directory / "primary/reset.sql")

    def processes(self) -> tuple[set[str], set[str]]:
        masters: set[str] = set()
        workers: set[str] = set()
        for line in self.docker(
            "exec", self.run_id + "-ingress", "sh", "-c", PROCESS_PROBE
        ).splitlines():
            kind, pid, birth = line.split()
            (masters if kind == "master" else workers).add(pid + ":" + birth)
        if len(masters) != 1 or not workers:
            raise RuntimeError("Nginx process identity is incomplete.")
        return masters, workers

    @staticmethod
    def atomic_config(path: Path, text: str) -> None:
        temporary = path.with_name(path.name + ".part")
        temporary.write_text(text, encoding="utf-8", newline="\n")
        os.replace(temporary, path)

    def block(self) -> None:
        self.owned(self.run_id + "-ingress")
        current = self.config_path.read_text(encoding="utf-8")
        if current not in {self.open_config, self.closed_config}:
            raise ValueError("Ingress configuration changed outside E.")
        if current == self.closed_config:
            self.maintenance = True
            return
        candidate = self.config_path.with_name("candidate.conf")
        self.atomic_config(candidate, self.closed_config)
        self.docker(
            "exec",
            self.run_id + "-ingress",
            "nginx",
            "-c",
            "/etc/campus-ingress/candidate.conf",
            "-t",
        )
        self.master, self.old_workers = self.processes()
        self.atomic_config(self.config_path, self.closed_config)
        self.docker(
            "exec",
            self.run_id + "-ingress",
            "nginx",
            "-c",
            "/etc/campus-ingress/nginx.conf",
            "-s",
            "reload",
        )
        self.maintenance = True

    def fence_writes(self) -> None:
        if not self.write_fenced:
            self.sql(
                "primary",
                r"REVOKE INSERT,UPDATE,DELETE ON `campus\_meals\_bench`.* FROM 'meals_bench'@'%';",
            )
            self.write_fenced = True
        self.client("fence-check")

    def drain(self) -> None:
        if not self.maintenance:
            raise RuntimeError("Maintenance barrier is required.")
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            master, workers = self.processes()
            if self.master and master != self.master:
                raise RuntimeError("Nginx master changed while draining.")
            if not workers & self.old_workers:
                self.client("maintenance")
                self.fence_writes()
                return
            time.sleep(0.1)
        raise RuntimeError("Old Nginx workers did not drain.")

    def switch(self, role: str, profile: str) -> None:
        if (
            not self.maintenance
            or profile not in DATABASES
            or role not in self.applications
        ):
            raise ValueError("Unreviewed profile mutation.")
        self.client("maintenance")
        if self.fail_second and role == ROLES[1] and profile == "benchmark":
            self.fail_second = False
            raise RuntimeError("Injected local pre-mutation second app failure.")
        old = self.snapshot(role)["profile"]
        if old == profile:
            return
        name = self.run_id + "-" + role
        self.owned(name)
        self.docker("rm", "-f", name)
        try:
            self.start_app(role, profile)
        except Exception:
            found = self.command([*DOCKER, "container", "inspect", name], check=False)
            if (
                found.returncode == 0
                and json.loads(found.stdout)[0]["Config"].get("Labels", {}).get(LABEL)
                == self.run_id
            ):
                self.docker("rm", "-f", name)
            self.start_app(role, old)
            raise

    def verify(self, role: str, profile: str) -> None:
        name = self.run_id + "-" + role
        self.owned(name)
        program = "import json,os,urllib.request; from app.db import transaction; r=urllib.request.urlopen('http://127.0.0.1:15050/readyz',timeout=2); assert r.status==200 and r.headers['X-App-Version']==os.environ['APP_VERSION'];\nwith transaction() as c:\n c.execute('SELECT DATABASE() name'); assert c.fetchone()['name']==os.environ['DB_NAME']\n"
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            result = self.command(
                [*DOCKER, "exec", name, "python", "-c", program], check=False, timeout=5
            )
            if result.returncode == 0:
                row = self.snapshot(role)
                if row["profile"] != profile or row[
                    "profile_settings_sha256"
                ] != self.approved_profile_settings(role, profile):
                    raise RuntimeError("Unexpected app DB connection.")
                return
            time.sleep(0.2)
        raise RuntimeError("App readiness or direct DB identity failed.")

    def resume(self) -> None:
        rows = [self.snapshot(role) for role in self.applications]
        if len({row["profile"] for row in rows}) != 1:
            raise RuntimeError("Refuse mixed DB traffic.")
        for role, row in zip(self.applications, rows, strict=True):
            self.verify(role, row["profile"])
        self.owned(self.run_id + "-ingress")
        if self.config_path.read_text(encoding="utf-8") != self.closed_config:
            raise RuntimeError("Unexpected maintenance configuration.")
        if self.write_fenced:
            self.sql(
                "primary",
                r"GRANT INSERT,UPDATE,DELETE ON `campus\_meals\_bench`.* TO 'meals_bench'@'%';",
            )
            self.write_fenced = False
        self.atomic_config(self.config_path, self.open_config)
        self.docker(
            "exec",
            self.run_id + "-ingress",
            "nginx",
            "-c",
            "/etc/campus-ingress/nginx.conf",
            "-t",
        )
        self.docker(
            "exec",
            self.run_id + "-ingress",
            "nginx",
            "-c",
            "/etc/campus-ingress/nginx.conf",
            "-s",
            "reload",
        )
        self.maintenance = False
        self.profile = rows[0]["profile"]
        time.sleep(0.3)

    def work_digest(self) -> str:
        return str(self.client("snapshot")["ledger_sha256"])

    def benchmark_digest(self) -> str:
        primary = self.client("snapshot", profile="benchmark")
        replica = self.client("snapshot", profile="benchmark", node="replica")
        if primary != replica:
            raise RuntimeError("Benchmark replica does not match the writer.")
        return str(primary["ledger_sha256"])

    def assert_idle(self) -> None:
        active = self.sql(
            "primary",
            "SELECT COUNT(*) FROM information_schema.innodb_trx t JOIN information_schema.processlist p ON p.ID=t.trx_mysql_thread_id WHERE p.DB='campus_meals_bench';",
        )
        if active != "0":
            raise RuntimeError("Benchmark writers are still active.")

    def restore_benchmark(self, baseline: dict[str, Any]) -> None:
        if not self.maintenance or baseline != self.baseline:
            raise ValueError("Unreviewed benchmark reset.")
        self.owned(self.run_id + "-primary")
        self.assert_idle()
        if (
            hash_file(self.directory / "primary/reset.sql") != self.reset_sql_sha256
            or hash_file(self.baseline_path / "database.cms")
            != baseline["snapshot_sha256"]
        ):
            raise ValueError("The authenticated reset input changed.")
        self.sql(
            "primary",
            "DROP DATABASE campus_meals_bench; CREATE DATABASE campus_meals_bench CHARACTER SET utf8mb4;",
        )
        self.docker(
            "exec",
            self.run_id + "-primary",
            "bash",
            "-ec",
            "mariadb --defaults-extra-file=/run/e/admin.cnf campus_meals_bench < /work/reset.sql",
            timeout=180,
        )

    def clear_benchmark_cache(self) -> None:
        self.client("cache-clear")

    def verify_benchmark_cache(self) -> None:
        assert self.client("cache-verify") == {
            "benchmark_keys": 0,
            "work_cache_preserved": True,
        }

    def initialize_replication(self) -> None:
        pw = self.passwords["replication"]
        for user in ("campus_repl", "campus_seed", "backup_work", "backup_bench"):
            self.sql("primary", f"CREATE USER '{user}'@'%' IDENTIFIED BY '{pw}';")
        self.sql(
            "primary",
            "GRANT REPLICATION SLAVE ON *.* TO 'campus_repl'@'%'; GRANT RELOAD,BINLOG MONITOR ON *.* TO 'campus_seed'@'%';",
        )
        for profile, user in (("work", "backup_work"), ("benchmark", "backup_bench")):
            grant_database = "`" + DATABASES[profile].replace("_", r"\_") + "`"
            self.sql(
                "primary",
                f"GRANT SELECT,SHOW VIEW,TRIGGER ON {grant_database}.* TO 'campus_seed'@'%', '{user}'@'%';",
            )
            (self.directory / "primary" / (profile + ".cnf")).write_text(
                f"[client]\nuser={user}\npassword={pw}\n",
                encoding="ascii",
                newline="\n",
            )
        for user, grant_profile in (
            ("campus_repl", "replication"),
            ("campus_seed", "seed-aligned"),
            ("backup_work", "backup-work"),
            ("backup_bench", "backup-benchmark"),
            ("meals_bench", "app-benchmark"),
        ):
            self.owned(self.run_id + "-primary")
            self.docker(
                "exec",
                self.run_id + "-primary",
                "bash",
                "-ec",
                "source /fixture/account-grants.sh; "
                "mariadb --defaults-extra-file=/run/e/admin.cnf --batch --raw "
                f"--skip-column-names -e \"SHOW GRANTS FOR '{user}'@'%';\" "
                f"| account_grants_safe {grant_profile}",
            )
        self.emit("grant_allowlist", account_profiles_verified=5)
        (self.directory / "replica/source.cnf").write_text(
            f"[client]\nhost={self.run_id}-primary\nuser=campus_seed\npassword={pw}\n",
            encoding="ascii",
            newline="\n",
        )
        (self.directory / "replica/repl.pw").write_text(pw, encoding="ascii")
        self.docker(
            "exec",
            self.run_id + "-primary",
            "bash",
            "-ec",
            "install -m 0600 /work/work.cnf /run/e/work.cnf; install -m 0600 /work/benchmark.cnf /run/e/benchmark.cnf",
        )
        self.docker(
            "exec",
            self.run_id + "-replica",
            "bash",
            "-ec",
            "install -m 0600 /work/source.cnf /run/e/source.cnf",
        )
        args = (
            "exec",
            self.run_id + "-replica",
            "bash",
            "/fixture/bootstrap-replica.sh",
            "/run/e/source.cnf",
            "/run/e/admin.cnf",
            self.run_id + "-primary",
            "/work/repl.pw",
            "aligned",
        )
        self.docker(*args, timeout=240)
        self.docker(*args, timeout=60)
        self.emit(
            "initial_replication",
            schemas=list(DATABASES.values()),
            repeated_bootstrap_verified=True,
        )

    def wait_replica(self) -> None:
        coordinates = self.sql("primary", "SHOW MASTER STATUS;").split()
        filename, position = coordinates[:2]
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", filename) or not position.isdigit():
            raise RuntimeError("Invalid local binlog coordinates.")
        result = self.sql(
            "replica", f"SELECT MASTER_POS_WAIT('{filename}',{position},60);"
        )
        if not result.isdigit():
            raise RuntimeError("Replica did not catch up.")

    def prepare_certificates(self) -> None:
        self.docker(
            "exec",
            self.run_id + "-primary",
            "bash",
            "-ec",
            "umask 077; mkdir /work/archive; openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=LocalAlignment -keyout /work/recipient.key -out /work/recipient.crt 2>/dev/null",
        )
        for name in ("recipient.key", "recipient.crt"):
            shutil.copyfile(
                self.directory / "primary" / name, self.directory / "restore" / name
            )
        (self.directory / "restore/archive").mkdir()

    def backup(self, profile: str) -> Path:
        started = time.monotonic()
        self.owned(self.run_id + "-primary")
        result = self.docker(
            "exec",
            self.run_id + "-primary",
            "bash",
            "/fixture/backup.sh",
            f"/run/e/{profile}.cnf",
            "/work/recipient.crt",
            "/work/archive",
            profile,
            hash_file(self.repo / "app/schema.sql"),
            timeout=240,
        ).splitlines()[-1]
        if not re.fullmatch(r"snapshot-[0-9]{8}T[0-9]{6}Z-[A-Za-z0-9]{6}", result):
            raise RuntimeError("Invalid backup identity.")
        folder = self.directory / "primary/archive" / profile / result
        self.emit(
            "encrypted_backup",
            profile=profile,
            snapshot=result,
            seconds=round(time.monotonic() - started, 3),
            bytes=(folder / "database.cms").stat().st_size,
        )
        return folder

    def restore_and_compare(
        self,
        source: Path,
        profile: str,
        expected: dict[str, Any] | None,
        *,
        suffix: str = "",
    ) -> dict[str, Any]:
        folder = (
            self.directory
            / "restore/archive"
            / (profile + ("-" + suffix if suffix else ""))
        )
        shutil.copytree(source, folder)
        database = "campus_meals_restore_" + (suffix or profile)
        started = time.monotonic()
        self.docker(
            "exec",
            self.run_id + "-restore",
            "bash",
            "/fixture/restore-isolated.sh",
            "/run/e/admin.cnf",
            "/work/archive/" + folder.name,
            "/work/recipient.crt",
            "/work/recipient.key",
            database,
            profile,
            timeout=240,
        )
        restored = self.client("snapshot", database=database, node="restore")
        if expected is not None and restored != expected:
            raise RuntimeError(
                "Independent restore differs from its consistent snapshot."
            )
        self.emit(
            "independent_restore",
            profile=profile,
            database=database,
            seconds=round(time.monotonic() - started, 3),
            tables=8,
            ledger_sha256=restored["ledger_sha256"],
            source_comparison="same-snapshot"
            if expected
            else "snapshot-ledger-invariants-only",
        )
        return restored

    def denied_backups(self) -> None:
        source = self.baseline_path
        for case in ("wrong-profile", "corrupt", "relabel"):
            folder = self.directory / "restore/archive" / case
            shutil.copytree(source, folder)
            expected = "work" if case == "wrong-profile" else "benchmark"
            if case == "corrupt":
                with (folder / "database.cms").open("ab") as stream:
                    stream.write(b"corrupt")
            if case == "relabel":
                text = (
                    (folder / "metadata.txt")
                    .read_text()
                    .replace("profile=benchmark", "profile=work")
                    .replace(
                        "source_database=campus_meals_bench",
                        "source_database=campus_meals",
                    )
                )
                (folder / "metadata.txt").write_text(
                    text, encoding="utf-8", newline="\n"
                )
                (folder / "SHA256SUMS").write_text(
                    "".join(
                        hash_file(folder / name) + "  " + name + "\n"
                        for name in ("database.cms", "interval.txt", "metadata.txt")
                    ),
                    encoding="ascii",
                    newline="\n",
                )
                expected = "work"
            database = "campus_meals_restore_rejected_" + case.replace("-", "_")
            result = self.command(
                [
                    *DOCKER,
                    "exec",
                    self.run_id + "-restore",
                    "bash",
                    "/fixture/restore-isolated.sh",
                    "/run/e/admin.cnf",
                    "/work/archive/" + case,
                    "/work/recipient.crt",
                    "/work/recipient.key",
                    database,
                    expected,
                ],
                check=False,
                timeout=180,
            )
            assert result.returncode != 0
            assert (
                self.sql(
                    "restore",
                    f"SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name='{database}';",
                )
                == "0"
            )
            self.emit("restore_rejected", case=case, target_schema_created=False)

    def reset(self, name: str, **kwargs: Any) -> dict[str, Any]:
        return reset_benchmark(
            self,
            self.baseline,
            lock_path=self.lock_path,
            journal_path=self.directory / ("reset-" + name + ".json"),
            **kwargs,
        )

    def spawn_client(self, action: str) -> subprocess.Popen[str]:
        self.owned(self.run_id + "-client")
        return subprocess.Popen(
            [
                *DOCKER,
                "exec",
                self.run_id + "-client",
                "python",
                "/fixture/alignment_fixture_client.py",
                action,
            ],
            cwd=self.repo,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env={**os.environ, "MSYS_NO_PATHCONV": "1"},
        )

    def wait_marker(self, path: Path, process: subprocess.Popen[str]) -> None:
        deadline = time.monotonic() + 15
        while not path.exists():
            if process.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(
                    "The controlled fixture worker did not become ready."
                )
            time.sleep(0.1)

    def exercise(self) -> None:
        protected = {
            name: self.owned(self.run_id + "-" + name)["Id"]
            for name in ("primary", "replica", "restore", "redis", "client", "ingress")
        }
        self.denied_backups()
        self.fail_second = True
        try:
            Controller(self, self.directory / "profile-failed.json").transition(
                "benchmark"
            )
        except ProfileError:
            pass
        else:
            raise AssertionError("Injected profile failure was not rejected.")
        failed = json.loads((self.directory / "profile-failed.json").read_text())
        assert failed["status"] == "rolled_back" and self.profile == "work"
        assert self.work_digest() == self.work_before["ledger_sha256"]
        self.client("verify-work")
        self.emit(
            "profile_failure_restored", both_apps="work", work_data_preserved=True
        )
        assert (
            Controller(self, self.directory / "profile-benchmark.json").transition(
                "benchmark"
            )["status"]
            == "committed"
        )
        self.client("cache-prepare")
        # Denials use controller APIs before any SQL mutation.
        for case in ("work-target", "concurrent"):
            try:
                if case == "work-target":
                    self.reset(case, profile="work")
                else:
                    with operation_lock(self.lock_path):
                        self.reset(case)
            except (ValueError, FileExistsError):
                pass
            else:
                raise AssertionError("Unsafe reset was not rejected.")
            self.emit(
                "reset_rejected",
                case=case,
                work_data_preserved=self.work_digest()
                == self.work_before["ledger_sha256"],
            )
        held = self.spawn_client("hold")
        try:
            self.wait_marker(self.state / "hold-ready", held)
            try:
                self.reset("active-writer")
            except RuntimeError:
                pass
            else:
                raise AssertionError("Active transaction reset was accepted.")
            assert self.maintenance
            self.client("maintenance")
            self.emit("reset_rejected", case="active-writer", traffic_kept_blocked=True)
            self.emit("database_write_fence", **self.client("fence-check"))
        finally:
            (self.state / "hold-release").write_text("release")
            stdout, stderr = held.communicate(timeout=10)
            if held.returncode:
                raise RuntimeError(
                    "Controlled transaction release failed: " + stderr[-200:]
                )
        for number in (1, 2):
            result = self.reset(str(number))
            assert result["status"] == "committed"
            conditions = build_conditions(
                self.baseline, image_id=self.image_id, cache_ttl_ms=2000
            )
            assert compare_conditions(self.conditions, conditions) == []
            self.emit(
                "repeat_baseline_verified",
                repeat=number,
                benchmark_ledger_sha256=self.baseline["ledger_sha256"],
                work_ledger_sha256=self.work_digest(),
                condition_differences=0,
                cache_scope="benchmark-only",
            )
            menu = self.client("menu")
            assert menu["first_cache"] == "MISS" and menu["second_cache"] == "HIT"
            changed = self.client("cancel", profile="benchmark")
            self.wait_replica()
            assert self.client("snapshot", profile="benchmark") == self.client(
                "snapshot", profile="benchmark", node="replica"
            )
            self.emit(
                "controlled_repeat_warmup",
                repeat=number,
                menu_requests=2,
                order_requests=1,
                cancel_requests=1,
                stock_net_change=0,
                order_id=changed["order_id"],
                same_cache_sequence=True,
            )
        writer = self.spawn_client("writer")
        try:
            self.wait_marker(self.state / "writer-ready", writer)
            overlap = self.backup("benchmark")
        finally:
            (self.state / "writer-stop").write_text("stop")
            stdout, stderr = writer.communicate(timeout=15)
            if writer.returncode:
                raise RuntimeError("Controlled writer failed: " + stderr[-200:])
        rows = [
            line for line in stdout.splitlines() if line.startswith("FIXTURE_RESULT=")
        ]
        writes = json.loads(rows[-1].removeprefix("FIXTURE_RESULT="))["orders_written"]
        assert writes > 0
        restored = self.restore_and_compare(
            overlap, "benchmark", None, suffix="concurrent"
        )
        self.wait_replica()
        assert self.client("snapshot", profile="benchmark") == self.client(
            "snapshot", profile="benchmark", node="replica"
        )
        self.emit(
            "backup_overlapped_controlled_writes",
            written_orders=writes,
            restored_orders=restored["tables"]["orders"]["rows"],
            live_database_hash_not_used=True,
            policy_interval_seconds=300,
            simulated_due_times=[
                t for t in (0, 1, 299, 300, 301, 600) if backup_due(t)
            ],
        )
        assert self.reset("final")["status"] == "committed"
        assert (
            Controller(self, self.directory / "profile-work.json").transition("work")[
                "status"
            ]
            == "committed"
        )
        assert self.client("snapshot") == self.work_before
        self.client("verify-work")
        self.emit(
            "profile_roundtrip",
            apps=2,
            final_profile="work",
            work_tables_unchanged=8,
            work_order_preserved=True,
            work_session_preserved=True,
        )
        for name, identity in protected.items():
            assert self.owned(self.run_id + "-" + name)["Id"] == identity
        self.emit("protected_local_services_unchanged", services=len(protected))

    def cleanup(self) -> None:
        for name in reversed(self.containers):
            found = self.command([*DOCKER, "container", "inspect", name], check=False)
            if found.returncode == 0:
                info = json.loads(found.stdout)[0]
                if info["Config"].get("Labels", {}).get(LABEL) == self.run_id and info[
                    "Id"
                ] == self.identities.get(name):
                    self.docker("rm", "-f", "-v", name)
        found = self.command([*DOCKER, "network", "inspect", self.network], check=False)
        if (
            found.returncode == 0
            and json.loads(found.stdout)[0].get("Labels", {}).get(LABEL) == self.run_id
            and json.loads(found.stdout)[0]["Id"] == self.network_id
            and json.loads(found.stdout)[0]["Internal"]
        ):
            self.docker("network", "rm", self.network)
        for tag in self.images:
            found = self.command([*DOCKER, "image", "inspect", tag], check=False)
            if (
                found.returncode == 0
                and json.loads(found.stdout)[0]["Config"].get("Labels", {}).get(LABEL)
                == self.run_id
            ):
                self.docker("image", "rm", tag)
        remaining = self.docker(
            "ps",
            "-a",
            "--filter",
            f"label={LABEL}={self.run_id}",
            "--format",
            "{{.Names}}",
        )
        if remaining:
            raise RuntimeError("Owned E fixture containers remain.")
        self.emit("cleanup", containers_remaining=0)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    fixture = Fixture(args.output)
    passed = False
    try:
        fixture.prepare()
        fixture.exercise()
        passed = True
    finally:
        fixture.cleanup()
        save(
            fixture.directory / "result.json",
            {"passed": passed, "run_id": fixture.run_id, "steps": fixture.steps},
        )
    print("local_alignment_integration=PASS")


if __name__ == "__main__":
    main()
