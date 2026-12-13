"""Gateway + fixed E guest actions on owned local Docker services, without SSH.

The process boundary maps fixed production container names to owned fixture IDs.
Compose startup and systemd are explicitly modelled; Nginx workers, application
profiles, SQL grants, encrypted restore, replica and Redis use real containers.
"""

import argparse
import base64
import copy
import hashlib
import json
import shutil
import struct
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import UUID, uuid4

from deploy.p8 import alignment_guest
from deploy.p8.alignment_guest import EDGES, UNITS, LinuxActions
from deploy.p8.local_alignment_fixture import DATABASES, Fixture, hash_file, save
from deploy.p8.prepare import KEY_PATH
from deploy.p8.profile_transition import ProfileError
from deploy.p8.remote_alignment import reset, transition
from deploy.remote.core import Gateway, RemoteRejected, expected_identity
from deploy.remote.guest import GuestContext, dispatch


class TimerModel:
    """Deterministic systemctl boundary, not evidence of real systemd execution."""

    def __init__(self) -> None:
        self.states = {
            UNITS[0]: ["active", "enabled"],
            UNITS[1]: ["inactive", "disabled"],
        }
        self.original = copy.deepcopy(self.states)
        self.busy_polls = 0
        self.finished_polls = 0

    def run(self, args: list[str]) -> str:
        unit = args[2].rsplit(".", 1)[0]
        if unit not in self.states:
            raise RuntimeError("Unregistered model timer.")
        if args[1] in {"start", "stop"}:
            if not args[2].endswith(".timer"):
                raise RuntimeError("Running backup services must not be stopped.")
            self.states[unit][0] = "active" if args[1] == "start" else "inactive"
            return ""
        if args[2].endswith(".service"):
            if self.busy_polls:
                self.busy_polls -= 1
                return "active"
            self.finished_polls += 1
            return "inactive"
        if args[3] == "--property=UnitFileState":
            return self.states[unit][1]
        return (
            f"ActiveState={self.states[unit][0]}\nUnitFileState={self.states[unit][1]}"
        )


def inventory(fixture: Fixture) -> dict[str, Any]:
    roles = (*fixture.applications, "db-primary", "db-replica", "ops-01")
    blob = (
        struct.pack(">I", 11)
        + b"ssh-ed25519"
        + struct.pack(">I", 32)
        + bytes(range(32))
    )
    ips = {
        **fixture.ips,
        "db-primary": fixture.ips["primary"],
        "db-replica": fixture.ips["replica"],
        "ops-01": fixture.ips["restore"],
    }
    protected_ids = [str(UUID(int=100 + i)) for i in range(3)]
    return {
        "format": 1,
        "app_count": len(fixture.applications),
        "account_id": str(UUID(int=1)),
        "zone_id": str(UUID(int=2)),
        "network_id": str(UUID(int=3)),
        "network_cidr": fixture.ips["primary"].rsplit(".", 1)[0] + ".0/24",
        "protected_vm_ids": protected_ids,
        "protected_vm_ids_sha256": hashlib.sha256(
            "\n".join(sorted(protected_ids)).encode("utf-8")
        ).hexdigest(),
        "hosts": {
            role: {
                "vm_id": str(UUID(int=10 + i)),
                "instance_id": str(UUID(int=20 + i)),
                "hostname": "campus-meals-" + role,
                "ip": ips[role],
                "host_key": "ssh-ed25519 " + base64.b64encode(blob).decode(),
            }
            for i, role in enumerate(roles)
        },
    }


class FixtureActions(LinuxActions):
    """Translate host topology only; use the production dispatch and E barriers."""

    def __init__(
        self, context: GuestContext, fixture: Fixture, timers: TimerModel
    ) -> None:
        self.fixture = fixture
        self.timers = timers
        super().__init__(context)

    def command(
        self, args: list[str], *, body: str | None = None, timeout: float = 60
    ) -> str:
        if args[0] == "systemctl":
            return self.timers.run(args)
        if self.role == "app-03" and args == ["ss", "-Hant", "sport", "=", ":15050"]:
            # The minimal container has no ss. Read its private TCP namespace;
            # map Gunicorn's wildcard bind to the fixture's reserved app IP.
            tcp = self.docker(
                "exec", "campus-meals-web", "cat", "/proc/net/tcp", timeout=timeout
            )
            rows = []
            for raw in tcp.splitlines()[1:]:
                fields = raw.split()
                address, port = fields[1].split(":")
                if int(port, 16) != 15050:
                    continue
                if fields[3] == "0A" and address != "00000000":
                    raise RemoteRejected("Unexpected fixture listener.")
                state = {"0A": "LISTEN", "06": "TIME-WAIT"}.get(fields[3], "BUSY")
                pending = int(fields[4].split(":")[1], 16)
                rows.append(
                    f"{state} {pending} 0 {self.fixture.ips[self.role]}:15050 *:*"
                )
            return chr(10).join(rows)
        return super().command(args, body=body, timeout=timeout)

    def path(self, absolute: str) -> Path:
        if absolute.startswith("/etc/campus-meals/ingress/"):
            folder = "ingress" if self.context.role == EDGES[0] else "ingress-second"
            return self.fixture.directory / folder / Path(absolute).name
        return super().path(absolute)

    def docker(self, *args: str, body: str | None = None, timeout: float = 60) -> str:
        ingress = "ingress" if self.role == EDGES[0] else "ingress-second"
        mapping = {
            "campus-meals-ingress": ingress,
            "campus-meals-web": self.role,
            "campus-meals-primary": "primary",
            "campus-meals-replica": "replica",
        }
        converted = [
            self.fixture.run_id + "-" + mapping[value] if value in mapping else value
            for value in args
        ]
        # The production cache is node-local. The owned fixture Redis has its own
        # isolated address; only this explicit fixture boundary translates it.
        converted = (
            [
                value.replace(
                    "redis://127.0.0.1:6379/0",
                    self.fixture.redis_url(self.role),
                )
                for value in converted
            ]
            if self.role in self.fixture.applications
            else converted
        )
        return self.fixture.docker(*converted, input_text=body, timeout=timeout)

    def sql(self, query: str) -> str:
        node = "replica" if self.role == "db-replica" else "primary"
        return self.fixture.docker(
            "exec",
            "-i",
            self.fixture.run_id + "-" + node,
            "mariadb",
            "--defaults-extra-file=/run/e/admin.cnf",
            "--batch",
            "--skip-column-names",
            "--raw",
            input_text=query,
        )

    def snapshot(self) -> dict[str, str]:
        return self.fixture.snapshot(self.role)

    def approved(self, profile: str) -> str:
        return self.fixture.approved_profile_settings(self.role, profile)

    def writers(self) -> list[tuple[str, str, str]]:
        # Fixture credentials already have narrow escaped DB grants. Their '%'
        # hosts are isolated by the owned unpublished Docker network.
        return [("meals_work", "%", "work"), ("meals_bench", "%", "benchmark")]

    def data_digest(self, profile: str) -> str:
        node = "replica" if self.role == "db-replica" else "primary"
        return str(
            self.fixture.client("snapshot", profile=profile, node=node)["ledger_sha256"]
        )

    def verify(self, profile: str) -> dict[str, Any]:
        self.fixture.verify(self.role, profile)
        return {"ready": True}

    def preflight(self, payload: dict[str, Any]) -> dict[str, Any]:
        target = payload.get("baseline", payload["profile"])
        self.fixture.preflight(target)
        if self.role == "db-primary":
            # User names and source addresses only, never grant password hashes.
            # Private diagnostics distinguish fixture health probes from writers.
            (self.fixture.directory / "observed-db-sessions.txt").write_text(
                self.sql(
                    "SELECT USER,HOST FROM information_schema.processlist WHERE ID<>CONNECTION_ID();"
                ),
                encoding="utf-8",
            )
            self.check_other_sessions()
            if not self.state().get("fenced"):
                self.check_grants()
            if "baseline" in payload:
                self.authenticated_sql(payload["baseline"])
            return {"ready": True, "writer_ips": self.config["edge_ips"]}
        if self.role == "db-replica":
            info = self.fixture.owned(self.fixture.run_id + "-replica")
            expected = sorted(
                "--replicate-wild-do-table=" + db.replace("_", r"\_") + ".%"
                for db in DATABASES.values()
            )
            if (
                sorted(
                    arg
                    for arg in info["Config"]["Cmd"]
                    if arg.startswith("--replicate-wild-do-table=")
                )
                != expected
            ):
                raise RemoteRejected("Unaligned local replica.")
        return {"ready": True}

    def dispatch(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if action == "e.switch":
            if (
                self.role == self.fixture.applications[-1]
                and self.fixture.reject_last
                and payload["profile"] == "benchmark"
            ):
                self.fixture.reject_last = False
                raise RemoteRejected(
                    "Known fixture rejection before last app mutation."
                )
            if not self.state().get("drained"):
                raise RemoteRejected("Undrained fixture ingress.")
            self.fixture.maintenance = True
            if (
                self.fixture.fail_second
                and self.role == EDGES[1]
                and payload["profile"] == "benchmark"
            ):
                self.fixture.fail_second = False
                raise RemoteRejected(
                    "Known local rejection before second app mutation."
                )
            self.fixture.switch(self.role, str(payload["profile"]))
            return {"switched": True}
        result = super().dispatch(action, payload)
        if self.role not in EDGES:
            return result
        if action == "e.drain":
            address = self.fixture.ips["ingress"]
            if self.role == EDGES[1]:
                address = address.rsplit(".", 1)[0] + ".32"
            self.fixture.docker(
                "exec",
                self.fixture.run_id + "-client",
                "python",
                "-c",
                "import sys,os; sys.path.insert(0,'/fixture'); from alignment_fixture_client import request; os.environ['INGRESS_IP']="
                + repr(address)
                + "; request('GET','/api/inventory',expected=503)",
            )
        if action == "e.resume" and payload["profile"] == "benchmark":
            address = self.fixture.ips["ingress"]
            if self.role == EDGES[1]:
                address = address.rsplit(".", 1)[0] + ".32"
            # A different owned container is an unapproved caller; forged headers
            # must not turn it into the reviewed fixture client.
            certificate = (self.fixture.shared / "tls/edge.crt").read_text()
            program = chr(10).join(
                [
                    "import ssl,socket,http.client",
                    "ctx=ssl.create_default_context(cadata=" + repr(certificate) + ")",
                    "connection=http.client.HTTPSConnection('campus-meals.test',timeout=5)",
                    "connection.sock=ctx.wrap_socket(socket.create_connection(("
                    + repr(address)
                    + ",443),timeout=5),server_hostname='campus-meals.test')",
                    "connection.request('GET','/api/menus',headers={'X-Forwarded-For':"
                    + repr(self.config["benchmark_source_ip"])
                    + "})",
                    "response=connection.getresponse(); assert response.status==503; response.read(); connection.close()",
                ]
            )
            self.fixture.docker(
                "exec", self.fixture.run_id + "-" + self.role, "python", "-c", program
            )
        return result


class LocalTransport:
    """Actual guest envelope/idempotence/lock dispatcher, with local handlers."""

    def __init__(self, fixture: Fixture, document: dict[str, Any]) -> None:
        self.fixture = fixture
        self.inventory = document
        self.timers = TimerModel()
        self.calls: list[tuple[str, str]] = []
        self.roots: dict[str, Path] = {}
        for role in document["hosts"]:
            root = fixture.directory / "guest-roots" / role
            self.roots[role] = root
            config = root / "etc/campus-meals/remote"
            config.mkdir(parents=True)
            opened = config / "e-ingress-open.conf"
            opened.write_text(fixture.open_config, encoding="utf-8")
            contract: dict[str, Any] = {
                "format": 1,
                "benchmark_source_ip": next(
                    iter(
                        fixture.owned(fixture.run_id + "-client")["NetworkSettings"][
                            "Networks"
                        ].values()
                    )
                )["IPAddress"],
                "restore_key_path": KEY_PATH,
                "edge_ips": [fixture.ips[app] for app in fixture.applications],
                "ingress_sha256": hash_file(opened),
                "baseline": fixture.baseline,
                "isolated_restore_sha256": fixture.baseline["ledger_sha256"],
                "dataset_revision": fixture.run_id,
            }
            if role == "db-primary":
                destination = config / "benchmark-baseline"
                destination.mkdir()
                shutil.copyfile(
                    fixture.directory / "primary/recipient.crt",
                    destination / "recipient.crt",
                )
                ram_key = root / KEY_PATH.lstrip("/")
                ram_key.parent.mkdir(parents=True)
                shutil.copyfile(fixture.directory / "primary/recipient.key", ram_key)
                shutil.copyfile(
                    fixture.baseline_path / "database.cms", destination / "database.cms"
                )
                metadata = dict(
                    line.split("=", 1)
                    for line in (fixture.baseline_path / "metadata.txt")
                    .read_text()
                    .splitlines()
                )
                contract["dataset_revision"] = metadata["dataset_revision"]
            save(config / "e-approved.json", contract)

    def send(self, role: str, packet: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((role, str(packet["action"])))
        context = GuestContext(
            role, self.roots[role], expected_identity(self.inventory, role)
        )

        def handler(
            action: str, payload: dict[str, Any], resolved: GuestContext
        ) -> dict[str, Any]:
            return FixtureActions(resolved, self.fixture, self.timers).dispatch(
                action, payload
            )

        with patch.object(alignment_guest, "handle", handler):
            return dispatch(packet, context)


def second_ingress(fixture: Fixture) -> None:
    folder = fixture.directory / "ingress-second"
    folder.mkdir()
    (folder / "nginx.conf").write_text(fixture.open_config, encoding="utf-8")
    fixture.run(
        fixture.run_id + "-ingress-second",
        "--ip",
        fixture.ips["ingress"].rsplit(".", 1)[0] + ".32",
        "--read-only",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/var/cache/nginx",
        "-v",
        f"{folder.as_posix()}:/etc/campus-ingress:ro",
        "-v",
        f"{(fixture.shared / 'tls').as_posix()}:/run/tls:ro",
        "nginx:1.28-alpine",
        "nginx",
        "-c",
        "/etc/campus-ingress/nginx.conf",
        "-g",
        "daemon off;",
    )


def exercise(fixture: Fixture) -> None:
    second_ingress(fixture)
    # Remote baseline authenticates the live schema fingerprint inside the CMS,
    # independently of the source-file SHA used by the older local E contract.
    metadata = dict(
        line.split("=", 1)
        for line in (fixture.baseline_path / "metadata.txt").read_text().splitlines()
    )
    fixture.baseline = {**fixture.baseline, "schema_sha256": metadata["schema_sha256"]}
    save(fixture.directory / "remote-baseline.json", fixture.baseline)
    document = inventory(fixture)
    transport = LocalTransport(fixture, document)
    journal_root = fixture.directory / "remote-journals"
    journal_root.mkdir()

    def gateway(label: str) -> Gateway:
        return Gateway(
            document,
            transport,
            journal_root / (label + "-transport.jsonl"),
            "local-e-" + uuid4().hex[:16],
        )

    transport.timers.busy_polls = 2
    before = fixture.work_digest()
    result = transition(
        gateway("to-benchmark"),
        journal_root,
        journal_root / "to-benchmark.json",
        "benchmark",
    )
    assert result["status"] == "committed"
    fixture.profile = "benchmark"
    fixture.maintenance = False
    assert transport.timers.states == transport.timers.original
    assert transport.timers.finished_polls >= 2
    fixture.emit(
        "remote_profile",
        profile="benchmark",
        ingresses=2,
        applications=len(fixture.applications),
        timer_model_restored=True,
    )
    for index in range(2):
        fixture.client("order", profile="benchmark")
        fixture.client("cancel", profile="benchmark")
        fixture.client("cache-prepare")
        result = reset(
            gateway("reset-" + str(index)),
            journal_root,
            journal_root / f"reset-{index}.json",
            fixture.baseline,
        )
        assert result["status"] == "committed"
        fixture.maintenance = False
        fixture.verify_benchmark_cache()
        assert fixture.work_digest() == before
        assert fixture.benchmark_digest() == fixture.baseline["ledger_sha256"]
        assert transport.timers.states == transport.timers.original
        fixture.emit(
            "remote_reset",
            iteration=index + 1,
            both_databases_replicated=True,
            protected_work_preserved=True,
        )
    result = transition(
        gateway("to-work"), journal_root, journal_root / "to-work.json", "work"
    )
    assert result["status"] == "committed"
    fixture.profile = "work"
    fixture.maintenance = False
    assert fixture.client("verify-work")["apps"] == len(fixture.applications)
    assert fixture.work_digest() == before
    for folder in ("ingress", "ingress-second"):
        assert (fixture.directory / folder / "nginx.conf").read_text(
            encoding="utf-8"
        ) == fixture.open_config
    fixture.reject_last = True
    failure_gateway = gateway("last-app-rejected")
    try:
        transition(
            failure_gateway,
            journal_root,
            journal_root / "last-app-rejected.json",
            "benchmark",
        )
    except ProfileError:
        failure = json.loads((journal_root / "last-app-rejected.json").read_text())
        assert failure["status"] == "rolled_back"
    else:
        raise AssertionError("The known final-app rejection was not exercised.")
    assert all(
        fixture.snapshot(role)["profile"] == "work" for role in fixture.applications
    )
    assert fixture.work_digest() == before
    assert transport.timers.states == transport.timers.original
    fixture.emit(
        "remote_last_app_rejected",
        rejected_role=fixture.applications[-1],
        original_profiles_restored=len(fixture.applications),
        shared_lock_retained_for_review=True,
    )
    for action in (
        "e.switch",
        "e.cache-clear",
        "e.cache-verify",
        "e.resume",
        "e.drain",
    ):
        assert {r for r, a in transport.calls if a == action} == set(
            fixture.applications
        )
    assert {r for r, a in transport.calls if a == "e.block"} == set(EDGES)
    used = {action for _, action in transport.calls}
    assert {
        "lock.acquire",
        "lock.assert",
        "lock.release",
        "e.restore",
        "e.replica",
        "e.drain",
        "e.backup-pause",
    } <= used
    fixture.emit(
        "remote_e_verified",
        gateways_and_guest_dispatch=True,
        ssh_calls=0,
        cloud_api_calls=0,
        actual_docker_ingresses=2,
        actual_docker_apps=len(fixture.applications),
        independent_caches=len({fixture.redis_url(r) for r in fixture.applications}),
        profile_round_trip=True,
        repeated_resets=2,
        production_systemd_validated=False,
        production_compose_validated=False,
        guest_actions=sorted(used),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--applications", type=int, choices=(2, 3), default=2)
    args = parser.parse_args()
    fixture = Fixture(args.output, app_count=args.applications)
    passed = False
    try:
        fixture.prepare()
        exercise(fixture)
        passed = True
    finally:
        fixture.cleanup()
        save(
            fixture.directory / "remote-result.json",
            {"passed": passed, "run_id": fixture.run_id, "steps": fixture.steps},
        )
    print("remote_alignment_local_integration=PASS")


if __name__ == "__main__":
    main()
