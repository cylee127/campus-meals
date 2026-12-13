"""Guest adapter tests run against an in-memory Docker/SQL command model only."""

import json
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from deploy.p7.replica_transition import (
    FILTERS,
    OLD,
    OLD_VOLUME,
    Contract,
    TransitionError,
)
from deploy.p7.replica_transition_guest import DOCKER, GuestAdapter, execute

PASSWORD = "1" * 64


def contract() -> Contract:
    return Contract(
        run_id="align-20261206T120000Z",
        primary_host="10.20.0.10",
        instance_id="00000000-0000-4000-8000-000000000002",
        old_id="a" * 64,
        image_id="sha256:" + "c" * 64,
        expires_at=2000,
        minimum_free_bytes=2 * 1024**3,
    )


class DockerModel:
    def __init__(self, c: Contract) -> None:
        self.c = c
        self.calls: list[tuple[list[str], bytes | None]] = []
        self.containers = {OLD: self.container(c.old_id, OLD_VOLUME, candidate=False)}
        self.volumes = [OLD_VOLUME]
        self.imported = False
        self.channel = False
        self.duplicate_coordinate = False
        self.master_wait = "0"
        self.source_changed = False
        self.damaged_candidate = False
        self.fail_import = False

    def container(
        self, identity: str, volume: str, *, candidate: bool
    ) -> dict[str, Any]:
        return {
            "Id": identity,
            "Image": self.c.image_id,
            "State": {"Running": True, "ExitCode": 0},
            "Config": {
                "Labels": {
                    "campus-meals.role": "replica",
                    **({"campus-meals.transition": self.c.run_id} if candidate else {}),
                },
                "Cmd": [
                    "--server-id=2",
                    "--read-only=1",
                    *["--replicate-wild-do-table=" + value for value in FILTERS],
                ],
            },
            "Mounts": [
                {
                    "Destination": "/var/lib/mysql",
                    "Type": "volume",
                    "Name": volume,
                    "RW": True,
                }
            ],
        }

    def __call__(
        self, args: list[str], *, stdin: bytes | None = None, output: Path | None = None
    ) -> str:
        assert args[:3] == DOCKER
        self.calls.append((args, stdin))
        command = args[3:]
        if command[:1] == ["info"]:
            return "/var/lib/docker"
        if command[:2] == ["container", "inspect"]:
            return json.dumps([self.containers[command[2]]])
        if command[:2] == ["container", "ls"]:
            return "\n".join(self.containers)
        if command[:2] == ["volume", "ls"]:
            return "\n".join(self.volumes)
        if command[:2] == ["volume", "create"]:
            self.volumes.append(command[-1])
            return command[-1]
        if command[0] == "stop":
            self.containers[command[-1]]["State"]["Running"] = False
            return ""
        if command[0] == "start":
            self.containers[command[1]]["State"]["Running"] = True
            return ""
        if command[0] == "rename":
            self.containers[command[2]] = self.containers.pop(command[1])
            return ""
        if command[0] == "run":
            if "--entrypoint" in command:
                assert stdin == b"SHOW BINARY LOGS;"
                return "bin.000003\t123"
            assert not any(
                item["State"]["Running"] for item in self.containers.values()
            )
            self.containers[OLD] = self.container(
                "b" * 64, self.c.new_volume, candidate=True
            )
            return "b" * 64
        if "mariadb-dump" in command:
            assert output is not None
            line = "-- CHANGE MASTER TO MASTER_LOG_FILE='bin.000003', MASTER_LOG_POS=123;\n"
            output.write_text(
                line * (2 if self.duplicate_coordinate else 1) + "-- fixture rows\n"
            )
            return ""
        if "sh" in command:
            if self.fail_import:
                raise TransitionError("fixture import failed")
            self.imported = True
            return ""
        if "mariadb" in command:
            query = (stdin or b"").decode().strip()
            if "SHOW MASTER STATUS" in query:
                return "bin.000003\t123"
            if "MASTER_POS_WAIT" in query:
                return self.master_wait
            if "SHOW SLAVE STATUS" in query:
                assert "--skip-column-names" not in command
                if self.containers[command[2]]["Id"] == self.c.old_id or self.channel:
                    return "\n".join(
                        f"{key}: {value}"
                        for key, value in {
                            "Master_Host": self.c.primary_host,
                            "Master_User": "campus_repl",
                            "Slave_IO_Running": "Yes",
                            "Slave_SQL_Running": "Yes",
                            "Last_IO_Errno": "0",
                            "Last_SQL_Errno": "0",
                        }.items()
                    )
                return ""
            if "CHANGE MASTER" in query:
                assert self.imported
                self.channel = True
                return ""
            if "information_schema.schemata" in query:
                return "1" if self.imported else "0"
            if "@@global.replicate_wild_do_table" in query:
                return ",".join(FILTERS)
            if "@@binlog_format" in query:
                return "1:1:ROW"
            if "@@read_only" in query:
                return "2:1"
            if query == "SELECT 1;":
                return "1"
        raise AssertionError(f"Unexpected fake command: {command}")


@pytest.fixture
def fixture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Contract, DockerModel, GuestAdapter]:
    c = contract()
    identity = tmp_path / "var/lib/cloud/data/instance-id"
    identity.parent.mkdir(parents=True)
    identity.write_text(c.instance_id)
    (tmp_path / "var/lib/docker").mkdir()
    secrets = tmp_path / "etc/campus-meals/p7"
    secrets.mkdir(parents=True)
    (secrets / "source.cnf").write_text(
        f"[client]\nhost={c.primary_host}\nuser=campus_seed\npassword={PASSWORD}\n"
    )
    for name in ("replica-admin.cnf", "replica-root", "replica-password"):
        (secrets / name).write_text(PASSWORD)
    (secrets / "replica-admin.cnf").write_text(
        f"[client]\nuser=root\npassword={PASSWORD}\n"
    )
    model = DockerModel(c)
    adapter = GuestAdapter(model, tmp_path, now=lambda: 1000, sleeper=lambda _: None)
    monkeypatch.setattr(adapter, "schema", lambda *args, **kwargs: None)

    def fingerprint(*args: Any, **kwargs: Any) -> dict[str, Any]:
        result = {
            "campus_meals": {
                "counts": {"orders": 7},
                "rows_sha256": "changed" if model.source_changed else "work",
                "schema_sha256": "schema",
                "schema_live_sha256": "live",
                "counters": {},
            },
            "campus_meals_bench": {
                "counts": {"orders": 100},
                "rows_sha256": "damaged"
                if not kwargs.get("source") and model.damaged_candidate
                else "bench",
                "schema_sha256": "schema",
                "schema_live_sha256": "live",
                "counters": {},
            },
        }
        return {
            key: value
            for key, value in result.items()
            if key in kwargs.get("databases", result)
        }

    monkeypatch.setattr(adapter, "fingerprints", fingerprint)
    return c, model, adapter


def test_full_lifecycle_preserves_original_and_keeps_secrets_guest_only(
    fixture: Any,
) -> None:
    c, model, adapter = fixture
    baseline = adapter.preflight(c)
    adapter.preserve(c, baseline)
    adapter.seed(c, baseline)
    adapter.restart(c, baseline)
    proof = adapter.verify(c, baseline)
    assert proof["verified"] and proof["data_preserved"] and not proof["new_write_test"]
    assert model.containers[c.saved_name]["Id"] == c.old_id
    assert model.containers[c.saved_name]["State"]["Running"] is False
    assert model.volumes == [OLD_VOLUME, c.new_volume]
    dump = next(args for args, _ in model.calls if "mariadb-dump" in args)
    assert dump[-3:] == ["--databases", "campus_meals", "campus_meals_bench"]
    assert "--single-transaction" in dump and "--master-data=2" in dump
    change = [
        (args, data) for args, data in model.calls if data and b"CHANGE MASTER" in data
    ]
    assert len(change) == 1 and PASSWORD.encode() in change[0][1]
    assert PASSWORD not in json.dumps([args for args, _ in model.calls])
    assert PASSWORD not in (adapter.directory(c) / "guest.json").read_text()
    assert not any(
        word in args
        for args, _ in model.calls
        for word in ("ssh", "rm", "prune", "reboot")
    )


def test_rollback_keeps_failed_candidate_and_original_volume(fixture: Any) -> None:
    c, model, adapter = fixture
    baseline = adapter.preflight(c)
    adapter.preserve(c, baseline)
    adapter.seed(c, baseline)
    adapter.rollback(c, baseline)
    assert model.containers[OLD]["Id"] == c.old_id
    assert model.containers[OLD]["State"]["Running"] is True
    assert model.containers[f"{OLD}-failed-{c.run_id}"]["State"]["Running"] is False
    assert model.volumes == [OLD_VOLUME, c.new_volume]
    assert adapter.state(c)["aligned"] is False
    assert not any(data and b"RESET" in data for _, data in model.calls)


@pytest.mark.parametrize(
    "bad", ["instance", "image", "volume", "label", "expired", "occupied", "space"]
)
def test_preflight_rejects_unreviewed_targets_before_mutation(
    fixture: Any, monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    c, model, adapter = fixture
    if bad == "instance":
        c = replace(c, instance_id="other")
    elif bad == "image":
        model.containers[OLD]["Image"] = "sha256:" + "d" * 64
    elif bad == "volume":
        model.containers[OLD]["Mounts"][0]["Name"] = "unrelated-data"
    elif bad == "label":
        model.containers[OLD]["Config"]["Labels"] = {}
    elif bad == "expired":
        c = replace(c, expires_at=999)
    elif bad == "occupied":
        model.volumes.append(c.new_volume)
    else:
        c = replace(c, minimum_free_bytes=2**63)
    with pytest.raises(TransitionError):
        adapter.preflight(c)
    assert not any(
        args[3] in {"stop", "start", "run", "rename"} for args, _ in model.calls
    )


def test_source_change_prevents_preservation(fixture: Any) -> None:
    c, model, adapter = fixture
    baseline = adapter.preflight(c)
    model.source_changed = True
    with pytest.raises(TransitionError, match="Source changed"):
        adapter.preserve(c, baseline)
    assert model.containers[OLD]["State"]["Running"]


@pytest.mark.parametrize("value", ["NULL", "-1", "", "error"])
def test_lag_zero_is_not_accepted_instead_of_coordinate_completion(
    fixture: Any, value: str
) -> None:
    c, model, adapter = fixture
    model.master_wait = value
    with pytest.raises(TransitionError, match="position"):
        adapter.preflight(c)


def test_duplicate_snapshot_coordinate_refuses_import_and_channel(fixture: Any) -> None:
    c, model, adapter = fixture
    baseline = adapter.preflight(c)
    adapter.preserve(c, baseline)
    model.duplicate_coordinate = True
    with pytest.raises(TransitionError, match="exactly one"):
        adapter.seed(c, baseline)
    assert not model.imported and not model.channel
    assert not model.containers[c.saved_name]["State"]["Running"]


def test_partial_import_never_starts_channel_or_reseeds(fixture: Any) -> None:
    c, model, adapter = fixture
    baseline = adapter.preflight(c)
    adapter.preserve(c, baseline)
    model.fail_import = True
    with pytest.raises(TransitionError, match="import failed"):
        adapter.seed(c, baseline)
    assert not model.channel
    with pytest.raises(TransitionError):
        adapter.seed(c, baseline)


def test_candidate_data_mismatch_refuses_restart(fixture: Any) -> None:
    c, model, adapter = fixture
    baseline = adapter.preflight(c)
    adapter.preserve(c, baseline)
    adapter.seed(c, baseline)
    model.damaged_candidate = True
    before = len(model.calls)
    with pytest.raises(TransitionError, match="differs"):
        adapter.restart(c, baseline)
    assert not any(args[3] == "stop" for args, _ in model.calls[before:])


def test_wrong_persistent_filter_refuses_verification(fixture: Any) -> None:
    c, model, adapter = fixture
    baseline = adapter.preflight(c)
    adapter.preserve(c, baseline)
    adapter.seed(c, baseline)
    model.containers[OLD]["Config"]["Cmd"][-1] = (
        "--replicate-wild-do-table=campus_meals_bench.%"
    )
    with pytest.raises(TransitionError, match="persistent"):
        adapter.verify(c, baseline)


def test_rollback_refuses_unknown_replacement_container(fixture: Any) -> None:
    c, model, adapter = fixture
    baseline = adapter.preflight(c)
    adapter.preserve(c, baseline)
    adapter.seed(c, baseline)
    model.containers[OLD]["Id"] = "e" * 64
    before = len(model.calls)
    with pytest.raises(TransitionError, match="Unknown"):
        adapter.rollback(c, baseline)
    assert not any(args[3] == "stop" for args, _ in model.calls[before:])


def test_recovery_is_allowed_after_execution_window_expiry(fixture: Any) -> None:
    c, model, adapter = fixture
    baseline = adapter.preflight(c)
    adapter.preserve(c, baseline)
    adapter.rollback(replace(c, expires_at=999), baseline)
    assert model.containers[OLD]["Id"] == c.old_id


def test_execute_sanitizes_subprocess_error_and_does_not_repeat_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired([PASSWORD], 120, stderr=PASSWORD.encode())

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(TransitionError) as error:
        execute(["docker"], stdin=PASSWORD.encode())
    assert PASSWORD not in str(error.value)


def test_execute_streams_dump_to_exclusive_private_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def write(*args: Any, **kwargs: Any) -> Any:
        kwargs["stdout"].write(b"sql fixture")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", write)
    output = tmp_path / "seed.sql"
    execute(["docker"], output=output)
    assert output.read_bytes() == b"sql fixture"
    with pytest.raises(TransitionError):
        execute(["docker"], output=output)


def test_execute_does_not_inherit_docker_context_or_shell_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DOCKER_HOST", "tcp://unrelated.example:2375")
    monkeypatch.setenv("DOCKER_CONTEXT", "unrelated")
    monkeypatch.setenv("DOCKER_CONFIG", "/unreviewed")
    monkeypatch.setenv("BASH_ENV", "/unreviewed/script")

    def inspect(*args: Any, **kwargs: Any) -> Any:
        assert kwargs["env"] == {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
        return subprocess.CompletedProcess(args, 0, stdout=b"ok")

    monkeypatch.setattr(subprocess, "run", inspect)
    assert execute([*DOCKER, "info"]) == "ok"


@pytest.mark.parametrize(
    "case", ["extra-host", "default", "root-mismatch", "source-extra", "admin-user"]
)
def test_existing_credentials_reject_hidden_options_and_wrong_root(
    fixture: Any, case: str
) -> None:
    c, _, adapter = fixture
    base = adapter.path("/etc/campus-meals/p7")
    if case == "extra-host":
        with (base / "replica-admin.cnf").open("a") as stream:
            stream.write("host=unrelated\n")
    elif case == "default":
        with (base / "source.cnf").open("a") as stream:
            stream.write("[DEFAULT]\nssl-ca=/private/unreviewed\n")
    elif case == "root-mismatch":
        (base / "replica-root").write_text("2" * 64)
    elif case == "source-extra":
        with (base / "source.cnf").open("a") as stream:
            stream.write("init-command=SELECT 1\n")
    else:
        (base / "replica-admin.cnf").write_text(
            f"[client]\nuser=other\npassword={PASSWORD}\n"
        )
    with pytest.raises(TransitionError, match="credentials"):
        adapter.credentials(c)


def test_monotonic_budget_expiry_prevents_next_docker_command(fixture: Any) -> None:
    c, model, adapter = fixture
    tick = [100.0]
    adapter.monotonic = lambda: tick[0]
    adapter.guard(c)
    tick[0] = 1101
    before = len(model.calls)
    with pytest.raises(TransitionError, match="budget"):
        adapter.docker("container", "ls")
    assert len(model.calls) == before


def test_rollback_binlog_missing_refuses_any_stop_or_start(
    fixture: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    c, model, adapter = fixture
    baseline = adapter.preflight(c)
    adapter.preserve(c, baseline)
    adapter.seed(c, baseline)
    original = adapter.runner
    assert original is not None

    def lost(
        args: list[str], *, stdin: bytes | None = None, output: Path | None = None
    ) -> str:
        if stdin == b"SHOW BINARY LOGS;":
            return "bin.000999\t456"
        return original(args, stdin=stdin, output=output)

    monkeypatch.setattr(adapter, "runner", lost)
    before = len(model.calls)
    with pytest.raises(TransitionError, match="no longer retained"):
        adapter.rollback(c, baseline)
    assert not any(
        args[3] in {"stop", "start", "rename"} for args, _ in model.calls[before:]
    )


@pytest.mark.parametrize(
    "next_value,maximum,expected",
    [
        (51, 50, True),
        (50, 50, False),
        (52, 50, False),
        (51, 49, False),
        (101, 50, False),
    ],
)
def test_only_documented_max_plus_one_counter_rebase_is_allowed(
    next_value: int, maximum: int, expected: bool
) -> None:
    common = {"counts": {"orders": 50}, "rows_sha256": "rows", "schema_sha256": "ddl"}
    before = {
        "db": {
            **common,
            "schema_live_sha256": "before",
            "counters": {"orders": {"next": 100, "maximum": 50}},
        }
    }
    after = {
        "db": {
            **common,
            "schema_live_sha256": "after",
            "counters": {"orders": {"next": next_value, "maximum": maximum}},
        }
    }
    assert GuestAdapter.equivalent(before, after) is expected


def test_real_fingerprint_preserves_default_text_and_validates_counters(
    fixture: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    c, _, adapter = fixture
    option = ["AUTO_INCREMENT=100"]
    default = ["AUTO_INCREMENT=777"]
    maximum = [50]

    def sql(name: str, query: str, *, source: bool = False) -> str:
        if "SELECT AUTO_INCREMENT" in query:
            return option[0].split("=")[1]
        if "MAX(id)" in query:
            return str(maximum[0])
        return "50"

    def run(
        args: list[str], *, stdin: bytes | None = None, output: Path | None = None
    ) -> str:
        if output is not None:
            output.write_bytes(b"INSERT fixture rows;\n")
            return ""
        return (
            "CREATE TABLE `menus` (\n`description` varchar(500) DEFAULT '"
            + default[0]
            + "'\n) ENGINE=InnoDB "
            + option[0]
            + " DEFAULT CHARSET=utf8mb4;"
        )

    monkeypatch.setattr(adapter, "sql", sql)
    monkeypatch.setattr(adapter, "run", run)
    first = GuestAdapter.fingerprints(adapter, c, OLD, source=True)
    option[0] = "AUTO_INCREMENT=51"
    rebased = GuestAdapter.fingerprints(adapter, c, OLD, source=True)
    assert GuestAdapter.equivalent(first, rebased)
    assert (
        first["campus_meals"]["schema_live_sha256"]
        != rebased["campus_meals"]["schema_live_sha256"]
    )
    default[0] = "AUTO_INCREMENT=888"
    changed_default = GuestAdapter.fingerprints(adapter, c, OLD, source=True)
    assert not GuestAdapter.equivalent(first, changed_default)
    assert not list(adapter.directory(c).glob("hash-*.sql"))
    maximum[0] = 51
    with pytest.raises(TransitionError, match="AUTO_INCREMENT"):
        GuestAdapter.fingerprints(adapter, c, OLD, source=True)


@pytest.mark.parametrize("object_type", ["tables", "triggers", "routines", "events"])
def test_schema_rejects_unreviewed_objects(
    fixture: Any, monkeypatch: pytest.MonkeyPatch, object_type: str
) -> None:
    _, _, adapter = fixture
    from deploy.p7.replica_transition_guest import TABLES

    def sql(name: str, query: str, *, source: bool = False) -> str:
        if "information_schema.tables" in query:
            rows = [f"{table}:BASE TABLE:InnoDB" for table in TABLES]
            if object_type == "tables":
                rows.append("unexpected:VIEW:")
            return "\n".join(rows)
        return "1" if f"information_schema.{object_type}" in query else "0"

    monkeypatch.setattr(adapter, "sql", sql)
    with pytest.raises(TransitionError):
        GuestAdapter.schema(adapter, OLD, source=True)


def test_fixture_refuses_remote_context_without_cleanup_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from deploy.p7.replica_transition_fixture import LocalDocker

    docker = LocalDocker(tmp_path)
    calls: list[tuple[str, ...]] = []

    def pc(*args: str, **kwargs: Any) -> str:
        calls.append(args)
        assert args == ("context", "inspect", "desktop-linux")
        return json.dumps(
            [{"Endpoints": {"docker": {"Host": "tcp://unrelated.example:2375"}}}]
        )

    monkeypatch.setattr(docker, "pc", pc)
    with pytest.raises(TransitionError, match="local pipe"):
        docker.setup()
    docker.cleanup()
    assert len(calls) == 1


@pytest.mark.parametrize(
    "stderr",
    [
        b"Error: No such object: owned",
        b"Cannot connect to the Docker daemon",
        b"permission denied",
    ],
)
def test_fixture_missing_resource_never_masks_daemon_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stderr: bytes
) -> None:
    from deploy.p7.replica_transition_fixture import LocalDocker

    docker = LocalDocker(tmp_path)
    docker.endpoint = "unix:///var/run/docker.sock"
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args, 1, stdout=b"", stderr=stderr
        ),
    )
    with pytest.raises(TransitionError, match="failed"):
        docker.exists("container", "owned")


@pytest.mark.parametrize("kind", ["container", "volume", "network"])
@pytest.mark.parametrize(
    "listing,present",
    [("unrelated\nowned-other", False), ("unrelated\nowned", True), ("", False)],
)
def test_fixture_presence_uses_exact_successful_inventory_names(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    listing: str,
    present: bool,
) -> None:
    from deploy.p7.replica_transition_fixture import LocalDocker

    docker = LocalDocker(tmp_path)

    def pc(*args: str, **kwargs: Any) -> str:
        assert args[:2] == (kind, "ls")
        assert "--format" in args
        assert ("-a" in args) == (kind == "container")
        return listing

    monkeypatch.setattr(docker, "pc", pc)
    assert docker.exists(kind, "owned") is present


def test_fixture_cleanup_requires_empty_label_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from deploy.p7.replica_transition_fixture import LocalDocker

    docker = LocalDocker(tmp_path)
    docker.endpoint = "unix:///var/run/docker.sock"
    monkeypatch.setattr(
        docker, "pc", lambda *args, **kwargs: "remaining-owned-container"
    )
    with pytest.raises(TransitionError, match="remain"):
        docker.cleanup()


def test_fixture_path_guard_rejects_escape_and_redirected_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from deploy.p7.replica_transition_fixture import safe_local_path

    with pytest.raises(TransitionError, match="escaped"):
        safe_local_path(tmp_path.parent / "other", tmp_path)
    child = tmp_path / "redirected"
    monkeypatch.setattr(Path, "is_junction", lambda item: item == child)
    with pytest.raises(TransitionError, match="Redirected"):
        safe_local_path(child / "data", tmp_path)


@pytest.mark.parametrize("vertical", [True, False])
def test_guest_status_retains_field_names_but_scalar_queries_skip_them(
    fixture: Any, vertical: bool
) -> None:
    c, model, adapter = fixture
    adapter.guard(c)
    query = r"SHOW SLAVE STATUS\G" if vertical else "SELECT 1;"
    adapter.sql(OLD, query)
    args, stdin = model.calls[-1]
    assert ("--skip-column-names" in args) is not vertical
    assert stdin is not None and stdin.endswith(b"\n")


@pytest.mark.parametrize("vertical", [True, False])
def test_fixture_status_retains_field_names_but_scalar_queries_skip_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, vertical: bool
) -> None:
    from deploy.p7.replica_transition_fixture import LocalDocker

    docker = LocalDocker(tmp_path)

    def pc(*args: str, **kwargs: Any) -> str:
        assert ("--skip-column-names" in args) is not vertical
        assert kwargs["stdin"].endswith(b"\n")
        return "fixture"

    monkeypatch.setattr(docker, "pc", pc)
    assert (
        docker.sql("owned", r"SHOW SLAVE STATUS\G" if vertical else "SELECT 1;")
        == "fixture"
    )


def test_vertical_status_parser_preserves_empty_fields_and_colons() -> None:
    from deploy.p7.replica_transition_guest import parse_replication_status

    assert parse_replication_status(
        "*** 1. row ***\n  Slave_IO_Running: Yes\n Master_SSL_CA_File: \n Last_SQL_Error:\n Example: a:b\n"
    ) == {
        "Slave_IO_Running": "Yes",
        "Master_SSL_CA_File": "",
        "Last_SQL_Error": "",
        "Example": "a:b",
    }


def test_vertical_status_parser_rejects_two_channels() -> None:
    from deploy.p7.replica_transition_guest import parse_replication_status

    with pytest.raises(TransitionError, match="Multiple"):
        parse_replication_status("Master_Host: first\nMaster_Host: second\n")
