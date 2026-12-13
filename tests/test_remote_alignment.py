"""E controller and fixed guest safety contracts; no SSH or cloud access."""

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from test_profile_transition import FakeBackend

from deploy.p8.alignment_guest import CACHE_PATTERN, UNITS, LinuxActions
from deploy.p8.profile_transition import Controller
from deploy.p8.remote_alignment import RemoteAlignmentBackend
from deploy.remote.core import RemoteError, RemoteRejected, RemoteUncertain
from deploy.remote.guest import GuestContext


class RecordingGateway:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any], bool]] = []
        self.failure = ""

    def request(
        self, role: str, action: str, payload: dict[str, Any], *, mutate: bool = False
    ) -> dict[str, Any]:
        self.calls.append((role, action, payload, mutate))
        if action == self.failure:
            raise RemoteUncertain("lost acknowledgement")
        return {
            "ready": True,
            "blocked": True,
            "idle": True,
            "fenced": True,
            "matched": True,
            "benchmark_keys": 0,
            "sha256": "a" * 64,
            "file": "mysql-bin.000001",
            "position": 100,
        }


def test_remote_barrier_covers_both_ingresses_backup_and_registered_writers(
    tmp_path: Path,
) -> None:
    gateway = RecordingGateway()
    backend = RemoteAlignmentBackend(gateway, tmp_path)  # type: ignore[arg-type]
    backend.preflight("benchmark")
    assert len(gateway.calls) == 5 and not any(row[3] for row in gateway.calls)
    backend.block()
    backend.drain()
    actions = [(row[0], row[1]) for row in gateway.calls[5:]]
    assert actions == [
        ("edge-app-01", "e.block"),
        ("edge-app-02", "e.block"),
        ("edge-app-01", "e.drain"),
        ("edge-app-02", "e.drain"),
        ("ops-01", "e.backup-pause"),
        ("db-primary", "e.writer-fence"),
        ("db-primary", "e.idle"),
    ]
    backend.wait_replica()
    assert [row[2]["profile"] for row in gateway.calls if row[1] == "e.replica"] == [
        "work",
        "benchmark",
    ]


def test_unknown_barrier_does_not_continue_to_restore_or_fence(tmp_path: Path) -> None:
    gateway = RecordingGateway()
    gateway.failure = "e.backup-pause"
    backend = RemoteAlignmentBackend(gateway, tmp_path)  # type: ignore[arg-type]
    backend.block()
    with pytest.raises(RemoteUncertain):
        backend.drain()
    assert gateway.calls[-1][1] == "e.backup-pause"
    assert not backend.drained


def test_legitimate_inflight_work_is_included_in_post_drain_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend(tmp_path)
    original = backend.drain

    def finish_request() -> None:
        original()
        backend.digest = "f" * 64

    monkeypatch.setattr(backend, "drain", finish_request)
    result = Controller(backend, tmp_path / "journal.json").transition("benchmark")
    assert result["status"] == "committed"
    assert result["work_sha256_before"] == "f" * 64


def test_unknown_switch_never_automatically_rolls_back_or_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend(tmp_path)

    def lost_reply(role: str, profile: str) -> None:
        backend.calls.append(("unknown", role, profile))
        raise RemoteUncertain("completed or incomplete")

    monkeypatch.setattr(backend, "switch", lost_reply)
    journal = tmp_path / "journal.json"
    with pytest.raises(RemoteUncertain):
        Controller(backend, journal).transition("benchmark")
    assert backend.calls[-1][0] == "unknown"
    assert backend.calls.count(("block",)) == 1
    assert json.loads(journal.read_text())["status"] == "uncertain"


class SystemdModel:
    def __init__(self) -> None:
        self.timers = {
            UNITS[0]: ["active", "enabled"],
            UNITS[1]: ["inactive", "disabled"],
        }
        self.calls: list[list[str]] = []
        self.service = "inactive"

    def __call__(
        self, args: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        unit = args[2].rsplit(".", 1)[0]
        if args[1] in {"start", "stop"}:
            self.timers[unit][0] = "active" if args[1] == "start" else "inactive"
            text = ""
        elif args[2].endswith(".service"):
            text = self.service
        elif args[3] == "--property=UnitFileState":
            text = self.timers[unit][1]
        else:
            text = f"ActiveState={self.timers[unit][0]}\nUnitFileState={self.timers[unit][1]}"
        return subprocess.CompletedProcess(args, 0, text, "")


def actions(
    tmp_path: Path, role: str = "ops-01", runner: Any = subprocess.run
) -> LinuxActions:
    path = tmp_path / "etc/campus-meals/remote/e-approved.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"format": 1, "edge_ips": ["10.77.12.11", "10.77.12.12"]})
    )
    return LinuxActions(GuestContext(role, tmp_path, {}, "unit-run"), runner)


def ops_storage_helpers(handler: LinuxActions) -> None:
    handler.config["ops_storage"] = "docker-named-volumes-v1"
    for name in ("check-volume.sh", "storage.py"):
        path = handler.path("/etc/campus-meals/observability/" + name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# inert test fixture\n", encoding="utf-8")


def test_ops_preflight_checks_named_storage_before_both_backup_timers(
    tmp_path: Path,
) -> None:
    calls: list[list[str]] = []

    def run(args: list[str], **kwargs: Any) -> Any:
        calls.append(args)
        text = "LoadState=loaded" if args[0] == "systemctl" else ""
        return subprocess.CompletedProcess(args, 0, text, "")

    handler = actions(tmp_path, runner=run)
    ops_storage_helpers(handler)
    assert handler.preflight({"profile": "benchmark"}) == {"ready": True}
    assert calls == [
        ["bash", "/etc/campus-meals/observability/check-volume.sh", "ready"],
        *[
            ["systemctl", "show", unit + ".timer", "--property=LoadState"]
            for unit in UNITS
        ],
    ]
    assert not handler.state_path.exists()


@pytest.mark.parametrize(
    "config",
    [
        {},
        {"ops_storage": "dedicated-ext4"},
        {"ops_storage": "docker-named-volumes-v1", "ops_uuid": "legacy-uuid"},
    ],
)
def test_ops_preflight_rejects_unreviewed_or_legacy_storage_before_commands(
    tmp_path: Path, config: dict[str, str]
) -> None:
    def run(*args: Any, **kwargs: Any) -> Any:
        pytest.fail("Unreviewed storage must not invoke any command")

    handler = actions(tmp_path, runner=run)
    handler.config.update(config)
    with pytest.raises(RemoteError, match="storage contract"):
        handler.preflight({"profile": "benchmark"})
    assert not handler.state_path.exists()


def test_ops_preflight_requires_both_installed_storage_helpers(tmp_path: Path) -> None:
    def run(*args: Any, **kwargs: Any) -> Any:
        pytest.fail("Missing storage helpers must fail before invoking commands")

    handler = actions(tmp_path, runner=run)
    ops_storage_helpers(handler)
    handler.path("/etc/campus-meals/observability/storage.py").unlink()
    with pytest.raises(RemoteError, match="storage helpers"):
        handler.preflight({"profile": "work"})
    assert not handler.state_path.exists()


def test_failed_storage_check_cannot_pause_timers_or_advance_e(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def run(args: list[str], **kwargs: Any) -> Any:
        calls.append(args)
        return subprocess.CompletedProcess(args, 1, "", "private failure")

    handler = actions(tmp_path, runner=run)
    ops_storage_helpers(handler)
    with pytest.raises(RemoteError, match="fixed guest action"):
        handler.dispatch("e.preflight", {"profile": "benchmark"})
    assert calls == [
        ["bash", "/etc/campus-meals/observability/check-volume.sh", "ready"]
    ]
    assert not handler.state_path.exists()


def test_backup_timer_restores_exact_active_and_enabled_states(tmp_path: Path) -> None:
    model = SystemdModel()
    handler = actions(tmp_path, runner=model)
    assert handler.backup_pause() == {"idle": True}
    assert all(row[0] == "inactive" for row in model.timers.values())
    assert handler.backup_restore() == {"restored": True}
    assert model.timers == {
        UNITS[0]: ["active", "enabled"],
        UNITS[1]: ["inactive", "disabled"],
    }
    assert not any("enable" in call or "disable" in call for call in model.calls)


def test_running_backup_must_finish_and_failed_service_is_not_killed(
    tmp_path: Path,
) -> None:
    model = SystemdModel()
    model.service = "failed"
    handler = actions(tmp_path, runner=model)
    with pytest.raises(RemoteError, match="healthy"):
        handler.backup_pause()
    assert not handler.state().get("paused")
    assert not any(
        call[1] == "stop" and call[2].endswith(".service") for call in model.calls
    )


def test_external_timer_enable_change_prevents_restore(tmp_path: Path) -> None:
    model = SystemdModel()
    handler = actions(tmp_path, runner=model)
    handler.backup_pause()
    model.timers[UNITS[0]][1] = "disabled"
    with pytest.raises(RemoteError, match="enable state"):
        handler.backup_restore()


def test_unregistered_database_session_is_rejected_before_fence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler = actions(tmp_path, "db-primary")
    queries: list[str] = []

    def sql(query: str) -> str:
        queries.append(query)
        return "other_writer\t10.77.12.99:100"

    monkeypatch.setattr(handler, "sql", sql)
    with pytest.raises(RemoteRejected, match="unregistered"):
        handler.writer_fence()
    assert len(queries) == 1 and "REVOKE" not in queries[0]
    assert not handler.state().get("fenced")


def test_broad_existing_writer_grants_are_not_silently_repaired(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler = actions(tmp_path, "db-primary")
    monkeypatch.setattr(
        handler, "sql", lambda query: "GRANT ALL PRIVILEGES ON *.* TO user"
    )
    with pytest.raises(RemoteError, match="separate review"):
        handler.check_grants()
    assert not handler.state_path.exists()


def test_cache_namespace_is_benchmark_only() -> None:
    assert CACHE_PATTERN == "campus-meals:campus_meals_bench:public-menu:v2:*"


def test_guest_timeout_is_unknown_not_retriable_failure(tmp_path: Path) -> None:
    def timeout(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired("fixed command", 60)

    handler = actions(tmp_path, runner=timeout)
    with pytest.raises(RemoteUncertain):
        handler.command(["systemctl", "stop", UNITS[0] + ".timer"])


@pytest.mark.parametrize("profile", ["work", "benchmark"])
def test_profile_compose_keeps_exact_c_release_image_and_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str
) -> None:
    handler = actions(tmp_path, "edge-app-01")
    handler.save({"drained": True})
    image, version = "sha256:" + "e" * 64, "p4-" + "f" * 16
    override = handler.path("/opt/campus-meals/remote/release-override.json")
    override.parent.mkdir(parents=True)
    override.write_text(
        json.dumps(
            {
                "services": {
                    "web": {"image": image, "environment": {"APP_VERSION": version}}
                }
            }
        )
    )
    monkeypatch.setattr(handler, "preflight", lambda payload: {"ready": True})
    monkeypatch.setattr(
        handler, "snapshot", lambda: {"image_id": image, "version": version}
    )
    commands: list[tuple[str, ...]] = []

    def docker(*args: str, **kwargs: Any) -> str:
        commands.append(args)
        if "config" in args:
            return json.dumps(
                {
                    "services": {
                        "web": {"image": image, "environment": {"APP_VERSION": version}}
                    }
                }
            )
        if args[0] == "image":
            return json.dumps([{"Id": image}])
        return ""

    monkeypatch.setattr(handler, "docker", docker)
    assert handler.dispatch("e.switch", {"profile": profile}) == {"switched": True}
    args = commands[-1]
    files = [args[index + 1] for index, value in enumerate(args) if value == "-f"]
    assert files == [
        "/opt/campus-meals/p4/edge.yaml",
        "/opt/campus-meals/remote/release-override.json",
    ] + (["/opt/campus-meals/p8/benchmark.yaml"] if profile == "benchmark" else [])
    assert "--pull" in args and "never" in args
    override.write_text(
        json.dumps(
            {
                "services": {
                    "web": {
                        "image": image,
                        "environment": {"APP_VERSION": version, "DB_NAME": "other"},
                    }
                }
            }
        )
    )
    with pytest.raises(RemoteRejected, match="override"):
        handler.dispatch("e.switch", {"profile": profile})
    assert len(commands) == 3


def test_remote_ledger_hash_uses_existing_recovery_byte_definition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler = actions(tmp_path, "db-primary")
    ledger = handler.path("/opt/campus-meals/remote/recovery/verify-ledger.sql")
    ledger.parent.mkdir(parents=True)
    ledger.write_text("SELECT 0;")
    commands: list[tuple[str, ...]] = []

    def docker(*args: str, **kwargs: Any) -> str:
        commands.append(args)
        return "a" * 64

    monkeypatch.setattr(handler, "docker", docker)
    monkeypatch.setattr(handler, "sql", lambda query: "0")
    assert handler.data_digest("benchmark") == "a" * 64
    command = commands[0][4]
    assert "--no-create-info" in command and "--skip-triggers" in command
    assert "--no-tablespaces" in command and "--order-by-primary" in command
    assert "| sha256sum" in command and "set -o pipefail" in command
    assert commands[0][7] == "campus_meals_bench"


@pytest.mark.parametrize(
    "grants,accepted",
    [
        ("GRANT USAGE ON *.* TO healthcheck", True),
        ("GRANT REPLICA MONITOR ON *.* TO healthcheck", True),
        ("GRANT SELECT, UPDATE ON *.* TO healthcheck", False),
        ("GRANT admin TO healthcheck", False),
    ],
)
def test_healthcheck_exception_requires_read_only_local_grants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, grants: str, accepted: bool
) -> None:
    handler = actions(tmp_path, "db-primary")

    def sql(query: str) -> str:
        if "processlist" in query:
            return "healthcheck\tlocalhost:123"
        if "SELECT Host" in query:
            return "localhost"
        return grants

    monkeypatch.setattr(handler, "sql", sql)
    if accepted:
        handler.check_other_sessions()
    else:
        with pytest.raises(RemoteRejected, match="unreviewed"):
            handler.check_other_sessions()


def test_missing_c_override_is_rejected_before_compose_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler = actions(tmp_path, "edge-app-01")
    monkeypatch.setattr(
        handler,
        "snapshot",
        lambda: {"image_id": "sha256:" + "a" * 64, "version": "p4-" + "b" * 16},
    )
    calls: list[tuple[str, ...]] = []

    def docker(*args: str, **kwargs: Any) -> str:
        calls.append(args)
        if "config" in args:
            return json.dumps(
                {
                    "services": {
                        "web": {
                            "image": "old-tag",
                            "environment": {"APP_VERSION": "p4-" + "c" * 16},
                        }
                    }
                }
            )
        return json.dumps([{"Id": "sha256:" + "a" * 64}])

    monkeypatch.setattr(handler, "docker", docker)
    with pytest.raises(RemoteRejected, match="Effective Compose"):
        handler.compose_args("benchmark")
    assert all("up" not in call for call in calls)


def test_work_only_replica_is_rejected_before_any_application_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler = actions(tmp_path, "db-replica")
    monkeypatch.setattr(
        handler,
        "docker",
        lambda *args, **kwargs: json.dumps(
            [{"Config": {"Cmd": [r"--replicate-wild-do-table=campus\_meals.%"]}}]
        ),
    )
    queries: list[str] = []

    def sql(query: str) -> str:
        queries.append(query)
        return "1"

    monkeypatch.setattr(handler, "sql", sql)
    with pytest.raises(RemoteError, match="separate migration"):
        handler.preflight({"profile": "benchmark"})
    assert queries == []
    assert not handler.state_path.exists()


@pytest.mark.parametrize(
    "io,sql_thread", [("Yes", "Yes"), ("No", "Yes"), ("Yes", "No")]
)
def test_replica_preflight_preserves_mariadb_vertical_column_names(
    tmp_path: Path, io: str, sql_thread: str
) -> None:
    def runner(args: list[str], **kwargs: Any) -> Any:
        if args[:3] == ["docker", "container", "inspect"]:
            output = json.dumps(
                [
                    {
                        "Config": {
                            "Cmd": [
                                r"--replicate-wild-do-table=campus\_meals.%",
                                r"--replicate-wild-do-table=campus\_meals\_bench.%",
                            ]
                        }
                    }
                ]
            )
        elif kwargs["input"] == "SELECT @@read_only;":
            assert "--skip-column-names" in " ".join(args)
            output = "1\n"
        else:
            assert kwargs["input"] == "SHOW SLAVE STATUS\\G"
            # Observed MariaDB behavior: -N removes field names even for \G.
            output = (
                (io + "\n" + sql_thread + "\n")
                if "--skip-column-names" in " ".join(args)
                else (
                    "  Replicate_Do_DB: \n  Last_Error: \n"
                    f"  Slave_IO_Running: {io}\n  Slave_SQL_Running: {sql_thread}\n"
                )
            )
        return SimpleNamespace(returncode=0, stdout=output)

    handler = actions(tmp_path, "db-replica", runner)
    if io == sql_thread == "Yes":
        assert handler.preflight({"profile": "work"}) == {"ready": True}
    else:
        with pytest.raises(RemoteError, match="Both replica threads"):
            handler.preflight({"profile": "work"})
    assert not handler.state_path.exists()


def test_explicit_approved_release_list_does_not_require_legacy_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler = actions(tmp_path, "edge-app-01")
    pair = {"image_id": "sha256:" + "a" * 64, "version": "p4-" + "b" * 16}
    handler.config.update(approved_releases=[pair], fixed_settings_sha256="c" * 64)
    monkeypatch.setattr(handler, "file_hash", lambda path, field: None)
    monkeypatch.setattr(
        handler, "snapshot", lambda: {**pair, "fixed_settings_sha256": "c" * 64}
    )
    monkeypatch.setattr(handler, "approved", lambda profile: "d" * 64)
    monkeypatch.setattr(handler, "compose_args", lambda profile: [])
    config = tmp_path / "nginx.conf"
    config.write_text("open")
    monkeypatch.setattr(handler, "ingress_config", lambda: (config, "open", "closed"))
    monkeypatch.setattr(handler, "benchmark_ingress", lambda: "restricted")
    assert handler.preflight({"profile": "benchmark"}) == {"ready": True}
