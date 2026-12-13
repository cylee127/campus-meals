"""E preparation and restricted serving; no cloud calls or real credentials."""

import copy
import json
import stat
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID

import pytest
from test_remote_alignment import actions
from test_remote_core import inventory_document

from deploy.p8.conditions import current_day
from deploy.p8.prepare import (
    EDGE_FIELDS,
    KEY_PATH,
    STORAGE,
    build_contracts,
    restricted_ingress,
    validate_tester_address,
)
from deploy.remote.core import (
    RemoteError,
    RemoteRejected,
    RemoteUncertain,
    expected_identity,
)
from deploy.remote.execute import ReviewedETransport, digest


def preparation() -> tuple[dict[str, Any], dict[str, Any]]:
    inventory = inventory_document()
    baseline = dict(
        format=1,
        profile="benchmark",
        database="campus_meals_bench",
        service_date=current_day().isoformat(),
        snapshot_sha256="a" * 64,
        ledger_sha256="b" * 64,
        schema_sha256="c" * 64,
        students=1000,
        historical_orders=100000,
        historical_events=400000,
    )
    hosts = {}
    for role in inventory["hosts"]:
        hosts[role] = dict(
            identity=expected_identity(inventory, role),
            source_verified=True,
            profile="work",
            image_id="sha256:" + "d" * 64,
            version="p4-" + "e" * 16,
            both_profile_credentials_present=True,
            writer_grants_exact=True,
            ram_key_verified=True,
            aligned_read_only_healthy=True,
            storage=STORAGE,
            both_timers_ready=True,
            **{field: "f" * 64 for field in EDGE_FIELDS},
        )
    return inventory, dict(
        hosts=hosts,
        baseline=baseline,
        restore=dict(
            snapshot_sha256="a" * 64, ledger_sha256="b" * 64, isolated=True, passed=True
        ),
        dataset_revision="e-reviewed-1",
    )


def growth_inputs() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], str]:
    inventory, observed = preparation()
    inventory["app_count"] = 3
    roles = inventory["hosts"]
    roles["app-03"] = dict(
        roles["edge-app-01"],
        hostname="campus-meals-app-03",
        vm_id=str(UUID(int=51)),
        instance_id=str(UUID(int=52)),
    )
    observations = observed["hosts"]
    observations["app-03"] = dict(observations["edge-app-01"])
    del observations["app-03"]["ingress_sha256"]
    nodes = {}
    for role, address in zip(roles, (11, 12, 21, 22, 31, 13), strict=True):
        roles[role]["ip"] = f"10.77.12.{address}"
        observations[role]["identity"] = expected_identity(inventory, role)
        nodes[role] = dict(
            id=roles[role]["vm_id"],
            name=roles[role]["hostname"],
            private_ip=roles[role]["ip"],
            network_id=inventory["network_id"],
            state="Running",
        )
    loadgen_id = str(UUID(int=53))
    nodes["loadgen-01"] = dict(
        id=loadgen_id,
        name="campus-meals-loadgen-01",
        private_ip="10.77.12.41",
        network_id=inventory["network_id"],
        state="Running",
    )
    project = dict(
        format=1,
        project_name="campus-meals",
        source="cloudstack-list",
        operator_reviewed=True,
        network_type="Isolated",
        network_id=inventory["network_id"],
        nic_inventory_complete=True,
        observed_utc=datetime.now(timezone.utc).isoformat(),
        cidr=inventory["network_cidr"],
        gateway="10.77.12.1",
        inventory=nodes,
        assigned_ips=[node["private_ip"] for node in nodes.values()],
    )
    return inventory, observed, project, loadgen_id


def test_growth_source_only_on_two_ingresses() -> None:
    inv, observed, project, generator = growth_inputs()
    result = build_contracts(
        inv, observed, project_inventory=project, loadgen_vm_id=generator
    )
    contracts = result["contracts"]
    assert set(contracts) == set(inv["hosts"]) and "loadgen-01" not in contracts
    assert result["execution_authorized"] is False and result["ssh_calls"] == 0
    for edge in ("edge-app-01", "edge-app-02"):
        assert contracts[edge]["benchmark_source_ip"] == "10.77.12.41"
    assert "ingress_sha256" not in contracts["app-03"]
    assert "benchmark_source_ip" not in contracts["app-03"]
    assert contracts["db-primary"]["edge_ips"] == [
        "10.77.12.11",
        "10.77.12.12",
        "10.77.12.13",
    ]


def test_growth_requires_both_inputs_and_does_not_override_two_apps() -> None:
    inv, observed, project, generator = growth_inputs()
    with pytest.raises(ValueError):
        build_contracts(inv, observed)
    with pytest.raises(ValueError):
        build_contracts(inv, observed, project_inventory=project)
    with pytest.raises(ValueError):
        build_contracts(inv, observed, loadgen_vm_id=generator)
    with pytest.raises(ValueError):
        build_contracts(
            *preparation(), project_inventory=project, loadgen_vm_id=generator
        )


@pytest.mark.parametrize(
    "fault",
    [
        "stale",
        "future",
        "no_review",
        "partial",
        "other_network",
        "missing_nic",
        "wrong_role",
        "wrong_app_id",
        "wrong_loadgen_id",
        "protected_id",
        "node_stopped",
        "same_as_ops",
        "private_wrong",
        "missing_app",
        "gateway",
        "extra",
        "helper_ip",
    ],
)
def test_growth_rejects_unreviewed_or_mismatched_source(fault: str) -> None:
    inv, observed, project, generator = growth_inputs()
    nodes = project["inventory"]
    gen = nodes["loadgen-01"]
    if fault in ("stale", "future"):
        delta = timedelta(seconds=-901 if fault == "stale" else 300)
        project["observed_utc"] = (datetime.now(timezone.utc) + delta).isoformat()
    elif fault == "no_review":
        project["operator_reviewed"] = False
    elif fault == "partial":
        project["nic_inventory_complete"] = False
    elif fault == "other_network":
        gen["network_id"] = inv["zone_id"]
    elif fault == "missing_nic":
        project["assigned_ips"].pop()
    elif fault == "wrong_role":
        gen["name"] = "campus-meals-restore-db"
    elif fault == "wrong_app_id":
        nodes["app-03"]["id"] = str(UUID(int=71))
    elif fault == "wrong_loadgen_id":
        generator = str(UUID(int=72))
    elif fault == "protected_id":
        gen["id"] = generator = inv["protected_vm_ids"][0]
    elif fault == "node_stopped":
        gen["state"] = "Stopped"
    elif fault in ("same_as_ops", "private_wrong"):
        ip = "10.77.12.31" if fault == "same_as_ops" else "10.77.12.42"
        gen["private_ip"] = project["assigned_ips"][-1] = ip
    elif fault == "missing_app":
        del nodes["app-03"]
    elif fault == "gateway":
        project["gateway"] = gen["private_ip"]
    elif fault == "extra":
        nodes["restore-db"] = dict(gen)
    elif fault == "helper_ip":
        inv["hosts"]["edge-app-01"]["ip"] = "10.77.12.44"
        observed["hosts"]["edge-app-01"]["identity"] = expected_identity(
            inv, "edge-app-01"
        )
    with pytest.raises((ValueError, RemoteError)):
        build_contracts(
            inv, observed, project_inventory=project, loadgen_vm_id=generator
        )


def test_complete_preparation_is_offline_and_never_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("No subprocess in offline preparation")

    monkeypatch.setattr(subprocess, "run", forbidden)
    inventory, observed = preparation()
    before = copy.deepcopy(observed)
    result = build_contracts(inventory, observed)
    assert observed == before
    assert result["status"] == "REVIEW_ONLY" and result["execution_authorized"] is False
    assert result["ssh_calls"] == 0 and len(result["contracts"]) == 5
    assert result["contracts"]["db-primary"]["restore_key_path"] == KEY_PATH
    assert (
        result["contracts"]["edge-app-01"]["benchmark_source_ip"]
        == inventory["hosts"]["ops-01"]["ip"]
    )
    assert "operator_reviewed" not in json.dumps(result)


@pytest.mark.parametrize(
    "kind",
    [
        "missing_replica",
        "wrong_identity",
        "old_helper",
        "wrong_date",
        "work_reset",
        "unverified_restore",
        "wrong_snapshot",
        "wrong_ledger",
        "mixed_images",
        "mixed_profiles",
        "legacy_storage",
        "missing_timers",
        "wide_grants",
        "disk_key",
        "missing_credentials",
        "extra_input",
    ],
)
def test_incomplete_or_unsafe_contract_cannot_be_generated(kind: str) -> None:
    inventory, observed = preparation()
    hosts = observed["hosts"]
    if kind == "missing_replica":
        hosts.pop("db-replica")
    elif kind == "wrong_identity":
        hosts["ops-01"]["identity"]["vm_id"] = "other"
    elif kind == "old_helper":
        hosts["db-replica"]["source_verified"] = False
    elif kind == "wrong_date":
        observed["baseline"]["service_date"] = (
            current_day() - timedelta(days=1)
        ).isoformat()
    elif kind == "work_reset":
        observed["baseline"]["database"] = "campus_meals"
    elif kind == "unverified_restore":
        observed["restore"]["passed"] = False
    elif kind == "wrong_snapshot":
        observed["restore"]["snapshot_sha256"] = "0" * 64
    elif kind == "wrong_ledger":
        observed["restore"]["ledger_sha256"] = "0" * 64
    elif kind == "mixed_images":
        hosts["edge-app-02"]["image_id"] = "sha256:" + "1" * 64
    elif kind == "mixed_profiles":
        hosts["edge-app-02"]["profile"] = "benchmark"
    elif kind == "legacy_storage":
        hosts["ops-01"]["storage"] = "ext4"
    elif kind == "missing_timers":
        hosts["ops-01"]["both_timers_ready"] = False
    elif kind == "wide_grants":
        hosts["db-primary"]["writer_grants_exact"] = False
    elif kind == "disk_key":
        hosts["db-primary"]["ram_key_verified"] = False
    elif kind == "missing_credentials":
        hosts["edge-app-01"]["both_profile_credentials_present"] = False
    elif kind == "extra_input":
        observed["operator_reviewed"] = True
    with pytest.raises((ValueError, RemoteError)):
        build_contracts(inventory, observed)


@pytest.mark.parametrize(
    "source",
    [
        "0.0.0.0/0",
        "127.0.0.1",
        "169.254.1.2",
        "8.8.8.8",
        "10.1.1.1;return 200",
        "::1",
        None,
        123,
    ],
)
def test_tester_source_is_exact_private_ipv4(source: object) -> None:
    with pytest.raises(ValueError):
        validate_tester_address(source)


OPENED = (
    "http {\n        location / {\n            proxy_http_version 1.1;\n        }\n}"
)


def test_restricted_ingress_keeps_config_and_uses_socket_peer() -> None:
    result = restricted_ingress(OPENED, "10.77.12.31")
    assert result.count("if ($remote_addr != 10.77.12.31) { return 503; }") == 1
    assert "http_x_forwarded" not in result and "proxy_http_version 1.1;" in result


@pytest.mark.parametrize(
    "bad",
    [
        "real_ip_header X-Forwarded-For;",
        "set_real_ip_from 0.0.0.0/0;",
        "listen 443 proxy_protocol;",
        OPENED,
    ],
)
def test_unreviewed_ingress_or_multiple_locations_are_rejected(bad: str) -> None:
    with pytest.raises(ValueError):
        restricted_ingress(OPENED + bad, "10.77.12.31")


def test_profile_resume_uses_restricted_config_and_next_run_can_block_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handler = actions(tmp_path, "edge-app-01")
    handler.config["benchmark_source_ip"] = "10.77.12.31"
    path = tmp_path / "nginx.conf"
    path.write_text("closed")
    monkeypatch.setattr(handler, "ingress_config", lambda: (path, OPENED, "closed"))
    monkeypatch.setattr(handler, "verify", lambda p: {"ready": True})
    monkeypatch.setattr(handler, "reload", lambda s: path.write_text(s))
    monkeypatch.setattr(handler, "processes", lambda: ({"master"}, {"worker"}))
    handler.dispatch("e.resume", {"profile": "benchmark"})
    assert path.read_text() == restricted_ingress(OPENED, "10.77.12.31")
    handler.block()
    assert path.read_text() == "closed"
    handler.dispatch("e.resume", {"profile": "work"})
    assert path.read_text() == OPENED


@pytest.mark.parametrize(
    "user", ["backup_work", "backup_bench", "campus_backup", "campus_backup_bench"]
)
def test_running_backup_session_prevents_ddl_even_if_timer_is_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, user: str
) -> None:
    handler = actions(tmp_path, "db-primary")
    monkeypatch.setattr(handler, "sql", lambda q: user + "\t10.77.12.31:1234")
    with pytest.raises(RemoteRejected, match="backup connection"):
        handler.check_other_sessions()


def test_restore_refuses_persistent_key_before_running_openssl(tmp_path: Path) -> None:
    handler = actions(tmp_path, "db-primary")
    handler.config["restore_key_path"] = (
        "/etc/campus-meals/remote/benchmark-baseline/recipient.key"
    )
    with pytest.raises(RemoteError, match="RAM-only"):
        handler.restore_key()


def test_ram_key_file_required_and_other_run_paths_rejected(tmp_path: Path) -> None:
    handler = actions(tmp_path, "db-primary")
    handler.config["restore_key_path"] = KEY_PATH
    key = handler.path(KEY_PATH)
    key.parent.mkdir(parents=True)
    key.write_text("synthetic test bytes")
    assert handler.restore_key() == key
    with pytest.raises(RemoteError):
        handler.path("/run/other.key")
    key.write_bytes(b"")
    with pytest.raises(RemoteError):
        handler.restore_key()


@pytest.mark.parametrize(
    "change",
    ["none", "owner", "mode", "parent_owner", "parent_mode", "link", "disk"],
)
def test_production_key_requires_root_private_ram_storage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    handler = actions(tmp_path, "db-primary")
    handler.root = Path("/")
    handler.config["restore_key_path"] = KEY_PATH
    key_info = SimpleNamespace(
        st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1, st_size=2484
    )
    directory_info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
    if change == "owner":
        key_info.st_uid = 1000
    elif change == "mode":
        key_info.st_mode = stat.S_IFREG | 0o644
    elif change == "parent_owner":
        directory_info.st_uid = 1000
    elif change == "parent_mode":
        directory_info.st_mode = stat.S_IFDIR | 0o755
    elif change == "link":
        key_info.st_nlink = 2
    fake_path = SimpleNamespace(
        lstat=lambda: key_info, parent=SimpleNamespace(stat=lambda: directory_info)
    )
    monkeypatch.setattr(handler, "path", lambda _: fake_path)
    commands: list[list[str]] = []

    def command(args: list[str]) -> str:
        commands.append(args)
        return "ext4" if change == "disk" else "tmpfs"

    monkeypatch.setattr(handler, "command", command)
    if change == "none":
        assert handler.restore_key() is fake_path
        assert len(commands) == 1
        assert commands[0][:5] == ["findmnt", "-n", "-o", "FSTYPE", "-T"]
    else:
        with pytest.raises(RemoteError):
            handler.restore_key()
        assert len(commands) == (1 if change == "disk" else 0)


class NoSshTransport:
    def __init__(self) -> None:
        self.calls = 0

    def send(self, role: str, envelope: dict[str, Any]) -> dict[str, Any]:
        self.calls += 1
        return {"fixture": True}


def transport_guard(tmp_path: Path) -> tuple[ReviewedETransport, NoSshTransport, Path]:
    inventory, _ = preparation()
    inventory["bundle_sha256"] = "a" * 64
    payload = {"profile": "benchmark"}
    now = datetime.now(timezone.utc)
    review = dict(
        format=1,
        operation="profile",
        run_id="e-unit-run",
        inventory_sha256=digest(inventory),
        payload_sha256=digest(payload),
        bundle_sha256="a" * 64,
        reviewed_at=now.isoformat(),
        expires_at=(now + timedelta(minutes=30)).isoformat(),
        targets=sorted(h["vm_id"] for h in inventory["hosts"].values()),
        operator_reviewed=True,
    )
    path = tmp_path / "frozen-input.json"
    path.write_text("{}")
    inner = NoSshTransport()
    return (
        ReviewedETransport(
            inner, review, inventory, "profile", payload, "e-unit-run", [path]
        ),
        inner,
        path,
    )


@pytest.mark.parametrize(
    "change",
    [
        "file",
        "missing",
        "review",
        "payload",
        "inventory",
        "run",
        "role",
        "envelope_run",
    ],
)
def test_rpc_guard_rechecks_inputs_after_first_success_without_retry(
    tmp_path: Path, change: str
) -> None:
    guarded, inner, path = transport_guard(tmp_path)
    packet = {"run_id": "e-unit-run"}
    role = "ops-01"
    assert guarded.send(role, packet) == {"fixture": True}
    if change == "file":
        path.write_text('{"changed":true}')
    elif change == "missing":
        path.unlink()
    elif change == "review":
        guarded.review["operator_reviewed"] = False
    elif change == "payload":
        guarded.payload["profile"] = "work"
    elif change == "inventory":
        guarded.inventory["bundle_sha256"] = "b" * 64
    elif change == "run":
        guarded.run_id = "different-run"
    elif change == "role":
        role = "protected-vm"
    elif change == "envelope_run":
        packet["run_id"] = "different-run"
    with pytest.raises(RemoteUncertain):
        guarded.send(role, packet)
    assert inner.calls == 1


def test_rpc_expiry_does_not_dispatch_rollback_or_unlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guarded, inner, _ = transport_guard(tmp_path)
    guarded.send("ops-01", {"run_id": "e-unit-run"})
    from deploy.remote import execute

    class ExpiredClock(datetime):
        @staticmethod
        def now(tz: Any) -> datetime:
            return datetime.now(tz) + timedelta(hours=2)

    monkeypatch.setattr(execute, "datetime", ExpiredClock)
    with pytest.raises(RemoteUncertain):
        guarded.send("ops-01", {"run_id": "e-unit-run", "action": "lock.release"})
    assert inner.calls == 1
