import copy
import datetime as dt
import json
import socket
import ssl
import sys
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from scenarios import load
from scenarios.endpoint import verify_endpoint

NOW = dt.datetime(2026, 12, 11, 8, tzinfo=dt.UTC)


def inventory() -> dict[str, Any]:
    roles = (
        "edge-app-01",
        "edge-app-02",
        "db-primary",
        "db-replica",
        "ops-01",
        "loadgen-01",
    )
    net = str(UUID(int=100))
    nodes = {
        role: {
            "id": str(UUID(int=i)),
            "name": "campus-meals-" + role,
            "network_id": net,
            "private_ip": f"10.23.97.{i + 10}",
            "state": "Running",
        }
        for i, role in enumerate(roles, 1)
    }
    return {
        "format": 1,
        "project_name": "campus-meals",
        "source": "cloudstack-list",
        "operator_reviewed": True,
        "network_type": "Isolated",
        "network_id": net,
        "nic_inventory_complete": True,
        "observed_utc": NOW.isoformat(),
        "cidr": "10.23.97.0/24",
        "gateway": "10.23.97.1",
        "inventory": nodes,
        "assigned_ips": [n["private_ip"] for n in nodes.values()],
    }


def checked(document: dict[str, Any] | None = None, **changes: Any) -> dict[str, Any]:
    d = inventory() if document is None else document
    args = {
        "kind": "fixed-ingress",
        "address": "10.23.97.11",
        "hostname": "campus-meals-loadgen-01",
        "instance_id": str(UUID(int=6)),
        "resolved": {"10.23.97.11"},
        "now": NOW,
    }
    return verify_endpoint(d, **(args | changes))


def test_fixed_ingress_reports_actual_node_and_preserves_input() -> None:
    d = inventory()
    before = copy.deepcopy(d)
    result = checked(d)
    assert d == before
    assert result["kind"] == "fixed-ingress"
    assert result["target_role"] == "edge-app-01"
    assert result["target_vm_id"] == str(UUID(int=1))
    assert result["tls_server_name"] == "campus-meals.test"
    assert result["vip_reservation_verified"] is False
    assert result["automatic_failover_measured"] is False
    second = checked(address="10.23.97.12", resolved={"10.23.97.12"})
    assert second["target_role"] == "edge-app-02"


@pytest.mark.parametrize(
    "changes",
    [
        {"kind": "public"},
        {"address": "8.8.8.8"},
        {"address": "127.0.0.1"},
        {"address": "169.254.1.2"},
        {"address": "10.23.97.1"},
        {"address": "10.23.97.0"},
        {"address": "10.23.97.255"},
        {"address": "10.23.98.11"},
        {"address": "::1"},
        {"resolved": set()},
        {"resolved": {"10.23.97.12"}},
        {"resolved": {"10.23.97.11", "10.23.97.12"}},
        {"hostname": "another-loadgen"},
        {"instance_id": str(UUID(int=7))},
        {"now": NOW.replace(tzinfo=None)},
        {"now": NOW + dt.timedelta(seconds=901)},
        {"now": NOW - dt.timedelta(seconds=1)},
    ],
)
def test_wrong_boundary_rejected(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        checked(**changes)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("format", True),
        ("format", 2),
        ("operator_reviewed", False),
        ("nic_inventory_complete", False),
        ("project_name", "another-project"),
        ("source", "handwritten"),
        ("network_type", "Shared"),
        ("network_id", "not-an-id"),
        ("cidr", "10.23.0.0/16"),
        ("cidr", "192.0.2.0/24"),
        ("gateway", "10.23.98.1"),
        ("gateway", "10.23.97.11"),
        ("observed_utc", "2026-12-11T08:00:00"),
        ("observed_utc", None),
        ("assigned_ips", []),
        ("assigned_ips", [None]),
        ("inventory", []),
    ],
)
def test_unverified_inventory_rejected(field: str, value: Any) -> None:
    d = inventory()
    d[field] = value
    with pytest.raises(ValueError):
        checked(d)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("id", str(UUID(int=2))),
        ("id", "wrong"),
        ("name", "another-edge"),
        ("network_id", str(UUID(int=101))),
        ("state", "Stopped"),
        ("private_ip", "10.23.97.12"),
        ("private_ip", "10.23.98.11"),
    ],
)
def test_wrong_node_identity_rejected(field: str, value: str) -> None:
    d = inventory()
    d["inventory"]["edge-app-01"][field] = value
    with pytest.raises(ValueError):
        checked(d)


def test_extra_nic_and_missing_generator_rejected() -> None:
    d = inventory()
    d["assigned_ips"].append("10.23.97.200")
    with pytest.raises(ValueError):
        checked(d)
    d = inventory()
    del d["inventory"]["loadgen-01"]
    with pytest.raises(ValueError):
        checked(d)


@pytest.mark.parametrize(
    "address", ["10.23.97.13", "10.23.97.15", "10.23.97.16", "10.23.97.200"]
)
def test_other_project_roles_are_not_ingress(address: str) -> None:
    with pytest.raises(ValueError):
        checked(address=address, resolved={address})


def test_app_three_inventory_does_not_change_fixed_target() -> None:
    d = inventory()
    d["inventory"]["app-03"] = {
        "id": str(UUID(int=7)),
        "name": "campus-meals-app-03",
        "private_ip": "10.23.97.17",
        "network_id": d["network_id"],
        "state": "Running",
    }
    d["assigned_ips"].append("10.23.97.17")
    assert checked(d)["target_vm_id"] == str(UUID(int=1))
    with pytest.raises(ValueError):
        checked(d, address="10.23.97.17", resolved={"10.23.97.17"})


def test_vip_requires_reservation_and_never_claims_failover_test() -> None:
    d = inventory()
    args = {"kind": "vip", "address": "10.23.97.200", "resolved": {"10.23.97.200"}}
    with pytest.raises(ValueError):
        checked(d, **args)
    d["vip_reservation"] = {
        "confirmed": True,
        "address": "10.23.97.200",
        "network_id": d["network_id"],
        "evidence_reference": "synthetic-reservation-only",
    }
    result = checked(d, **args)
    assert result["target_vm_id"] is None and result["vip_reservation_verified"] is True
    assert result["automatic_failover_measured"] is False
    for field, value in [
        ("confirmed", False),
        ("address", "10.23.97.201"),
        ("network_id", str(UUID(int=101))),
        ("evidence_reference", ""),
    ]:
        bad = copy.deepcopy(d)
        bad["vip_reservation"][field] = value
        with pytest.raises(ValueError):
            checked(bad, **args)


def setup_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, document: dict[str, Any]
) -> tuple[Path, list[str]]:
    evidence = tmp_path / "inventory.json"
    evidence.write_text(json.dumps(document))
    password = tmp_path / "synthetic-password"
    password.write_text("synthetic-only-secret")
    out = tmp_path / "out"
    calls: list[str] = []
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "load",
            "--rps",
            "10",
            "--minutes",
            "1",
            "--ingress-ip",
            "10.23.97.11",
            "--project-inventory",
            str(evidence),
            "--ca",
            str(tmp_path / "public-ca.crt"),
            "--password-file",
            str(password),
            "--output",
            str(out),
        ],
    )
    monkeypatch.setattr(socket, "gethostname", lambda: "campus-meals-loadgen-01")
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *a: [(0, 0, 0, "", ("10.23.97.11", 443))]
    )
    original = Path.read_text

    def read(p: Path, *args: Any, **kwargs: Any) -> str:
        if p.as_posix() == "/var/lib/cloud/data/instance-id":
            return str(UUID(int=6))
        if p == password:
            calls.append("password")
        return original(p, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    monkeypatch.setattr(
        load,
        "login",
        lambda *a: (_ for _ in ()).throw(AssertionError("unexpected login")),
    )
    return out, calls


def test_cli_rejects_stale_before_password_and_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = inventory()
    d["observed_utc"] = (dt.datetime.now(dt.UTC) - dt.timedelta(days=2)).isoformat()
    out, calls = setup_cli(tmp_path, monkeypatch, d)
    with pytest.raises(SystemExit) as error:
        load.main()
    assert error.value.code == 2 and calls == [] and not out.exists()


def test_cli_reports_fixed_entrypoint_without_changing_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = inventory()
    d["observed_utc"] = dt.datetime.now(dt.UTC).isoformat()
    out, calls = setup_cli(tmp_path, monkeypatch, d)

    def tls(*, cafile: str) -> ssl.SSLContext:
        calls.append("verified-ca")
        assert cafile.endswith("public-ca.crt")
        return ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    monkeypatch.setattr(ssl, "create_default_context", tls)
    monkeypatch.setattr(
        load,
        "login",
        lambda _t, n, _p: load.Student(n, "fixture-cookie", "fixture-csrf"),
    )
    rows = [
        {
            "id": i,
            "restaurant_name": name,
            "is_available": True,
            "price_won": 1000,
            "remaining": 1000,
        }
        for i, name in enumerate(sorted(load.CORNERS), 1)
    ]
    monkeypatch.setattr(
        load.Target, "request", lambda *a: (200, {"inventory": rows}, "")
    )
    monkeypatch.setattr(
        load, "measure", lambda *a: {"valid_offered_load": True, "synthetic_metric": 17}
    )
    load.main()
    report = json.loads((out / "summary.json").read_bytes())
    assert (
        report["synthetic_metric"] == 17
        and report["endpoint"]["kind"] == "fixed-ingress"
    )
    assert report["endpoint"]["automatic_failover_measured"] is False
    assert calls == ["verified-ca", "password"]
    assert "synthetic-only-secret" not in (out / "summary.json").read_text()
