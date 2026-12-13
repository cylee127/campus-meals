"""Missing live facts never become VIP authorization; no cloud or host changes."""

import copy
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from deploy.p7.vip.ingress_patch import LOCAL_NEW, LOCAL_OLD, PUBLIC_DENIAL, candidate
from deploy.p7.vip.preparation import prepare
from deploy.p7.vip.render import EDGES, render

NOW = dt.datetime(2026, 12, 11, 2, 30, tzinfo=dt.timezone.utc)


def inputs() -> tuple[dict[str, Any], ...]:
    inventory = {
        role: {
            "id": "vm-" + role,
            "name": "campus-meals-" + role,
            "private_ip": "192.0.2." + str(index),
        }
        for index, role in enumerate((*EDGES, "db-primary", "db-replica", "ops-01"), 11)
    }
    outputs = {
        "network_id": {"value": "fixture-network"},
        "candidate_vip": {"value": "192.0.2.200"},
        "inventory": {"value": inventory},
    }
    proof = {
        "network_id": "fixture-network",
        "observed_utc": NOW.isoformat(),
        "source_ref": "fixture-only",
        "source_sha256": "a" * 64,
    }
    allocation = proof | {
        "source_kind": "cloudstack-api",
        "cidr": "192.0.2.0/24",
        "dhcp_ranges": [{"start": "192.0.2.2", "end": "192.0.2.180"}],
        "complete_network_allocation": True,
        "exclusive_for_project": True,
        "assigned_ips": [row["private_ip"] for row in inventory.values()],
    }
    observations = {
        role: proof
        | {
            "role": role,
            "vm_id": inventory[role]["id"],
            "private_ip": inventory[role]["private_ip"],
            "identity_verified": True,
            "candidate_vip": "192.0.2.200",
            "interface": "eth0",
            "vip_present": False,
            "keepalived_package": {"installed": True},
            "keepalived_unit": {"ActiveState": "inactive"},
            "local_ingress": {"status": 200, "expected_body": True},
            "checker": {
                "matches_reviewed_source": True,
                "root_owned_and_not_writable": True,
                "unprivileged_exit": 0,
            },
        }
        for role in EDGES
    }
    transport = proof | {
        "source_kind": "project-probe",
        "mode": "multicast",
        "bidirectional": True,
        "protocol": 112,
        "vrid": 51,
        "vrid_conflict_absent": True,
        "peer_ips": [inventory[r]["private_ip"] for r in EDGES],
    }
    return outputs, allocation, observations, transport


def test_default_multicast_and_explicit_unicast() -> None:
    outputs, allocation, _, _ = inputs()
    for index, role in enumerate(EDGES):
        default = render(outputs, allocation, role, "eth0")
        assert "unicast_" not in default and "state BACKUP" in default
        assert f"priority {(110, 100)[index]}" in default
        alternative = render(outputs, allocation, role, "eth0", mode="unicast")
        assert f"unicast_src_ip 192.0.2.{11 + index}" in alternative
        assert f"unicast_peer {{\n        192.0.2.{12 - index}" in alternative


def test_review_packet_is_not_execution_authority() -> None:
    packet = prepare(*inputs(), now=NOW)
    assert packet["status"] == "READY_FOR_REVIEW"
    assert len(packet["configurations"]) == 2
    assert not packet["execute_authorized"] and not packet["live_verified"]
    assert packet["remote_mutations"] == 0


@pytest.mark.parametrize(
    "field,value",
    [
        ("complete_network_allocation", False),
        ("complete_network_allocation", "true"),
        ("exclusive_for_project", False),
        ("source_kind", "ping"),
        ("source_ref", ""),
        ("source_sha256", "unknown"),
        ("network_id", "other"),
        ("observed_utc", "not-a-date"),
        ("observed_utc", "2026-12-11T02:30:00"),
        ("observed_utc", (NOW - dt.timedelta(seconds=901)).isoformat()),
        ("observed_utc", (NOW + dt.timedelta(seconds=1)).isoformat()),
    ],
)
def test_missing_stale_or_unreviewed_address_source_blocks(
    field: str, value: Any
) -> None:
    outputs, allocation, observations, transport = inputs()
    allocation[field] = value
    packet = prepare(outputs, allocation, observations, transport, now=NOW)
    assert packet["status"] == "BLOCKED" and not packet["configurations"]


@pytest.mark.parametrize(
    "assigned", [[], None, ["192.0.2.200"], ["192.0.2.11"], ["not-an-ip"], [False]]
)
def test_complete_current_assignment_list_is_required(assigned: Any) -> None:
    outputs, allocation, observations, transport = inputs()
    allocation["assigned_ips"] = assigned
    packet = prepare(outputs, allocation, observations, transport, now=NOW)
    assert packet["status"] == "BLOCKED" and not packet["configurations"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("bidirectional", False),
        ("protocol", "udp-112"),
        ("vrid_conflict_absent", False),
        ("vrid", 52),
        ("source_kind", "administrator-confirmation"),
        ("peer_ips", ["192.0.2.13", "192.0.2.14"]),
        ("mode", "unicast"),
        ("observed_utc", (NOW - dt.timedelta(hours=1)).isoformat()),
    ],
)
def test_transport_observation_cannot_be_inferred(field: str, value: Any) -> None:
    outputs, allocation, observations, transport = inputs()
    transport[field] = value
    packet = prepare(outputs, allocation, observations, transport, now=NOW)
    assert "vrrp_communication_not_verified" in packet["blockers"]


def test_unicast_requires_separate_multicast_failure_evidence() -> None:
    outputs, allocation, observations, transport = inputs()
    transport["mode"] = "unicast"
    denied = prepare(
        outputs, allocation, observations, transport, now=NOW, mode="unicast"
    )
    assert denied["status"] == "BLOCKED"
    transport.update(multicast_unavailable=True, multicast_failure_sha256="b" * 64)
    reviewed = prepare(
        outputs, allocation, observations, transport, now=NOW, mode="unicast"
    )
    assert (
        reviewed["status"] == "READY_FOR_REVIEW" and not reviewed["execute_authorized"]
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("vm_id", "different-vm"),
        ("private_ip", "192.0.2.13"),
        ("identity_verified", False),
        ("observed_utc", (NOW - dt.timedelta(hours=1)).isoformat()),
        ("vip_present", True),
        ("keepalived_package", {"installed": False}),
        ("keepalived_unit", {"ActiveState": "active"}),
        ("local_ingress", {"status": 404, "expected_body": False}),
        ("checker", {}),
        ("interface", "lo"),
        ("interface", "eth0\npriority 200"),
    ],
)
def test_each_node_prerequisite_is_required(field: str, value: Any) -> None:
    outputs, allocation, observations, transport = inputs()
    observations[EDGES[1]][field] = value
    assert (
        prepare(outputs, allocation, observations, transport, now=NOW)["status"]
        == "BLOCKED"
    )


@pytest.mark.parametrize(
    "ranges",
    [
        [],
        [{"start": "192.0.2.199", "end": "192.0.2.201"}],
        [{"start": "192.0.2.0", "end": "192.0.2.20"}],
        [{"start": "192.0.2.20", "end": "192.0.2.10"}],
        [
            {"start": "192.0.2.10", "end": "192.0.2.30"},
            {"start": "192.0.2.25", "end": "192.0.2.40"},
        ],
    ],
)
def test_no_address_evidence_can_override_invalid_effective_ranges(ranges: Any) -> None:
    outputs, allocation, observations, transport = inputs()
    allocation["dhcp_ranges"] = ranges
    assert (
        prepare(outputs, allocation, observations, transport, now=NOW)["status"]
        == "BLOCKED"
    )
    with pytest.raises(ValueError):
        render(outputs, allocation, EDGES[0], "eth0")


def test_inputs_are_not_modified() -> None:
    data = inputs()
    before = copy.deepcopy(data)
    prepare(*data, now=NOW)
    assert data == before


def test_cli_blocks_without_creating_authorized_packet_or_overwriting(
    tmp_path: Path,
) -> None:
    paths = []
    for index, data in enumerate(inputs()):
        if index in (1, 3):
            data["observed_utc"] = "2000-01-01T00:00:00+00:00"
        path = tmp_path / f"{index}.json"
        path.write_text(json.dumps(data))
        paths.append(str(path))
    output = tmp_path / "packet.json"
    command = [sys.executable, "-m", "deploy.p7.vip.preparation", *paths, str(output)]
    result = subprocess.run(command, capture_output=True, text=True)
    # The fixture date is intentionally stale relative to execution time.
    assert result.returncode == 2
    payload = json.loads(output.read_text())
    assert not payload["execute_authorized"]
    before = output.read_bytes()
    assert subprocess.run(command, capture_output=True).returncode != 0
    assert output.read_bytes() == before


def test_ingress_upgrade_preserves_every_unrelated_byte_and_is_idempotent() -> None:
    original = Path("deploy/p5/nginx.conf.in").read_text()
    legacy = original.replace(LOCAL_NEW, LOCAL_OLD).replace(PUBLIC_DENIAL, "")
    fixed = candidate(legacy)
    assert LOCAL_NEW in fixed and PUBLIC_DENIAL in fixed
    assert fixed.replace(LOCAL_NEW, LOCAL_OLD).replace(PUBLIC_DENIAL, "") == legacy
    assert candidate(fixed) == fixed and candidate(original) == original


@pytest.mark.parametrize(
    "change",
    [
        "second-loopback",
        "public-loopback",
        "missing-tls",
        "partial-health",
        "health-in-other-server",
    ],
)
def test_ingress_upgrade_refuses_unfamiliar_layouts(change: str) -> None:
    original = (
        Path("deploy/p5/nginx.conf.in")
        .read_text()
        .replace(LOCAL_NEW, LOCAL_OLD)
        .replace(PUBLIC_DENIAL, "")
    )
    if change == "second-loopback":
        original += LOCAL_OLD
    elif change == "public-loopback":
        original = original.replace("listen 127.0.0.1:18081", "listen 0.0.0.0:18081")
    elif change == "missing-tls":
        original = original.replace(
            "server_name campus-meals.test", "server_name wrong.test"
        )
    elif change == "partial-health":
        original += "\n# /ingress-healthz"
    else:
        original += "\nserver {\n" + PUBLIC_DENIAL + "}\n"
    with pytest.raises(ValueError):
        candidate(original)
