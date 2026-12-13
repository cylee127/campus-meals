"""W3 offline review never converts an ARP observation into a reservation."""

import copy
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from deploy.p7.vip.render import render
from deploy.p7.vip.w3 import (
    EDGES,
    ROLES,
    arp_result,
    baseline_configuration,
    comparison,
    configuration,
    prepare,
)

NOW = dt.datetime(2026, 12, 11, 6, 30, tzinfo=dt.timezone.utc)


def test_comparison_changes_only_monitoring_and_never_approves_execution() -> None:
    data = snapshot()
    original = copy.deepcopy(data)
    result = comparison(data, now=NOW)
    assert data == original and result["execute_authorized"] is False
    assert result["baseline_is_trial_only"] and not result["fault_injection_performed"]
    for role in EDGES:
        improved = result["configurations"][role]
        basic = result["baseline_configurations"][role]
        assert "track_script" in improved and "track_script" not in basic
        assert "vrrp_script" not in basic and "check-ingress" not in basic
        assert improved.split("vrrp_instance")[1].split("    track_script")[0] in basic
        assert "virtual_router_id 51" in basic


def test_comparison_does_not_bypass_expired_observations() -> None:
    result = comparison(snapshot(), now=NOW + dt.timedelta(seconds=901))
    assert result["status"] == "BLOCKED"
    assert result["configurations"] == result["baseline_configurations"] == {}


@pytest.mark.parametrize("change", ["missing", "extra", "different"])
def test_baseline_rejects_unexpected_template(change: str) -> None:
    source = configuration("192.0.2.200", "192.0.2.0/24", EDGES[0], "eth0")
    if change == "missing":
        source = source.replace("    track_script {", "    unrelated {")
    elif change == "extra":
        source += "    track_script {\n        check_local_ingress\n    }\n"
    else:
        source = source.replace("    interval 2", "    interval 3")
    with pytest.raises(ValueError):
        baseline_configuration(source)


def snapshot() -> dict[str, Any]:
    inventory = {
        role: {
            "id": "fixture-" + role,
            "name": "campus-meals-" + role,
            "private_ip": f"192.0.2.{index}",
        }
        for index, role in enumerate(ROLES, 11)
    }
    return {
        "format": 1,
        "observed_utc": NOW.isoformat(),
        "network_id": "fixture-net",
        "network_type": "Isolated",
        "cidr": "192.0.2.0/24",
        "gateway": "192.0.2.1",
        "project_network_verified": True,
        "nic_inventory_complete": True,
        "candidate_vip": "192.0.2.200",
        "inventory": inventory,
        "assigned_ips": [n["private_ip"] for n in inventory.values()],
        "arp": {
            role: {
                "role": role,
                "vm_id": inventory[role]["id"],
                "private_ip": inventory[role]["private_ip"],
                "network_id": "fixture-net",
                "candidate_vip": "192.0.2.200",
                "gateway": "192.0.2.1",
                "identity_verified": True,
                "vip_absent": True,
                "interface": "eth0",
                "observed_utc": NOW.isoformat(),
                "boot_sha256": "a" * 64,
                "candidate": {
                    "status": "NO_REPLY_OBSERVED",
                    "exit_code": 0,
                    "sent": 3,
                    "received": 0,
                },
                "control": {
                    "status": "CONTROL_RESPONDED",
                    "exit_code": 0,
                    "sent": 1,
                    "received": 1,
                },
            }
            for role in EDGES
        },
    }


def test_review_preserves_input_and_never_authorizes_execution_or_claims_reservation() -> (
    None
):
    data = snapshot()
    original = copy.deepcopy(data)
    result = prepare(data, now=NOW)
    assert data == original and result["status"] == "READY_FOR_TEMPORARY_REVIEW"
    assert (
        not result["reservation_verified"]
        and not result["persistent_activation_allowed"]
    )
    assert not result["execute_authorized"] and result["server_changes"] == 0
    assert result["trial_conditions"]["max_minutes"] == 30
    assert result["trial_conditions"]["withdraw_vip_at_end"]
    assert result["trial_conditions"]["keepalived_autostart"] is False
    assert result["trial_conditions"]["fresh_pre_activation_check_required"]
    for role, state in zip(EDGES, ("MASTER", "BACKUP"), strict=True):
        text = result["configurations"][role]
        assert "state " + state in text and "track_script" in text
        assert "check-ingress" in text and "unicast_" not in text


@pytest.mark.parametrize(
    "field,value",
    [
        ("format", True),
        ("network_id", ""),
        ("network_type", "Shared"),
        ("project_network_verified", False),
        ("nic_inventory_complete", "true"),
        ("observed_utc", (NOW - dt.timedelta(seconds=901)).isoformat()),
        ("observed_utc", (NOW + dt.timedelta(seconds=1)).isoformat()),
        ("observed_utc", "2026-12-11T06:30:00"),
        ("cidr", "192.0.2.0/25"),
        ("candidate_vip", "192.0.2.11"),
        ("candidate_vip", "192.0.2.1"),
        ("candidate_vip", "192.0.2.0"),
        ("candidate_vip", "192.0.2.255"),
        ("candidate_vip", "198.51.100.200"),
        ("candidate_vip", "::1"),
        ("assigned_ips", []),
        ("assigned_ips", None),
        ("inventory", {}),
        ("arp", None),
        ("gateway", "invalid"),
    ],
)
def test_incomplete_conflicting_or_stale_network_blocks(field: str, value: Any) -> None:
    data = snapshot()
    data[field] = value
    result = prepare(data, now=NOW)
    assert result["status"] == "BLOCKED" and not result["configurations"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("vm_id", "another"),
        ("private_ip", "192.0.2.90"),
        ("network_id", "another"),
        ("candidate_vip", "192.0.2.100"),
        ("gateway", "192.0.2.2"),
        ("identity_verified", False),
        ("vip_absent", False),
        ("interface", "lo"),
        ("interface", "eth0; reboot"),
        ("boot_sha256", "unknown"),
        ("observed_utc", (NOW - dt.timedelta(seconds=901)).isoformat()),
        (
            "candidate",
            {"status": "NO_REPLY_OBSERVED", "exit_code": 0, "sent": 0, "received": 0},
        ),
        (
            "candidate",
            {"status": "NO_REPLY_OBSERVED", "exit_code": 0, "sent": 3, "received": 1},
        ),
        (
            "candidate",
            {
                "status": "NO_REPLY_OBSERVED",
                "exit_code": False,
                "sent": 3,
                "received": 0,
            },
        ),
        (
            "control",
            {"status": "CONTROL_RESPONDED", "exit_code": 0, "sent": 1, "received": 0},
        ),
        (
            "control",
            {"status": "CONTROL_RESPONDED", "exit_code": 1, "sent": 1, "received": 1},
        ),
    ],
)
def test_each_edge_needs_identity_and_conclusive_arp(field: str, value: Any) -> None:
    data = snapshot()
    data["arp"][EDGES[1]][field] = value
    result = prepare(data, now=NOW)
    assert result["status"] == "BLOCKED" and not result["configurations"]


def test_extra_or_duplicate_assignment_blocks_controlled_five_vm_trial() -> None:
    for extra in ("192.0.2.11", "192.0.2.99", "192.0.2.200"):
        data = snapshot()
        data["assigned_ips"].append(extra)
        assert prepare(data, now=NOW)["status"] == "BLOCKED"


def test_missing_node_and_duplicate_vm_identity_block() -> None:
    data = snapshot()
    del data["arp"][EDGES[0]]
    assert prepare(data, now=NOW)["status"] == "BLOCKED"
    data = snapshot()
    data["inventory"][EDGES[1]]["id"] = data["inventory"][EDGES[0]]["id"]
    assert prepare(data, now=NOW)["status"] == "BLOCKED"


@pytest.mark.parametrize(
    "code,sent,replies,dad,status",
    [
        (0, 3, 0, True, "NO_REPLY_OBSERVED"),
        (1, 1, 1, True, "CONFLICT"),
        (0, 3, 1, True, "CONFLICT"),
        (0, 0, 0, True, "INCONCLUSIVE"),
        (2, 3, 0, True, "INCONCLUSIVE"),
        (0, 1, 0, True, "INCONCLUSIVE"),
        (0, 1, 1, False, "CONTROL_RESPONDED"),
        (1, 1, 0, False, "INCONCLUSIVE"),
        (0, 1, 0, False, "INCONCLUSIVE"),
    ],
)
def test_actual_busybox_response_format_and_status(
    code: int, sent: int, replies: int, dad: bool, status: str
) -> None:
    output = f"ARPING fixture\nSent {sent} probe(s) (0 broadcast(s))\nReceived {replies} response(s) (0 request(s), 0 broadcast(s))\n"
    assert arp_result(code, output, dad=dad)["status"] == status


@pytest.mark.parametrize(
    "output",
    ["", "arping: permission denied", "Usage: arping", "Received 0 response(s)"],
)
def test_absent_or_error_output_is_not_address_clearance(output: str) -> None:
    assert arp_result(0, output, dad=True)["status"] == "INCONCLUSIVE"


def test_original_reserved_address_renderer_still_rejects_missing_dhcp() -> None:
    data = snapshot()
    outputs = {
        "network_id": {"value": data["network_id"]},
        "candidate_vip": {"value": data["candidate_vip"]},
        "inventory": {"value": data["inventory"]},
    }
    with pytest.raises(ValueError, match="DHCP"):
        render(
            outputs,
            {"network_id": data["network_id"], "cidr": data["cidr"]},
            EDGES[0],
            "eth0",
        )


def test_cli_only_writes_local_review_and_never_overwrites(tmp_path: Path) -> None:
    data = snapshot()
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    data["observed_utc"] = now
    for probe in data["arp"].values():
        probe["observed_utc"] = now
    source = tmp_path / "snapshot.json"
    destination = tmp_path / "review.json"
    source.write_text(json.dumps(data))
    args = [sys.executable, "-m", "deploy.p7.vip.w3", str(source), str(destination)]
    result = subprocess.run(args, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0 and "READY_FOR_TEMPORARY_REVIEW" in result.stdout
    before = destination.read_bytes()
    result = subprocess.run(args, capture_output=True, text=True, timeout=10)
    assert result.returncode != 0 and destination.read_bytes() == before


def test_configuration_rejects_non_edge_and_shell_interface() -> None:
    for role, interface in (("ops-01", "eth0"), (EDGES[0], "eth0\nreboot")):
        with pytest.raises(ValueError):
            configuration("192.0.2.200", "192.0.2.0/24", role, interface)
