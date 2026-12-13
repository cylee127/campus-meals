"""Offline W3 trial review and config rendering; no SSH, install or activation.

This deliberately leaves render.py/preparation.py's reserved-address contract
unchanged. ARP silence is a current observation, never a DHCP reservation.
"""

import argparse
import datetime as dt
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

EDGES = ("edge-app-01", "edge-app-02")
ROLES = (*EDGES, "db-primary", "db-replica", "ops-01")
MAX_AGE = 900
MAX_WINDOW_MINUTES = 30


def arp_result(exit_code: int, output: str, *, dad: bool) -> dict[str, Any]:
    """BusyBox arping output + status, including a positive gateway control."""
    sent = re.search(r"^Sent (\d+) probe\(s\)", output, re.M)
    received = re.search(r"^Received (\d+) (?:response|reply)\(s\)", output, re.M)
    result: dict[str, Any] = {"status": "INCONCLUSIVE", "exit_code": exit_code}
    if not sent or not received or type(exit_code) is not int:
        return result
    probes, replies = int(sent[1]), int(received[1])
    result.update(sent=probes, received=replies)
    if dad and replies > 0:
        result["status"] = "CONFLICT"
    elif probes > 0 and exit_code == 0:
        if dad and probes >= 3 and replies == 0:
            result["status"] = "NO_REPLY_OBSERVED"
        elif not dad and replies > 0:
            result["status"] = "CONTROL_RESPONDED"
    return result


def fresh(value: object, now: dt.datetime) -> bool:
    if not isinstance(value, str) or now.utcoffset() is None:
        return False
    try:
        stamp = dt.datetime.fromisoformat(value)
        return (
            stamp.utcoffset() is not None
            and 0 <= (now - stamp).total_seconds() <= MAX_AGE
        )
    except ValueError:
        return False


def configuration(vip: str, cidr: str, role: str, interface: str) -> str:
    """Render the W3 MASTER/BACKUP roles with the existing Nginx health check."""
    network = ipaddress.IPv4Network(cidr)
    address = ipaddress.IPv4Address(vip)
    if (
        role not in EDGES
        or interface == "lo"
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface)
        or network.prefixlen != 24
        or address not in network
        or address in (network.network_address, network.broadcast_address)
    ):
        raise ValueError("Invalid project edge, interface or VIP.")
    tokens = {
        "ROUTER_ID": role.replace("-", "_").upper(),
        "IFACE": interface,
        "PRIORITY": "110" if role == EDGES[0] else "100",
        "TRANSPORT": "    # W3: multicast VRRP on the isolated project network.",
        "VIP": str(address),
        "PREFIX": str(network.prefixlen),
    }
    source = Path(__file__).with_name("keepalived.conf.in").read_text()
    if source.count("    state BACKUP\n") != 1:
        raise ValueError("Unexpected template role declaration.")
    rendered = re.sub(r"@([A-Z_]+)@", lambda match: tokens[match[1]], source)
    if role == EDGES[0]:
        rendered = rendered.replace("    state BACKUP\n", "    state MASTER\n")
    return rendered


def prepare(snapshot: dict[str, Any], *, now: dt.datetime) -> dict[str, Any]:
    """Check current evidence; emit review-only configs, never approve execution."""
    blockers: list[str] = []
    configs: dict[str, str] = {}
    network_id = snapshot.get("network_id")
    if (
        type(snapshot.get("format")) is not int
        or snapshot.get("format") != 1
        or not isinstance(network_id, str)
        or not network_id
        or snapshot.get("network_type") != "Isolated"
        or snapshot.get("project_network_verified") is not True
        or snapshot.get("nic_inventory_complete") is not True
        or not fresh(snapshot.get("observed_utc"), now)
    ):
        blockers.append("project_network_or_current_inventory_unverified")
    try:
        network = ipaddress.IPv4Network(snapshot["cidr"])
        vip = ipaddress.IPv4Address(snapshot["candidate_vip"])
        inventory = snapshot["inventory"]
        if not isinstance(inventory, dict) or set(inventory) != set(ROLES):
            raise ValueError("Expected five project roles.")
        expected_ips = []
        ids = []
        for role, node in inventory.items():
            if (
                node["name"] != "campus-meals-" + role
                or not isinstance(node["id"], str)
                or not node["id"]
            ):
                raise ValueError("Invalid project identity.")
            expected_ips.append(ipaddress.IPv4Address(node["private_ip"]))
            ids.append(node["id"])
        assigned_raw = snapshot["assigned_ips"]
        if not isinstance(assigned_raw, list) or not all(
            isinstance(s, str) for s in assigned_raw
        ):
            raise ValueError("Explicit NIC addresses required.")
        assigned = [ipaddress.IPv4Address(s) for s in assigned_raw]
        gateway = ipaddress.IPv4Address(snapshot["gateway"])
        if (
            network.prefixlen != 24
            or len(set(ids)) != 5
            or len(set(expected_ips)) != 5
            or len(set(assigned)) != len(assigned)
            or set(assigned) != set(expected_ips)
            or vip in assigned
            or vip == gateway
            or any(
                a not in network
                or a in (network.network_address, network.broadcast_address)
                for a in [*assigned, vip, gateway]
            )
        ):
            raise ValueError("Address conflict or uncontrolled network inventory.")
        for role in EDGES:
            probe = snapshot.get("arp", {}).get(role, {})
            target = inventory[role]
            if (
                probe.get("role") != role
                or probe.get("vm_id") != target["id"]
                or probe.get("private_ip") != target["private_ip"]
                or probe.get("network_id") != network_id
                or probe.get("candidate_vip") != str(vip)
                or probe.get("gateway") != str(gateway)
                or probe.get("identity_verified") is not True
                or probe.get("vip_absent") is not True
                or not fresh(probe.get("observed_utc"), now)
                or not isinstance(probe.get("boot_sha256"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", probe["boot_sha256"])
            ):
                blockers.append(role + ":arp_identity_or_freshness_unverified")
                continue
            candidate, control = probe.get("candidate", {}), probe.get("control", {})
            if not (
                candidate.get("status") == "NO_REPLY_OBSERVED"
                and type(candidate.get("exit_code")) is int
                and candidate["exit_code"] == 0
                and type(candidate.get("sent")) is int
                and candidate["sent"] >= 3
                and type(candidate.get("received")) is int
                and candidate["received"] == 0
                and control.get("status") == "CONTROL_RESPONDED"
                and type(control.get("exit_code")) is int
                and control["exit_code"] == 0
                and type(control.get("received")) is int
                and control["received"] > 0
            ):
                blockers.append(role + ":arp_conflict_or_inconclusive_control")
                continue
            configs[role] = configuration(
                str(vip), str(network), role, probe["interface"]
            )
    except (AttributeError, KeyError, TypeError, ValueError):
        blockers.append("invalid_identity_address_or_interface")
    if blockers:
        configs.clear()
    return {
        "format": 1,
        "status": "BLOCKED" if blockers else "READY_FOR_TEMPORARY_REVIEW",
        "observed_utc": now.isoformat(),
        "candidate_vip": snapshot.get("candidate_vip"),
        "blockers": blockers,
        "configurations": configs,
        "reservation_verified": False,
        "persistent_activation_allowed": False,
        "execute_authorized": False,
        "server_changes": 0,
        "trial_conditions": {
            "max_minutes": MAX_WINDOW_MINUTES,
            "fresh_pre_activation_check_required": True,
            "no_vm_nic_or_ip_changes_during_trial": True,
            "concurrent_C_E_changes_prohibited": True,
            "keepalived_autostart": False,
            "withdraw_vip_at_end": True,
            "operator_must_monitor_and_stop": True,
        },
        "limits": [
            "Current NIC/ARP observations do not prove future DHCP exclusion.",
            "VRRP transport, package installation and service failover are not tested here.",
            "The trial conditions are a review checklist, not an installed expiry timer.",
        ],
    }


def baseline_configuration(improved: str) -> str:
    """Remove only the known Nginx script and reference for a bounded S1 trial."""
    script = (
        "vrrp_script check_local_ingress {\n"
        '    script "/usr/local/lib/campus-meals/check-ingress"\n'
        "    interval 2\n    timeout 2\n    fall 2\n    rise 2\n"
        "    weight 0\n    init_fail\n}\n\n"
    )
    track = "    track_script {\n        check_local_ingress\n    }\n"
    if improved.count(script) != 1 or improved.count(track) != 1:
        raise ValueError("Unexpected Nginx monitoring template; pair not generated.")
    return improved.replace(script, "").replace(track, "")


def comparison(snapshot: dict[str, Any], *, now: dt.datetime) -> dict[str, Any]:
    """Offline S1 pair. Only the local Nginx tracking differs between variants."""
    result = prepare(snapshot, now=now)
    baseline = {
        role: baseline_configuration(improved)
        for role, improved in result["configurations"].items()
    }
    return result | {
        "baseline_configurations": baseline,
        "comparison_scope": "same VIP/VRRP/roles; local Nginx tracking only",
        "baseline_is_trial_only": True,
        "fault_injection_performed": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--comparison", action="store_true")
    args = parser.parse_args()
    result = (comparison if args.comparison else prepare)(
        json.loads(args.snapshot.read_bytes()), now=dt.datetime.now(dt.timezone.utc)
    )
    with args.destination.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(
        json.dumps({k: result[k] for k in ("status", "blockers", "execute_authorized")})
    )
    if result["status"] == "BLOCKED":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
