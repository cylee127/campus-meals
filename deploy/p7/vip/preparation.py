"""Build an offline VIP review packet; never infer a reservation or execute SSH."""

import argparse
import datetime as dt
import hashlib
import json
import re
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Any

from deploy.p7.vip.render import EDGES, render

MAX_AGE_SECONDS = 900


def fresh(value: object, now: dt.datetime) -> bool:
    if not isinstance(value, str) or now.utcoffset() is None:
        return False
    try:
        observed = dt.datetime.fromisoformat(value)
        return (
            observed.utcoffset() is not None
            and 0 <= (now - observed).total_seconds() <= MAX_AGE_SECONDS
        )
    except ValueError:
        return False


def provenance(record: dict[str, Any], now: dt.datetime) -> bool:
    return (
        fresh(record.get("observed_utc"), now)
        and record.get("source_kind")
        in ("cloudstack-api", "administrator-confirmation", "project-probe")
        and isinstance(record.get("source_ref"), str)
        and bool(re.fullmatch(r"[A-Za-z0-9_.:/-]{1,200}", record["source_ref"]))
        and isinstance(record.get("source_sha256"), str)
        and bool(re.fullmatch(r"[a-f0-9]{64}", record["source_sha256"]))
    )


def prepare(
    outputs: dict[str, Any],
    allocation: dict[str, Any],
    observations: dict[str, Any],
    transport: dict[str, Any],
    *,
    now: dt.datetime,
    mode: str = "multicast",
    phase: str = "activate",
) -> dict[str, Any]:
    """Evidence completeness is checked, not its authenticity; a human reviews sources.

    Even READY_FOR_REVIEW is not execution authority. Actual installation needs a
    reviewed, identity-bound deployment and rollback packet after these gates pass.
    Missing data never becomes an empty DHCP range or a successful communication test.
    """
    if (
        mode not in ("multicast", "unicast")
        or phase not in ("install", "activate")
        or now.utcoffset() is None
    ):
        raise ValueError("Use an explicit mode and timezone-aware observation time.")
    network_id = outputs["network_id"]["value"]
    inventory = outputs["inventory"]["value"]
    vip = str(IPv4Address(outputs["candidate_vip"]["value"]))
    blockers: list[str] = []
    configs: dict[str, str] = {}
    if (
        allocation.get("network_id") != network_id
        or not provenance(allocation, now)
        or allocation.get("source_kind")
        not in ("cloudstack-api", "administrator-confirmation")
        or allocation.get("complete_network_allocation") is not True
        or allocation.get("exclusive_for_project") is not True
    ):
        blockers.append("address_allocation_evidence_missing_or_stale")
    assigned = allocation.get("assigned_ips")
    try:
        if not isinstance(assigned, list) or not assigned:
            raise ValueError("A complete assigned-address observation is required.")
        if not all(isinstance(address, str) for address in assigned):
            raise ValueError("Assigned addresses must be explicit IPv4 strings.")
        network = IPv4Network(allocation["cidr"])
        assigned_ips = {IPv4Address(address) for address in assigned}
        if any(address not in network for address in assigned_ips):
            raise ValueError("Assigned addresses must belong to the project network.")
        if len(assigned_ips) != len(assigned) or IPv4Address(vip) in assigned_ips:
            raise ValueError("Duplicate or conflicting address.")
        if (
            not {IPv4Address(row["private_ip"]) for row in inventory.values()}
            <= assigned_ips
        ):
            raise ValueError("Observed inventory is absent from allocation evidence.")
    except (ValueError, TypeError, KeyError):
        blockers.append("assigned_address_inventory_incomplete_or_conflicting")
    address_evidence = not blockers
    if phase == "activate" and (
        transport.get("network_id") != network_id
        or transport.get("mode") != mode
        or not provenance(transport, now)
        or transport.get("source_kind") != "project-probe"
        or transport.get("bidirectional") is not True
        or transport.get("protocol") != 112
        or transport.get("vrid") != 51
        or transport.get("vrid_conflict_absent") is not True
        or transport.get("peer_ips")
        != [inventory[role]["private_ip"] for role in EDGES]
    ):
        blockers.append("vrrp_communication_not_verified")
    if (
        phase == "activate"
        and mode == "unicast"
        and (
            transport.get("multicast_unavailable") is not True
            or not isinstance(transport.get("multicast_failure_sha256"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", transport["multicast_failure_sha256"])
        )
    ):
        blockers.append("unicast_requires_observed_multicast_failure")
    for role in EDGES:
        node = observations.get(role, {})
        expected = inventory[role]
        if (
            node.get("role") != role
            or node.get("vm_id") != expected["id"]
            or node.get("private_ip") != expected["private_ip"]
            or node.get("network_id") != network_id
            or node.get("identity_verified") is not True
            or not fresh(node.get("observed_utc"), now)
            or node.get("candidate_vip") != vip
        ):
            blockers.append(role + ":identity_or_freshness_not_verified")
            continue
        if node.get("vip_present") is not False:
            blockers.append(role + ":unexpected_vip_owner")
        if (
            phase == "activate"
            and node.get("keepalived_package", {}).get("installed") is not True
        ):
            blockers.append(role + ":keepalived_installation_required")
        unit = node.get("keepalived_unit", {})
        if unit.get("ActiveState") != "inactive":
            blockers.append(role + ":unexpected_keepalived_state")
        if phase == "activate" and node.get("local_ingress") != {
            "status": 200,
            "expected_body": True,
        }:
            blockers.append(role + ":local_nginx_health_not_ready")
        checker = node.get("checker", {})
        if phase == "activate" and not (
            checker.get("matches_reviewed_source") is True
            and checker.get("root_owned_and_not_writable") is True
            and checker.get("unprivileged_exit") == 0
            and type(checker.get("unprivileged_exit")) is int
        ):
            blockers.append(role + ":checker_not_verified_as_service_user")
        if address_evidence:
            try:
                configs[role] = render(
                    outputs, allocation, role, node["interface"], mode=mode
                )
            except (ValueError, TypeError, KeyError):
                blockers.append(role + ":configuration_or_address_range_rejected")
    status = "BLOCKED" if blockers else "READY_FOR_REVIEW"
    return {
        "format": 1,
        "status": status,
        "mode": mode,
        "phase": phase,
        "observed_utc": now.isoformat(),
        "candidate_vip": vip,
        "blockers": blockers,
        "configuration_sha256": {
            role: hashlib.sha256(text.encode()).hexdigest()
            for role, text in configs.items()
        },
        "configurations": configs,
        "live_verified": False,
        "execute_authorized": False,
        "remote_mutations": 0,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("outputs", "allocation", "observations", "transport", "destination"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--mode", choices=("multicast", "unicast"), default="multicast")
    parser.add_argument("--phase", choices=("install", "activate"), default="activate")
    args = parser.parse_args()
    result = prepare(
        *(
            json.loads(getattr(args, name).read_bytes())
            for name in ("outputs", "allocation", "observations", "transport")
        ),
        now=dt.datetime.now(dt.timezone.utc),
        mode=args.mode,
        phase=args.phase,
    )
    with args.destination.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(
        json.dumps(
            {key: result[key] for key in ("status", "blockers", "execute_authorized")}
        )
    )
    if result["status"] == "BLOCKED":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
