"""Bind a measured endpoint to a recent, operator-reviewed project inventory.

The inventory is evidence supplied by the operator, not a CloudStack signature.
It contains public identity metadata only; no API credentials are accepted here.
"""

import datetime as dt
import ipaddress
import uuid
from typing import Any

CORE = {"edge-app-01", "edge-app-02", "db-primary", "db-replica", "ops-01"}
PRIVATE = tuple(
    ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def identifier(value: object) -> str:
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError("A canonical CloudStack identity is required.")
    return value


def verify_endpoint(
    document: dict[str, Any],
    *,
    kind: str,
    address: str,
    hostname: str,
    instance_id: str,
    resolved: set[str],
    now: dt.datetime,
) -> dict[str, Any]:
    """Validate before credentials are read or any workload request is sent."""
    try:
        if (
            type(document.get("format")) is not int
            or document["format"] != 1
            or document.get("project_name") != "campus-meals"
            or document.get("source") != "cloudstack-list"
            or document.get("operator_reviewed") is not True
            or document.get("network_type") != "Isolated"
            or document.get("nic_inventory_complete") is not True
            or kind not in {"vip", "fixed-ingress"}
            or hostname.split(".")[0] not in {"campus-meals-loadgen-01", "loadgen-01"}
            or now.utcoffset() is None
        ):
            raise ValueError("Unreviewed measurement boundary.")
        network_id = identifier(document["network_id"])
        stamp = dt.datetime.fromisoformat(document["observed_utc"])
        if stamp.utcoffset() is None or not 0 <= (now - stamp).total_seconds() <= 900:
            raise ValueError(
                "Refresh the project inventory within 15 minutes of start."
            )
        network = ipaddress.IPv4Network(document["cidr"])
        if network.prefixlen != 24 or not any(network.subnet_of(n) for n in PRIVATE):
            raise ValueError("Expected the private /24 project network.")
        nodes = document["inventory"]
        required = CORE | {"loadgen-01"}
        if not isinstance(nodes, dict) or not required <= nodes.keys() <= required | {
            "app-03"
        }:
            raise ValueError("Expected the complete project and generator inventory.")
        ids, ips = set(), set()
        for role, node in nodes.items():
            node_id = identifier(node["id"])
            ip = ipaddress.IPv4Address(node["private_ip"])
            if (
                node["name"] != "campus-meals-" + role
                or node.get("network_id") != network_id
                or node.get("state") != "Running"
                or node_id in ids
                or str(ip) in ips
                or ip not in network
                or ip in {network.network_address, network.broadcast_address}
            ):
                raise ValueError("Invalid or duplicate project node.")
            ids.add(node_id)
            ips.add(str(ip))
        assigned = document["assigned_ips"]
        if (
            not isinstance(assigned, list)
            or not all(isinstance(ip, str) for ip in assigned)
            or len(assigned) != len(ips)
            or set(assigned) != ips
            or instance_id != nodes["loadgen-01"]["id"]
        ):
            raise ValueError("Generator or complete NIC inventory mismatch.")
        ip = ipaddress.IPv4Address(address)
        gateway = ipaddress.IPv4Address(document["gateway"])
        if (
            gateway not in network
            or gateway in {network.network_address, network.broadcast_address}
            or str(gateway) in ips
            or ip not in network
            or ip in {gateway, network.network_address, network.broadcast_address}
            or resolved != {str(ip)}
        ):
            raise ValueError("Endpoint or service DNS does not match the project.")
        matches = [
            role for role, node in nodes.items() if node["private_ip"] == str(ip)
        ]
        if kind == "fixed-ingress":
            if len(matches) != 1 or matches[0] not in {"edge-app-01", "edge-app-02"}:
                raise ValueError("Fixed ingress must be an inventoried project edge.")
            role = matches[0]
            target_id: str | None = nodes[role]["id"]
        else:
            reservation = document["vip_reservation"]
            if (
                matches
                or reservation.get("confirmed") is not True
                or reservation.get("network_id") != network_id
                or reservation.get("address") != str(ip)
                or not isinstance(reservation.get("evidence_reference"), str)
                or not reservation["evidence_reference"].strip()
            ):
                raise ValueError("Long measured runs require verified VIP reservation.")
            role, target_id = "floating-vip", None
        return {
            "kind": kind,
            "application_count": 3 if "app-03" in nodes else 2,
            "address": str(ip),
            "tls_server_name": "campus-meals.test",
            "target_role": role,
            "target_vm_id": target_id,
            "generator_vm_id": instance_id,
            "network_id": network_id,
            "inventory_observed_utc": stamp.isoformat(),
            "verified_utc": now.isoformat(),
            "inventory_source": "operator-reviewed CloudStack list metadata",
            "vip_reservation_verified": kind == "vip",
            "automatic_failover_measured": False,
        }
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise ValueError(
            "Project endpoint verification failed; refresh reviewed metadata."
        ) from error
