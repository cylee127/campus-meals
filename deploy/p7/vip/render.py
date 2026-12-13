"""Render one offline config from Terraform outputs and verified DHCP ranges."""

import argparse
import json
import re
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Any

EDGES = ("edge-app-01", "edge-app-02")


def render(
    outputs: dict[str, Any],
    allocation: dict[str, Any],
    role: str,
    interface: str,
    *,
    mode: str = "multicast",
) -> str:
    if (
        role not in EDGES
        or interface == "lo"
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface)
    ):
        raise ValueError("Expected a project edge role and a Linux interface name.")
    if mode not in ("multicast", "unicast"):
        raise ValueError("Choose the reviewed multicast or unicast mode.")
    network_id = outputs["network_id"]["value"]
    if not network_id or allocation.get("network_id") != network_id:
        raise ValueError("DHCP evidence must identify the same project network.")
    network = IPv4Network(allocation["cidr"])
    vip = IPv4Address(outputs["candidate_vip"]["value"])
    if network.prefixlen != 24 or vip != network.network_address + 200:
        raise ValueError("Unexpected network or VIP candidate.")
    ranges = allocation.get("dhcp_ranges")
    if not isinstance(ranges, list) or not ranges:
        raise ValueError("The network's effective DHCP allocation ranges are required.")
    intervals: list[tuple[IPv4Address, IPv4Address]] = []
    for entry in ranges:
        start, end = IPv4Address(entry["start"]), IPv4Address(entry["end"])
        if (
            start not in network
            or end not in network
            or not network.network_address < start <= end < network.broadcast_address
        ):
            raise ValueError("Invalid DHCP allocation range.")
        if any(
            start <= old_end and old_start <= end for old_start, old_end in intervals
        ):
            raise ValueError("Effective DHCP ranges must not overlap.")
        intervals.append((start, end))
        if start <= vip <= end:
            raise ValueError("DHCP may allocate the proposed VIP.")
    inventory = outputs["inventory"]["value"]
    addresses = [IPv4Address(node["private_ip"]) for node in inventory.values()]
    if (
        len(set(addresses)) != len(addresses)
        or vip in addresses
        or any(
            addr not in network
            or addr in (network.network_address, network.broadcast_address)
            for addr in addresses
        )
    ):
        raise ValueError("Inventory already contains a conflicting address.")
    edge_hosts = {}
    for edge in EDGES:
        entry = inventory[edge]
        addr = IPv4Address(entry["private_ip"])
        if entry["name"] != f"campus-meals-{edge}" or addr not in network:
            raise ValueError("Invalid edge identity or address.")
        edge_hosts[edge] = addr
    peer = EDGES[1] if role == EDGES[0] else EDGES[0]
    tokens = {
        "ROUTER_ID": role.replace("-", "_").upper(),
        "IFACE": interface,
        "PRIORITY": "110" if role == EDGES[0] else "100",
        "TRANSPORT": (
            f"    unicast_src_ip {edge_hosts[role]}\n"
            "    check_unicast_src\n"
            "    unicast_peer {\n"
            f"        {edge_hosts[peer]}\n"
            "    }"
            if mode == "unicast"
            else "    # W3 default: IPv4 VRRP multicast on the isolated project network."
        ),
        "VIP": str(vip),
        "PREFIX": str(network.prefixlen),
    }
    template = Path(__file__).with_name("keepalived.conf.in").read_text()
    return re.sub(r"@([A-Z_]+)@", lambda match: tokens[match[1]], template)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("outputs", type=Path)
    parser.add_argument("allocation", type=Path)
    parser.add_argument("role", choices=EDGES)
    parser.add_argument("interface")
    parser.add_argument("output", type=Path)
    parser.add_argument("--mode", choices=("multicast", "unicast"), default="multicast")
    args = parser.parse_args()
    config = render(
        json.loads(args.outputs.read_bytes()),
        json.loads(args.allocation.read_bytes()),
        args.role,
        args.interface,
        mode=args.mode,
    )
    with args.output.open("x", encoding="ascii", newline="\n") as handle:
        handle.write(config)


if __name__ == "__main__":
    main()
