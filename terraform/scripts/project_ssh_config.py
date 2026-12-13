"""Render the project jump-host config from verified Terraform and NAT outputs."""

import argparse
import ipaddress
import json
import os
import sys
from pathlib import Path
from typing import Any


def render(
    outputs: dict[str, Any],
    nat: dict[str, Any],
    config: Path,
    identity: Path,
    ops_hosts: Path,
    enroll: bool,
) -> str:
    base = {"ops-01", "edge-app-01", "edge-app-02", "db-primary", "db-replica"}
    nodes = outputs["inventory"]["value"]
    roles = set(nodes)
    if not base <= roles <= base | {"app-03", "loadgen-01", "restore-db"}:
        raise ValueError("Unexpected project role set.")
    if (
        {"loadgen-01", "restore-db"} <= roles
        or outputs["network_id"]["value"] != nat["network_id"]
        or nat.get("owner_zone_network_matched") is not True
        or nat.get("state") != "Allocated"
        or nat.get("static_nat") is not False
    ):
        raise ValueError("Verify the current isolated network and its Source NAT.")
    private = [ipaddress.IPv4Address(v["private_ip"]) for v in nodes.values()]
    if not all(v.is_private for v in private) or len(set(private)) != len(nodes):
        raise ValueError("Private project addresses must be distinct.")
    if (
        not identity.is_file()
        or not ops_hosts.is_file()
        or not ops_hosts.stat().st_size
    ):
        raise ValueError(
            "Supply the project SSH identity and verified ops known_hosts."
        )

    def quoted(path: Path) -> str:
        value = path.resolve().as_posix()
        if any(c in value for c in ('"', "\n", "\r", "%", "$", "`")):
            raise ValueError("Unsafe SSH configuration file path.")
        return '"' + value + '"'

    cfg = [
        "Host *",
        "  User mealsops",
        "  IdentityFile " + quoted(identity),
        "  BatchMode yes",
        "  IdentitiesOnly yes",
        "  ForwardAgent no",
        "  PasswordAuthentication no",
        "  KbdInteractiveAuthentication no",
        "  ConnectTimeout 9",
        "  HostKeyAlgorithms ssh-ed25519",
        "Host ops-01",
        "  HostName " + str(ipaddress.IPv4Address(nat["ipaddress"])),
        "  Port 2201",
        "  StrictHostKeyChecking yes",
        "  UserKnownHostsFile " + quoted(ops_hosts),
    ]
    guests = config.with_name("p3-p10-guest.known_hosts")
    for role, node in sorted(nodes.items()):
        if node["name"] != "campus-meals-" + role:
            raise ValueError("Only verified campus-meals guests are supported.")
        if role != "ops-01":
            cfg.extend(
                [
                    "Host " + role,
                    "  HostName " + str(ipaddress.IPv4Address(node["private_ip"])),
                    "  Port 22",
                    "  StrictHostKeyChecking " + ("accept-new" if enroll else "yes"),
                    "  UserKnownHostsFile " + quoted(guests),
                    "  ProxyCommand ssh -F " + quoted(config) + " -W %h:%p ops-01",
                ]
            )
    return "\n".join(cfg) + "\n"


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--nat", type=Path, required=True)
    cli.add_argument("--identity", type=Path, required=True)
    cli.add_argument("--ops-known-hosts", type=Path, required=True)
    cli.add_argument("--config", type=Path, required=True)
    cli.add_argument("--enroll-new-guests", action="store_true")
    args = cli.parse_args()
    contents = render(
        json.load(sys.stdin),
        json.loads(args.nat.read_text(encoding="utf-8-sig")),
        args.config,
        args.identity.expanduser(),
        args.ops_known_hosts,
        args.enroll_new_guests,
    )
    args.config.parent.mkdir(exist_ok=True, parents=True)
    with args.config.open("w", encoding="utf-8", newline="\n") as file:
        os.chmod(args.config, 0o600)
        file.write(contents)


if __name__ == "__main__":
    main()
