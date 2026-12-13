"""Offline E contracts; never install, contact a server, or authorize execution."""

import argparse
import ipaddress
import json
import os
from collections.abc import Mapping
from copy import deepcopy
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from deploy.p8.conditions import digest, validate_baseline
from deploy.p8.growth import APPS, EDGES, Growth
from deploy.remote.core import expected_identity, uuid_value, validate_inventory

KEY_PATH = "/run/campus-meals/e-baseline/recipient.key"
STORAGE = "docker-named-volumes-v1"
EDGE_FIELDS = (
    "compose_sha256",
    "override_sha256",
    "network_env_sha256",
    "fixed_settings_sha256",
    "ingress_sha256",
)


def refresh_primary_contract(
    previous: dict[str, Any], baseline: dict[str, Any], restored: dict[str, Any]
) -> dict[str, Any]:
    """A historical contract is evidence, never today's reset authorization."""
    expected = {
        "format",
        "edge_ips",
        "baseline",
        "isolated_restore_sha256",
        "dataset_revision",
        "restore_key_path",
    }
    if set(previous) != expected or previous["format"] != 1:
        raise ValueError("Review the existing primary contract")
    if previous["restore_key_path"] != KEY_PATH:
        raise ValueError("Keep the fixed server RAM key path")
    old = previous["baseline"]
    validate_baseline(old, today=date.fromisoformat(old["service_date"]))
    validate_baseline(baseline)
    if old["service_date"] >= baseline["service_date"]:
        raise ValueError("A refresh must advance the reviewed business day")
    if old["schema_sha256"] != baseline["schema_sha256"]:
        raise ValueError("A day refresh cannot change the database schema")
    if previous["isolated_restore_sha256"] != old["ledger_sha256"]:
        raise ValueError("The historical restore receipt does not match")
    if (
        set(restored) != {"snapshot_sha256", "ledger_sha256", "isolated", "passed"}
        or restored["isolated"] is not True
        or restored["passed"] is not True
        or restored["snapshot_sha256"] != baseline["snapshot_sha256"]
        or restored["ledger_sha256"] != baseline["ledger_sha256"]
    ):
        raise ValueError("Require the independently restored candidate")
    result = deepcopy(previous)
    result["baseline"] = dict(baseline)
    result["isolated_restore_sha256"] = baseline["ledger_sha256"]
    return result


def validate_tester_address(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("One reviewed private tester address is required.")
    address = ipaddress.IPv4Address(value)
    networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    if not any(address in ipaddress.IPv4Network(n) for n in networks):
        raise ValueError("The benchmark tester must use a private IPv4 address.")
    return str(address)


def restricted_ingress(opened: str, tester: object) -> str:
    address = validate_tester_address(tester)
    # Source restriction must use the socket peer, never a user supplied header.
    if any(
        x in opened for x in ("real_ip_header", "set_real_ip_from", "proxy_protocol")
    ):
        raise ValueError("Review the real client address before restricting ingress.")
    marker = "        location / {\n            proxy_http_version 1.1;"
    if opened.count(marker) != 1:
        raise ValueError("Unexpected ingress layout.")
    return opened.replace(
        marker,
        "        location / {\n"
        f"            if ($remote_addr != {address}) {{ return 503; }}\n"
        "            proxy_http_version 1.1;",
    )


def _growth_tester(
    inventory: dict[str, Any], project: dict[str, Any] | None, loadgen_vm_id: str | None
) -> str:
    """Cross-check the six helper hosts against the separate seven-VM list.

    The load generator never receives an E helper or joins its RPC inventory.
    Its expected ID comes from reviewed state, independently of the fresh list.
    Live generator identity, TLS and DNS are still checked before measurement.
    """
    if not isinstance(project, dict) or not loadgen_vm_id:
        raise ValueError("Growth requires reviewed project inventory and loadgen ID.")
    network = ipaddress.IPv4Network(inventory["network_cidr"])
    growth = Growth(network)
    hosts = inventory["hosts"]
    if (
        type(project.get("format")) is not int
        or project["format"] != 1
        or project.get("project_name") != "campus-meals"
        or project.get("source") != "cloudstack-list"
        or project.get("operator_reviewed") is not True
        or project.get("network_type") != "Isolated"
        or project.get("network_id") != inventory["network_id"]
        or project.get("cidr") != str(network)
        or project.get("nic_inventory_complete") is not True
        or not isinstance(project.get("observed_utc"), str)
        or uuid_value(loadgen_vm_id) in inventory["protected_vm_ids"]
    ):
        raise ValueError(
            "Use the reviewed growth project and an unprotected generator."
        )
    stamp = datetime.fromisoformat(project["observed_utc"])
    if (
        stamp.utcoffset() is None
        or not 0 <= (datetime.now(UTC) - stamp).total_seconds() <= 900
    ):
        raise ValueError("Refresh the reviewed project inventory within 15 minutes.")
    expected = {role: row["vm_id"] for role, row in hosts.items()}
    expected["loadgen-01"] = loadgen_vm_id
    nodes = project.get("inventory")
    if not isinstance(nodes, dict) or any(
        not isinstance(row, dict)
        or not {"id", "name", "private_ip"} <= row.keys()
        or row.get("network_id") != inventory["network_id"]
        or row.get("state") != "Running"
        for row in nodes.values()
    ):
        raise ValueError("Require the running nodes on the reviewed isolated network.")
    growth.verify_inventory(nodes, expected)
    addresses = {growth.ip(role) for role in expected}
    assigned = project.get("assigned_ips")
    gateway = ipaddress.IPv4Address(project.get("gateway"))
    if (
        not isinstance(assigned, list)
        or not all(isinstance(a, str) for a in assigned)
        or len(assigned) != len(addresses)
        or set(assigned) != addresses
        or gateway not in network
        or gateway in (network.network_address, network.broadcast_address)
        or str(gateway) in addresses
        or any(row["ip"] != growth.ip(role) for role, row in hosts.items())
    ):
        raise ValueError("Reviewed project NICs do not match the E hosts.")
    return growth.ip("loadgen-01")


def build_contracts(
    inventory: dict[str, Any],
    observations: Mapping[str, Any],
    *,
    project_inventory: dict[str, Any] | None = None,
    loadgen_vm_id: str | None = None,
) -> dict[str, Any]:
    """Compile a complete draft from separately collected private observations.

    A missing baseline or restore receipt is a hard stop, not a generated success.
    No approval flag or expiry is fabricated by this offline preparation tool.
    """
    validate_inventory(inventory)
    if set(observations) != {"hosts", "baseline", "restore", "dataset_revision"}:
        raise ValueError("Use the complete E preparation observation document.")
    hosts = observations["hosts"]
    if not isinstance(hosts, dict) or set(hosts) != set(inventory["hosts"]):
        raise ValueError("Every reviewed helper host needs an observation.")
    baseline = observations["baseline"]
    validate_baseline(baseline)
    restored = observations["restore"]
    if (
        not isinstance(restored, dict)
        or set(restored) != {"snapshot_sha256", "ledger_sha256", "isolated", "passed"}
        or restored["isolated"] is not True
        or restored["passed"] is not True
        or restored["snapshot_sha256"] != baseline["snapshot_sha256"]
        or restored["ledger_sha256"] != baseline["ledger_sha256"]
    ):
        raise ValueError("A matching independent restore receipt is required.")
    revision = observations["dataset_revision"]
    if (
        not isinstance(revision, str)
        or not revision
        or any(
            c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
            for c in revision
        )
    ):
        raise ValueError("Use a fixed dataset revision.")
    apps = APPS if inventory.get("app_count") == 3 else EDGES
    if inventory.get("app_count") == 3:
        tester = _growth_tester(inventory, project_inventory, loadgen_vm_id)
    else:
        if project_inventory is not None or loadgen_vm_id is not None:
            raise ValueError("The two-app preparation uses ops-01 only.")
        tester = validate_tester_address(inventory["hosts"]["ops-01"]["ip"])
    contracts = {}
    for role, observation in hosts.items():
        if observation.get("identity") != expected_identity(inventory, role):
            raise ValueError("Observed project identity differs from the inventory.")
        if observation.get("source_verified") is not True:
            raise ValueError("Verify the installed helper before staging E.")
        config: dict[str, Any] = {"format": 1}
        if role in apps:
            if observation.get("profile") != "work":
                raise ValueError("Prepare E from the work profile.")
            for field in EDGE_FIELDS:
                if role == "app-03" and field == "ingress_sha256":
                    continue
                config[field] = digest(observation[field])
            image_id, version = observation["image_id"], observation["version"]
            if not isinstance(image_id, str) or not image_id.startswith("sha256:"):
                raise ValueError("Pin the running image.")
            digest(image_id[7:])
            if (
                not isinstance(version, str)
                or len(version) != 19
                or not version.startswith("p4-")
                or any(c not in "0123456789abcdef" for c in version[3:])
            ):
                raise ValueError("Pin the running version.")
            if observation.get("both_profile_credentials_present") is not True:
                raise ValueError("Verify both server-local profile credentials.")
            config["approved_releases"] = [{"image_id": image_id, "version": version}]
            if role in EDGES:
                config["benchmark_source_ip"] = tester
        elif role == "db-primary":
            if observation.get("writer_grants_exact") is not True:
                raise ValueError("Writer grants require a separate review.")
            if observation.get("ram_key_verified") is not True:
                raise ValueError("Prepare and verify the server RAM key first.")
            config.update(
                edge_ips=[inventory["hosts"][r]["ip"] for r in apps],
                baseline=dict(baseline),
                isolated_restore_sha256=restored["ledger_sha256"],
                dataset_revision=revision,
                restore_key_path=KEY_PATH,
            )
        elif role == "db-replica":
            if observation.get("aligned_read_only_healthy") is not True:
                raise ValueError("An aligned healthy replica is required.")
        elif role == "ops-01":
            if (
                observation.get("storage") != STORAGE
                or observation.get("both_timers_ready") is not True
            ):
                raise ValueError("Verify named storage and both backup timers.")
            config["ops_storage"] = STORAGE
        contracts[role] = config
    pairs = [contracts[r]["approved_releases"] for r in apps]
    if any(pair != pairs[0] for pair in pairs[1:]):
        raise ValueError("All apps must use the same reviewed C release.")
    return {
        "format": 1,
        "status": "REVIEW_ONLY",
        "execution_authorized": False,
        "ssh_calls": 0,
        "contracts": contracts,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument(
        "--project-inventory", type=Path, help="Reviewed seven-VM list for growth"
    )
    parser.add_argument(
        "--loadgen-vm-id", help="Independent reviewed loadgen-01 VM ID for growth"
    )
    parser.add_argument("--observations", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    observations = json.loads(args.observations.read_text(encoding="utf-8"))
    result = build_contracts(
        inventory,
        observations,
        project_inventory=(
            json.loads(args.project_inventory.read_text(encoding="utf-8"))
            if args.project_inventory
            else None
        ),
        loadgen_vm_id=args.loadgen_vm_id,
    )
    # Private local output only: effective settings fingerprints are not stdout.
    descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps({"status": "REVIEW_ONLY", "ssh_calls": 0, "executed": False}))


if __name__ == "__main__":
    main()
