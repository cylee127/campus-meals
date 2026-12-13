"""Offline operation review. This CLI does not construct an SSH transport."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from deploy.remote.core import (
    ACTIONS,
    RemoteError,
    atomic_json,
    validate_inventory,
)


def preview(inventory: dict[str, Any], operation: str) -> dict[str, Any]:
    inventory = validate_inventory(inventory)
    if operation not in {"release", "profile", "reset", "ingress"}:
        raise RemoteError("Select a reviewed operation.")
    if operation in {"release", "ingress"} and inventory.get("app_count") == 3:
        raise RemoteError("The three-app inventory permits only E profile and reset.")
    hosts = set(inventory["hosts"])
    prefix = "release." if operation in {"release", "ingress"} else "e."
    actions = [
        {"action": name, "roles": sorted(roles & hosts), "mutates": mutation}
        for name, (roles, mutation) in sorted(ACTIONS.items())
        if name.startswith(prefix)
    ]
    return {
        "format": 1,
        "mode": "offline-review",
        "operation": operation,
        "roles": sorted(hosts),
        "inventory_sha256": hashlib.sha256(
            json.dumps(inventory, sort_keys=True).encode()
        ).hexdigest(),
        "network_verified_live": False,
        "ssh_calls": 0,
        "cloud_api_calls": 0,
        "executable": False,
        "actions_catalog": actions,
        "required_before_execution": [
            "fresh cloud identities and protected resource comparison",
            "root-owned reviewed bundle and guest identity installation",
            "verified SSH host keys and narrowly scoped sudo",
            "reviewed image/settings/baseline and independent restore evidence",
            "operator review of target and effect; no automatic execution",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument(
        "--operation", choices=("release", "profile", "reset", "ingress"), required=True
    )
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new review file; preserve previous evidence.")
    value = preview(
        json.loads(args.inventory.read_text(encoding="utf-8")), args.operation
    )
    atomic_json(args.output, value)
    print(
        json.dumps(
            {
                "mode": value["mode"],
                "operation": value["operation"],
                "ssh_calls": 0,
                "cloud_api_calls": 0,
            }
        )
    )


if __name__ == "__main__":
    main()
