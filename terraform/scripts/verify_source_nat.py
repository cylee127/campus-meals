"""Validate a complete, scoped listPublicIpAddresses API response before enabling access."""

import argparse
import json
from pathlib import Path
from uuid import UUID


def checked_uuid(value: object, label: str) -> str:
    if isinstance(value, str):
        try:
            return str(UUID(value))
        except ValueError:
            pass
    raise ValueError(f"{label} must be a UUID.")


def source_nat_id(
    payload: object,
    network_id: str,
    zone_id: str,
    account: str | None = None,
    project_id: str | None = None,
) -> str:
    """Expect the raw API envelope, scoped to associatednetworkid, zoneid and issourcenat."""
    if not account and not project_id:
        raise ValueError("Supply the expected CloudStack account or project ID.")
    result = (
        payload.get("listpublicipaddressesresponse")
        if isinstance(payload, dict)
        else None
    )
    if not isinstance(result, dict):
        raise ValueError("Expected the raw listPublicIpAddresses response envelope.")
    rows = result.get("publicipaddress")
    count = result.get("count")
    if type(count) is not int or not isinstance(rows, list) or count != len(rows):
        raise ValueError(
            "The response needs both a total count and every matching row."
        )
    if count != 1 or not isinstance(rows[0], dict):
        raise ValueError("Expected exactly one Source NAT IP in the scoped response.")
    row = rows[0]
    if checked_uuid(
        row.get("associatednetworkid"), "associatednetworkid"
    ) != checked_uuid(network_id, "network id"):
        raise ValueError("Source NAT IP belongs to a different guest network.")
    if checked_uuid(row.get("zoneid"), "zoneid") != checked_uuid(zone_id, "zone id"):
        raise ValueError("Source NAT IP belongs to a different zone.")
    if row.get("issourcenat") is not True or row.get("state") != "Allocated":
        raise ValueError("The address must be an allocated Source NAT IP.")
    if account is not None and row.get("account") != account:
        raise ValueError("The account does not match.")
    if project_id is not None and checked_uuid(
        row.get("projectid"), "projectid"
    ) != checked_uuid(project_id, "project id"):
        raise ValueError("The project does not match.")
    return checked_uuid(row.get("id"), "address id")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "response", type=Path, help="locally saved UTF-8 CloudStack API JSON"
    )
    parser.add_argument(
        "--network-id", required=True, help="new guest network UUID from Terraform"
    )
    parser.add_argument("--zone-id", required=True)
    parser.add_argument(
        "--account", help="expected owner account for an account network"
    )
    parser.add_argument(
        "--project-id", help="expected owner UUID for a project network"
    )
    args = parser.parse_args()
    try:
        payload = json.loads(args.response.read_text(encoding="utf-8-sig"))
        identifier = source_nat_id(
            payload, args.network_id, args.zone_id, args.account, args.project_id
        )
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Source NAT verification failed: {exc}\n")
    print(identifier)


if __name__ == "__main__":
    main()
