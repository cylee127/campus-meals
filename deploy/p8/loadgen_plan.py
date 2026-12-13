"""Review a saved load-generator plan without executing Terraform or SSH."""

import ipaddress
from collections.abc import Mapping
from typing import Any

VM = 'cloudstack_instance.node["loadgen-01"]'
NTP = "cloudstack_egress_firewall.loadgen_ntp[0]"
PROVIDER = "registry.terraform.io/cloudstack/cloudstack"
DATA = {
    "data.cloudstack_network_offering.isolated",
    "data.cloudstack_ipaddress.project_source_nat[0]",
}


class PlanRejected(ValueError):
    """The saved plan differs from the explicitly reviewed creation scope."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PlanRejected(message)


def validate_plan(
    plan: Mapping[str, Any],
    *,
    existing: Mapping[str, str],
    network_id: str,
    zone_id: str,
    template_id: str,
    offering_id: str,
    candidate_ip: str,
    expected_bootstrap: str,
) -> dict[str, Any]:
    """Allow exactly one VM and a separate source-limited UDP 123 rule.

    `existing` maps the pre-operation managed addresses to their real IDs.
    Expected identities and the provider's bootstrap fingerprint come from
    independently saved inputs/state and reviewed cloud-init, never from the
    plan being reviewed. No bootstrap or credential values are echoed.
    """
    require(
        bool(existing) and VM not in existing and NTP not in existing,
        "Invalid baseline.",
    )
    ip = ipaddress.IPv4Address(candidate_ip)
    require(
        ip.is_private and not ip.is_loopback, "Expected a private generator address."
    )
    require(bool(expected_bootstrap), "Missing reviewed bootstrap.")
    require(
        plan.get("errored") is not True and plan.get("applyable") is True,
        "Plan is not applicable.",
    )
    require(
        plan.get("complete", True) is True, "Partial/deferred plan is not reviewed."
    )
    require(not plan.get("deferred_changes"), "Deferred changes are not reviewed.")
    for drift in plan.get("resource_drift", []):
        require(
            drift.get("change", {}).get("actions") == ["no-op"],
            "Unexpected resource drift.",
        )
    for check in plan.get("checks", []):
        require(
            check.get("status") in {"pass", "unknown"}, "A Terraform condition failed."
        )
    rows = plan.get("resource_changes")
    if not isinstance(rows, list):
        raise PlanRejected("Missing resource changes.")
    seen: set[str] = set()
    created: dict[str, Any] = {}
    preserved: set[str] = set()
    for row in rows:
        address = row.get("address")
        require(
            isinstance(address, str) and address not in seen,
            "Duplicate resource address.",
        )
        seen.add(address)
        require(row.get("provider_name") == PROVIDER, "Unexpected provider.")
        require(not row.get("previous_address"), "Resource moves are not reviewed.")
        change = row.get("change", {})
        require(not change.get("importing"), "Imports are not reviewed.")
        actions = change.get("actions")
        if row.get("mode") == "data":
            require(
                address in DATA and actions in (["read"], ["no-op"]),
                "Unexpected data lookup.",
            )
            continue
        require(row.get("mode") == "managed", "Unexpected resource mode.")
        if address in existing:
            require(actions == ["no-op"], "An existing resource would change.")
            before, after = change.get("before"), change.get("after")
            require(
                isinstance(before, dict) and before == after,
                "Existing resource values differ.",
            )
            require(before.get("id") == existing[address], "Existing identity differs.")
            preserved.add(address)
        else:
            require(
                address in {VM, NTP} and actions == ["create"],
                "Unexpected creation/deletion/replacement.",
            )
            require(
                change.get("before") is None, "Creation already has a prior object."
            )
            require(isinstance(change.get("after"), dict), "Missing planned object.")
            created[address] = change["after"]
    require(preserved == set(existing), "Existing resource missing from full plan.")
    require(
        set(created) == {VM, NTP}, "Expected exactly the generator and its NTP rule."
    )
    vm = created[VM]
    expected = {
        "name": "campus-meals-loadgen-01",
        "display_name": "campus-meals-loadgen-01",
        "network_id": network_id,
        "zone": zone_id,
        "template": template_id,
        "service_offering": offering_id,
        "ip_address": candidate_ip,
        "expunge": False,
        "start_vm": True,
        "uefi": False,
        "user_data": expected_bootstrap,
    }
    require(
        all(vm.get(k) == v for k, v in expected.items()), "Generator parameters differ."
    )
    require(vm.get("root_disk_size") in (None, 20), "Unexpected root disk size.")
    for field in (
        "affinity_group_ids",
        "affinity_group_names",
        "security_group_ids",
        "security_group_names",
        "project",
        "keypair",
        "host_id",
        "cluster_id",
        "pod_id",
        "nicnetworklist",
        "details",
        "properties",
    ):
        require(
            vm.get(field) in (None, "", [], {}), "Unreviewed VM attachment or identity."
        )
    ntp = created[NTP]
    require(
        ntp.get("network_id") == network_id and ntp.get("managed") is False,
        "NTP ownership/network differs.",
    )
    rules = ntp.get("rule")
    require(isinstance(rules, list) and len(rules) == 1, "Expected one NTP rule.")
    rule = rules[0]
    require(
        rule.get("protocol") == "udp"
        and rule.get("ports") == ["123"]
        and rule.get("cidr_list") == [candidate_ip + "/32"],
        "NTP scope differs.",
    )
    require(not rule.get("dest_cidr_list"), "Unreviewed destination semantics.")
    for name, change in plan.get("output_changes", {}).items():
        if change.get("actions") != ["no-op"]:
            require(name == "inventory", "Unexpected output change.")
            before, after = change.get("before"), change.get("after")
            require(
                isinstance(before, dict) and isinstance(after, dict),
                "Invalid inventory output.",
            )
            require(
                set(after) == set(before) | {"loadgen-01"},
                "Inventory role changes differ.",
            )
            require(
                all(before[k] == after[k] for k in before),
                "Existing inventory changed.",
            )
    return {
        "status": "PASS",
        "create": 2,
        "update": 0,
        "replace": 0,
        "delete": 0,
        "preserved_managed_resources": len(preserved),
        "created_addresses": [VM, NTP],
        "new_vms": 1,
        "new_root_volumes_included_in_vm": 1,
        "new_public_ingress": 0,
        "existing_ntp_rule_changed": False,
        "ntp_source": candidate_ip + "/32",
        "ntp_protocol_port": "UDP 123",
        "ntp_destination": "any IPv4 (provider has no destination CIDR field)",
        "root_size_verified_after_creation_required": True,
        "apply_executed": False,
    }
