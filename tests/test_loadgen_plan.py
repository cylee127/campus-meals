"""Reject accidental changes to live infrastructure in a load-generator plan."""

from copy import deepcopy
from typing import Any

import pytest

from deploy.p8.loadgen_plan import DATA, NTP, PROVIDER, VM, PlanRejected, validate_plan


@pytest.fixture
def scope() -> dict[str, Any]:
    return {
        "existing": {
            "cloudstack_network.project": "network-1",
            "cloudstack_egress_firewall.project_ntp[0]": "ntp-1",
        },
        "network_id": "network-1",
        "zone_id": "zone-1",
        "template_id": "template-1",
        "offering_id": "medium-1",
        "candidate_ip": "172.23.97.41",
        "expected_bootstrap": "reviewed-public-ssh-only-cloud-init",
    }


@pytest.fixture
def plan(scope: dict[str, Any]) -> dict[str, Any]:
    rows = []
    for address, value in scope["existing"].items():
        attrs = {"id": value, "network_id": "network-1"}
        rows.append(
            {
                "address": address,
                "provider_name": PROVIDER,
                "mode": "managed",
                "change": {"actions": ["no-op"], "before": attrs, "after": dict(attrs)},
            }
        )
    vm = {
        "name": "campus-meals-loadgen-01",
        "display_name": "campus-meals-loadgen-01",
        "network_id": "network-1",
        "zone": "zone-1",
        "template": "template-1",
        "service_offering": "medium-1",
        "ip_address": "172.23.97.41",
        "expunge": False,
        "start_vm": True,
        "uefi": False,
        "user_data": scope["expected_bootstrap"],
        "root_disk_size": None,
    }
    ntp = {
        "network_id": "network-1",
        "managed": False,
        "rule": [
            {"protocol": "udp", "ports": ["123"], "cidr_list": ["172.23.97.41/32"]}
        ],
    }
    for address, attrs in ((VM, vm), (NTP, ntp)):
        rows.append(
            {
                "address": address,
                "provider_name": PROVIDER,
                "mode": "managed",
                "change": {"actions": ["create"], "before": None, "after": attrs},
            }
        )
    return {
        "applyable": True,
        "complete": True,
        "resource_changes": rows,
        "output_changes": {
            "inventory": {
                "actions": ["update"],
                "before": {"ops-01": {"id": "ops-1"}},
                "after": {"ops-01": {"id": "ops-1"}, "loadgen-01": {"id": None}},
            }
        },
    }


def resource(plan: dict[str, Any], address: str) -> dict[str, Any]:
    return next(row for row in plan["resource_changes"] if row["address"] == address)


def test_exact_additive_plan_is_accepted_without_echoing_bootstrap(
    plan: dict[str, Any], scope: dict[str, Any]
) -> None:
    result = validate_plan(plan, **scope)
    assert result["create"] == 2 and result["delete"] == result["update"] == 0
    assert result["root_size_verified_after_creation_required"]
    assert scope["expected_bootstrap"] not in str(result)


@pytest.mark.parametrize(
    "action", [["update"], ["delete"], ["delete", "create"], ["create", "delete"]]
)
def test_existing_change_rejected(
    plan: dict[str, Any], scope: dict[str, Any], action: list[str]
) -> None:
    plan["resource_changes"][0]["change"]["actions"] = action
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)


def test_noop_cannot_hide_changed_identity_or_content(
    plan: dict[str, Any], scope: dict[str, Any]
) -> None:
    plan["resource_changes"][0]["change"]["after"]["id"] = "different-network"
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)


@pytest.mark.parametrize("address", [VM, NTP, "cloudstack_network.project"])
def test_incomplete_or_targeted_plan_rejected(
    plan: dict[str, Any], scope: dict[str, Any], address: str
) -> None:
    plan["resource_changes"] = [
        r for r in plan["resource_changes"] if r["address"] != address
    ]
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)


@pytest.mark.parametrize(
    "field,value",
    [
        ("network_id", "other"),
        ("zone", "other"),
        ("ip_address", "172.23.97.200"),
        ("template", "other"),
        ("service_offering", "small"),
        ("expunge", True),
        ("root_disk_size", 40),
        ("user_data", "unreviewed commands"),
        ("security_group_ids", ["other"]),
        ("nicnetworklist", {"network": "other"}),
        ("details", {"rootdisksize": "40"}),
        ("start_vm", False),
    ],
)
def test_vm_scope_mismatch_rejected(
    plan: dict[str, Any], scope: dict[str, Any], field: str, value: Any
) -> None:
    resource(plan, VM)["change"]["after"][field] = value
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)


@pytest.mark.parametrize(
    "field,value",
    [
        ("protocol", "tcp"),
        ("ports", ["123", "443"]),
        ("cidr_list", ["0.0.0.0/0"]),
        ("cidr_list", ["172.23.97.41/32", "172.23.97.31/32"]),
    ],
)
def test_ntp_broadening_rejected(
    plan: dict[str, Any], scope: dict[str, Any], field: str, value: Any
) -> None:
    resource(plan, NTP)["change"]["after"]["rule"][0][field] = value
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)


def test_ntp_exclusive_ownership_rejected(
    plan: dict[str, Any], scope: dict[str, Any]
) -> None:
    resource(plan, NTP)["change"]["after"]["managed"] = True
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)


@pytest.mark.parametrize(
    "extra",
    [
        'cloudstack_instance.node["app-03"]',
        'cloudstack_instance.node["restore-db"]',
        "cloudstack_firewall.extra",
        "cloudstack_network.extra",
    ],
)
def test_unrequested_resource_rejected(
    plan: dict[str, Any], scope: dict[str, Any], extra: str
) -> None:
    row = deepcopy(resource(plan, VM))
    row["address"] = extra
    plan["resource_changes"].append(row)
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)


def test_drift_rejected(plan: dict[str, Any], scope: dict[str, Any]) -> None:
    plan["resource_drift"] = [{"change": {"actions": ["update"]}}]
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)


@pytest.mark.parametrize(
    "field,value",
    [
        ("applyable", False),
        ("complete", False),
        ("errored", True),
        ("deferred_changes", [{"pending": True}]),
        ("checks", [{"status": "fail"}]),
    ],
)
def test_noncomplete_or_failed_plan_rejected(
    plan: dict[str, Any], scope: dict[str, Any], field: str, value: Any
) -> None:
    plan[field] = value
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)


def test_duplicates_and_moves_rejected(
    plan: dict[str, Any], scope: dict[str, Any]
) -> None:
    plan["resource_changes"].append(deepcopy(plan["resource_changes"][0]))
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)
    plan["resource_changes"].pop()
    resource(plan, VM)["previous_address"] = 'cloudstack_instance.node["ops-01"]'
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)


def test_reviewed_data_reads_allowed_but_other_provider_denied(
    plan: dict[str, Any], scope: dict[str, Any]
) -> None:
    row = {
        "address": sorted(DATA)[0],
        "provider_name": PROVIDER,
        "mode": "data",
        "change": {"actions": ["read"]},
    }
    plan["resource_changes"].append(row)
    validate_plan(plan, **scope)
    row["provider_name"] = "other/provider"
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)


def test_existing_inventory_cannot_change(
    plan: dict[str, Any], scope: dict[str, Any]
) -> None:
    plan["output_changes"]["inventory"]["after"]["ops-01"]["id"] = "other"
    with pytest.raises(PlanRejected):
        validate_plan(plan, **scope)
