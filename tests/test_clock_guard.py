"""Malformed plans or incomplete barriers must never authorize maintenance."""

import hashlib
from copy import deepcopy

import pytest

from deploy.maintenance.clock_guard import (
    INGRESS_MARKER,
    NTP_ADDRESS,
    GuardRejected,
    barrier_remaining,
    clock_barrier,
    maintenance_config,
    require_replica_caught_up,
    restore_ingress,
    validate_ntp_plan,
    verify_counter_only_schema,
)

BASE = ["10.10.10.10/32", "10.10.10.11/32", "10.10.10.12/32"]
DBS = ["10.10.10.13/32", "10.10.10.14/32"]


def plan():
    before = {
        "id": "reviewed-rule",
        "network_id": "reviewed-network",
        "managed": False,
        "rule": [{"protocol": "udp", "ports": ["123"], "cidr_list": BASE}],
    }
    after = deepcopy(before)
    after["rule"][0]["cidr_list"] = BASE + DBS
    return {
        "resource_changes": [
            {
                "address": NTP_ADDRESS,
                "change": {
                    "actions": ["update"],
                    "before": before,
                    "after": after,
                    "after_unknown": {},
                },
            },
            {
                "address": 'cloudstack_instance.node["db-primary"]',
                "change": {
                    "actions": ["no-op"],
                    "before": {"id": "vm"},
                    "after": {"id": "vm"},
                },
            },
        ]
    }


def validate(value):
    return validate_ntp_plan(
        value, network_id="reviewed-network", base_sources=BASE, db_sources=DBS
    )


def test_ingress_changes_only_marker_and_restores_exact_original_bytes():
    original = b"# retained \xe2\x98\x83\n" + INGRESS_MARKER + b"\nTAIL\n"
    closed = maintenance_config(original)
    assert closed.count(b"return 503;") == 1
    assert closed.startswith(b"# retained \xe2\x98\x83\n")
    assert restore_ingress(closed, original) == original
    assert restore_ingress(original, original) == original
    with pytest.raises(GuardRejected):
        restore_ingress(closed + b"external change", original)


@pytest.mark.parametrize("original", [b"", INGRESS_MARKER * 2, b"\0" + INGRESS_MARKER])
def test_unknown_or_ambiguous_ingress_layout_is_rejected(original):
    with pytest.raises(GuardRejected):
        maintenance_config(original)


def test_already_closed_config_cannot_become_the_original():
    with pytest.raises(GuardRejected):
        maintenance_config(maintenance_config(INGRESS_MARKER))


def test_exact_ntp_expansion_is_allowed_regardless_of_source_order():
    value = plan()
    value["resource_changes"][0]["change"]["after"]["rule"][0]["cidr_list"].reverse()
    assert validate(value)["change"] == 1


@pytest.mark.parametrize(
    "actions", [["create"], ["delete"], ["delete", "create"], ["no-op"], ["read"]]
)
def test_wrong_ntp_action_is_rejected(actions):
    value = plan()
    value["resource_changes"][0]["change"]["actions"] = actions
    with pytest.raises(GuardRejected):
        validate(value)


@pytest.mark.parametrize("actions", [["update"], ["create"], ["delete"], ["read"]])
def test_other_resource_changes_are_rejected(actions):
    value = plan()
    value["resource_changes"][1]["change"]["actions"] = actions
    with pytest.raises(GuardRejected):
        validate(value)


@pytest.mark.parametrize(
    "field, replacement",
    [("network_id", "other"), ("managed", True), ("id", "replacement")],
)
def test_non_rule_changes_are_rejected(field, replacement):
    value = plan()
    value["resource_changes"][0]["change"]["after"][field] = replacement
    with pytest.raises(GuardRejected):
        validate(value)


@pytest.mark.parametrize(
    "field, replacement",
    [
        ("protocol", "tcp"),
        ("ports", ["123", "53"]),
        ("cidr_list", BASE + DBS + ["10.10.10.15/32"]),
        ("cidr_list", BASE + ["10.10.10.0/24", DBS[1]]),
    ],
)
def test_rule_scope_widening_is_rejected(field, replacement):
    value = plan()
    value["resource_changes"][0]["change"]["after"]["rule"][0][field] = replacement
    with pytest.raises(GuardRejected):
        validate(value)


def test_unknown_computed_changes_replacement_and_drift_are_rejected():
    for key, replacement in (
        ("after_unknown", {"rule": [{"cidr_list": True}]}),
        ("replace_paths", [["rule"]]),
    ):
        value = plan()
        value["resource_changes"][0]["change"][key] = replacement
        with pytest.raises(GuardRejected):
            validate(value)
    value = plan()
    value["resource_drift"] = [{"change": {"actions": ["update"]}}]
    with pytest.raises(GuardRejected):
        validate(value)


def test_missing_duplicate_malformed_and_dishonest_noop_are_rejected():
    values = [{}, {"resource_changes": []}, {"resource_changes": "not-a-list"}]
    duplicate = plan()
    duplicate["resource_changes"].append(deepcopy(duplicate["resource_changes"][0]))
    values.append(duplicate)
    dishonest = plan()
    dishonest["resource_changes"][1]["change"]["after"] = {"id": "changed"}
    values.append(dishonest)
    for value in values:
        with pytest.raises(GuardRejected):
            validate(value)


def computed_plan():
    value = plan()
    resource = value["resource_changes"][0]
    resource["provider_name"] = "registry.terraform.io/cloudstack/cloudstack"
    change = resource["change"]
    change["before"]["rule"][0].update(
        icmp_type=0, icmp_code=0, uuids={"123": "synthetic-rule-id"}
    )
    change["after"]["rule"][0].update(icmp_type=None, icmp_code=None, uuids=None)
    change["after_unknown"] = {
        "rule": [{"icmp_type": True, "icmp_code": True, "uuids": True}]
    }
    return value


def test_only_reviewed_udp_provider_computed_metadata_is_allowed():
    assert validate(computed_plan())["reviewed_computed_fields"] == [
        "icmp_code",
        "icmp_type",
        "uuids",
    ]


def test_terraform_omits_unknown_computed_keys_from_after_values():
    value = computed_plan()
    after = value["resource_changes"][0]["change"]["after"]["rule"][0]
    for field in ("icmp_type", "icmp_code", "uuids"):
        after.pop(field)
    assert validate(value)["change"] == 1
    value["resource_changes"][0]["change"]["after_unknown"]["rule"][0].pop("icmp_code")
    with pytest.raises(GuardRejected):
        validate(value)


@pytest.mark.parametrize("field", ["protocol", "ports", "cidr_list", "unexpected"])
def test_unknown_rule_scope_remains_rejected_with_computed_metadata(field):
    value = computed_plan()
    value["resource_changes"][0]["change"]["after_unknown"]["rule"][0][field] = True
    with pytest.raises(GuardRejected):
        validate(value)


@pytest.mark.parametrize(
    "mutation",
    [
        "provider",
        "resource_id",
        "icmp_default",
        "concrete_icmp",
        "extra_uuid",
        "partial_unknown",
        "tcp",
    ],
)
def test_computed_exception_cannot_expand_or_mask_other_changes(mutation):
    value = computed_plan()
    resource = value["resource_changes"][0]
    change = resource["change"]
    if mutation == "provider":
        resource["provider_name"] = "registry.terraform.io/other/provider"
    elif mutation == "resource_id":
        change["after_unknown"]["id"] = True
    elif mutation == "icmp_default":
        change["before"]["rule"][0]["icmp_type"] = 8
    elif mutation == "concrete_icmp":
        change["after"]["rule"][0]["icmp_code"] = 0
    elif mutation == "extra_uuid":
        change["before"]["rule"][0]["uuids"]["53"] = "other-synthetic-id"
    elif mutation == "partial_unknown":
        change["after_unknown"]["rule"][0]["icmp_code"] = False
    elif mutation == "tcp":
        change["before"]["rule"][0]["protocol"] = "tcp"
        change["after"]["rule"][0]["protocol"] = "tcp"
    with pytest.raises(GuardRejected):
        validate(value)


def replica():
    return {
        "Slave_IO_Running": "Yes",
        "Slave_SQL_Running": "Yes",
        "Last_IO_Errno": "0",
        "Last_SQL_Errno": "0",
        "Last_IO_Error": "",
        "Last_SQL_Error": "",
        "Seconds_Behind_Master": "0",
        "Relay_Master_Log_File": "mysql-bin.000003",
        "Exec_Master_Log_Pos": "512",
    }


def test_replica_requires_executed_position_even_when_lag_is_zero():
    primary = {"File": "mysql-bin.000003", "Position": "512"}
    require_replica_caught_up(primary, replica())
    stale = replica()
    stale["Exec_Master_Log_Pos"] = "511"
    with pytest.raises(GuardRejected):
        require_replica_caught_up(primary, stale)


@pytest.mark.parametrize(
    "field, replacement",
    [
        ("Slave_IO_Running", "Connecting"),
        ("Slave_SQL_Running", "No"),
        ("Last_SQL_Errno", "123"),
        ("Last_IO_Error", "problem"),
        ("Seconds_Behind_Master", None),
        ("Relay_Master_Log_File", "mysql-bin.000002"),
        ("Exec_Master_Log_Pos", True),
    ],
)
def test_unhealthy_or_unobserved_replication_is_rejected(field, replacement):
    observed = replica()
    observed[field] = replacement
    with pytest.raises(GuardRejected):
        require_replica_caught_up(
            {"File": "mysql-bin.000003", "Position": 512}, observed
        )


def test_clock_barrier_uses_latest_timestamp_and_monotonic_deadline():
    target = clock_barrier([1000, 1040, 1039], safety_margin=2)
    assert target == 1042
    assert (
        barrier_remaining(
            target, 1000, started_monotonic=10, now_monotonic=11, timeout=120
        )
        == 42
    )
    assert (
        barrier_remaining(
            target, 1043, started_monotonic=10, now_monotonic=54, timeout=120
        )
        == 0
    )
    with pytest.raises(GuardRejected):
        barrier_remaining(
            target, 950, started_monotonic=10, now_monotonic=130, timeout=120
        )


@pytest.mark.parametrize(
    "values", [[], [float("nan")], [float("inf")], [0], [-1], [True]]
)
def test_invalid_old_clock_timestamps_are_rejected(values):
    with pytest.raises(GuardRejected):
        clock_barrier(values)


@pytest.mark.parametrize(
    "now, timeout", [(9, 100), (20, 0), (float("nan"), 100), (20, float("inf"))]
)
def test_invalid_monotonic_deadlines_are_rejected(now, timeout):
    with pytest.raises(GuardRejected):
        barrier_remaining(
            1042, 1000, started_monotonic=10, now_monotonic=now, timeout=timeout
        )


def counter_schemas():
    before = (
        b"CREATE TABLE other(id BIGINT) ENGINE=InnoDB AUTO_INCREMENT=20;\n"
        b"CREATE TABLE orders(id BIGINT PRIMARY KEY) ENGINE=InnoDB AUTO_INCREMENT=163836;\n"
    )
    after = before.replace(b"AUTO_INCREMENT=163836", b"AUTO_INCREMENT=151069")
    return hashlib.sha256(before).hexdigest(), after


def test_reserved_auto_increment_change_is_proved_without_normalizing_other_ddl():
    before_hash, after = counter_schemas()
    result = verify_counter_only_schema(before_hash, after, 1, 163836, 151068)
    assert result["counter_only_verified"] is True
    assert result["counter_above_max_id"] is True
    assert result["current_counter"] == 151069
    assert result["row_preservation_requires_separate_verification"] is True


@pytest.mark.parametrize("change", [b"BIGINT PRIMARY KEY", b"AUTO_INCREMENT=20"])
def test_additional_ddl_or_counter_change_cannot_be_hidden(change):
    before_hash, after = counter_schemas()
    changed = after.replace(change, change + b" ")
    with pytest.raises(GuardRejected):
        verify_counter_only_schema(before_hash, changed, 1, 163836, 151068)


@pytest.mark.parametrize("maximum", [151069, 151070])
def test_counter_at_or_below_actual_row_max_is_rejected(maximum):
    before_hash, after = counter_schemas()
    with pytest.raises(GuardRejected):
        verify_counter_only_schema(before_hash, after, 1, 163836, maximum)


@pytest.mark.parametrize(
    "index, previous, maximum",
    [
        (-1, 163836, 151068),
        (2, 163836, 151068),
        (True, 163836, 151068),
        (0, 163836, 151068),
        (1, 0, 151068),
        (1, True, 151068),
        (1, 163837, 151068),
        (1, 163836, -1),
        (1, 163836, True),
        (1, 1 << 64, 151068),
    ],
)
def test_invalid_or_wrong_counter_selection_is_rejected(index, previous, maximum):
    before_hash, after = counter_schemas()
    with pytest.raises(GuardRejected):
        verify_counter_only_schema(before_hash, after, index, previous, maximum)


@pytest.mark.parametrize(
    "schema",
    [
        b"",
        b"\0AUTO_INCREMENT=2",
        b"AUTO_INCREMENT=00",
        b"AUTO_INCREMENT=18446744073709551616",
    ],
)
def test_malformed_counter_schema_is_rejected(schema):
    with pytest.raises(GuardRejected):
        verify_counter_only_schema("0" * 64, schema, 0, 2, 0)


def test_invalid_original_schema_digest_is_rejected():
    with pytest.raises(GuardRejected):
        verify_counter_only_schema("not-a-digest", b"AUTO_INCREMENT=2", 0, 3, 0)
