"""Unsafe approval receipts and marker predicates must fail before any I/O."""

from copy import deepcopy
from typing import Any

import pytest

from deploy.maintenance.replica_guard import (
    ReplicaGateError,
    maintenance_receipt,
    marker_sql,
    marker_value,
)

RUN = "align-20261206T073751Z"


def evidence() -> dict[str, Any]:
    result: dict[str, Any] = {}
    for role in ("edge-app-01", "edge-app-02", "ops-01", "db-primary"):
        row: dict[str, Any] = dict(
            role=role,
            status="PASS",
            run_id=RUN,
            identity_verified=True,
            observed_epoch=1000,
        )
        if role.startswith("edge"):
            row.update(blocked=True, requests_drained=True, http_status=503)
        elif role == "ops-01":
            row.update(lock_owned=True, backup_timers_paused=True, active_backups=0)
        else:
            row.update(
                writers_paused=True,
                active_transactions=0,
                unexpected_sessions=0,
                enabled_events=0,
            )
        result[role] = row
    return result


def test_receipt_requires_all_actual_barriers() -> None:
    assert all(
        maintenance_receipt(
            evidence(), RUN, 1001, primary_preflight_passed=True
        ).values()
    )


@pytest.mark.parametrize("role", list(evidence()))
@pytest.mark.parametrize(
    ("field", "value"),
    [("status", "STOPPED"), ("run_id", "old"), ("identity_verified", False)],
)
def test_mismatched_participant(role: str, field: str, value: Any) -> None:
    data = evidence()
    data[role][field] = value
    with pytest.raises(ReplicaGateError):
        maintenance_receipt(data, RUN, 1001, primary_preflight_passed=True)


@pytest.mark.parametrize("timestamp", [699, 1004, float("nan"), True, "1000"])
def test_stale_or_invalid_time(timestamp: Any) -> None:
    data = evidence()
    data["ops-01"]["observed_epoch"] = timestamp
    with pytest.raises(ReplicaGateError):
        maintenance_receipt(data, RUN, 1001, primary_preflight_passed=True)


@pytest.mark.parametrize(
    ("role", "field", "bad"),
    [
        ("edge-app-01", "blocked", False),
        ("edge-app-02", "requests_drained", False),
        ("edge-app-01", "http_status", 200),
        ("ops-01", "backup_timers_paused", False),
        ("ops-01", "active_backups", 1),
        ("ops-01", "lock_owned", False),
        ("db-primary", "active_transactions", 1),
        ("db-primary", "unexpected_sessions", 1),
        ("db-primary", "enabled_events", 1),
        ("db-primary", "writers_paused", 1),
    ],
)
def test_incomplete_barrier(role: str, field: str, bad: Any) -> None:
    data = evidence()
    data[role][field] = bad
    with pytest.raises(ReplicaGateError):
        maintenance_receipt(data, RUN, 1001, primary_preflight_passed=True)


def test_missing_preflight_and_missing_participant() -> None:
    data = evidence()
    with pytest.raises(ReplicaGateError):
        maintenance_receipt(data, RUN, 1001, primary_preflight_passed=False)
    incomplete = deepcopy(data)
    del incomplete["edge-app-02"]
    with pytest.raises(ReplicaGateError):
        maintenance_receipt(incomplete, RUN, 1001, primary_preflight_passed=True)


@pytest.mark.parametrize(
    "original", ["", "한글 메뉴", "' ; DROP TABLE users; --", "a\\b\n"]
)
def test_marker_and_inverse_are_benchmark_only(original: str) -> None:
    marker = marker_value(RUN)
    forward, reverse = (
        marker_sql(19, original, marker),
        marker_sql(19, marker, original),
    )
    for statement in (forward, reverse):
        assert statement.startswith("UPDATE campus_meals_bench.menus SET description=")
        assert "WHERE id=19 AND BINARY description=BINARY CONVERT(" in statement
        assert statement.endswith(";\nSELECT ROW_COUNT();\n")
        assert "DROP TABLE" not in statement
    assert original.encode().hex() in forward and marker.encode().hex() in reverse


@pytest.mark.parametrize("identity", [0, -1, True, "1", 2**64])
def test_invalid_marker_id(identity: Any) -> None:
    with pytest.raises(ReplicaGateError):
        marker_sql(identity, "old", "new")


@pytest.mark.parametrize("value", ["x" * 501, "a\x00b", "\ud800"])
def test_invalid_marker_text(value: str) -> None:
    with pytest.raises(ReplicaGateError):
        marker_sql(1, value, "new")


def test_marker_cannot_be_noop_or_unknown_run() -> None:
    with pytest.raises(ReplicaGateError):
        marker_sql(1, "same", "same")
    with pytest.raises(ReplicaGateError):
        marker_value("unreviewed")
