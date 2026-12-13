"""Pure gates for the reviewed replica maintenance and reversible marker write."""

import math
import re
from collections.abc import Mapping
from typing import Any


class ReplicaGateError(ValueError):
    """Evidence or an exact benchmark-only operation requires review."""


def run_identity(run_id: str) -> None:
    if not isinstance(run_id, str) or not re.fullmatch(
        r"align-[0-9]{8}T[0-9]{6}Z", run_id
    ):
        raise ReplicaGateError("Invalid maintenance run.")


def maintenance_receipt(
    observations: Mapping[str, Any],
    run_id: str,
    now: float,
    *,
    primary_preflight_passed: bool,
) -> dict[str, bool]:
    """Accept recent same-run observations, never caller-supplied success flags."""
    run_identity(run_id)
    if not math.isfinite(now) or primary_preflight_passed is not True:
        raise ReplicaGateError("Primary preflight is not verified.")
    roles = {"edge-app-01", "edge-app-02", "ops-01", "db-primary"}
    if set(observations) != roles:
        raise ReplicaGateError("A maintenance participant is missing.")
    for role in roles:
        item = observations[role]
        if not isinstance(item, dict):
            raise ReplicaGateError("Invalid maintenance observation.")
        timestamp = item.get("observed_epoch")
        if (
            item.get("status") != "PASS"
            or item.get("run_id") != run_id
            or item.get("role") != role
            or item.get("identity_verified") is not True
            or not isinstance(timestamp, (int, float))
            or isinstance(timestamp, bool)
            or not math.isfinite(timestamp)
            or not -2 <= now - timestamp <= 300
        ):
            raise ReplicaGateError("Stale, unknown or mismatched participant.")
        if role.startswith("edge-"):
            required = {"blocked": True, "requests_drained": True, "http_status": 503}
        elif role == "ops-01":
            required = {
                "lock_owned": True,
                "backup_timers_paused": True,
                "active_backups": 0,
            }
        else:
            required = {
                "writers_paused": True,
                "active_transactions": 0,
                "unexpected_sessions": 0,
                "enabled_events": 0,
            }
        if any(
            item.get(key) != value or type(item.get(key)) is not type(value)
            for key, value in required.items()
        ):
            raise ReplicaGateError("The writer or backup barrier is not verified.")
    return dict.fromkeys(
        (
            "both_ingresses_blocked",
            "requests_drained",
            "backup_timers_paused",
            "source_ddl_and_writers_paused",
            "primary_preflight_passed",
            "project_operation_lock_held",
        ),
        True,
    )


def marker_value(run_id: str) -> str:
    run_identity(run_id)
    return f"replication-check:{run_id}"


def marker_sql(menu_id: int, expected: str, replacement: str) -> str:
    """Exactly one benchmark row, byte-exact predicate and UTF-8 hex literals."""
    if type(menu_id) is not int or not 0 < menu_id < 2**64:
        raise ReplicaGateError("Invalid marker row.")
    if (
        not isinstance(expected, str)
        or not isinstance(replacement, str)
        or len(expected) > 500
        or len(replacement) > 500
        or "\x00" in expected + replacement
        or expected == replacement
    ):
        raise ReplicaGateError("Invalid marker value or no-op.")
    try:
        before, after = (
            value.encode("utf-8").hex() for value in (expected, replacement)
        )
    except UnicodeError:
        raise ReplicaGateError("Invalid UTF-8 marker.") from None
    return (
        "UPDATE campus_meals_bench.menus SET description="
        f"CONVERT(X'{after}' USING utf8mb4) WHERE id={menu_id} "
        f"AND BINARY description=BINARY CONVERT(X'{before}' USING utf8mb4);\n"
        "SELECT ROW_COUNT();\n"
    )
