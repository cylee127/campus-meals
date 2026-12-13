"""Read-only live release evidence: immutable anchors permit legitimate new work."""

import hashlib
import json
from typing import Any

from deploy.p4.release import ReleaseError

TABLES = (
    "users",
    "sessions",
    "restaurants",
    "menus",
    "daily_inventory",
    "orders",
    "idempotency_requests",
    "order_events",
)
PROGRESS = {
    "PLACED": {"PLACED", "PREPARING", "READY", "PICKED_UP", "CANCELLED"},
    "PREPARING": {"PREPARING", "READY", "PICKED_UP"},
    "READY": {"READY", "PICKED_UP"},
    "PICKED_UP": {"PICKED_UP"},
    "CANCELLED": {"CANCELLED"},
}


def fingerprint(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    ).hexdigest()


def verify_anchors(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compare exactly the captured approved IDs, not a concurrent max-ID range.

    Newly committed orders may have lower IDs than an already captured order.
    Events, request mappings and immutable business fields of captured records
    must survive. Session expiry/logout and normal menu/stock changes are not
    misclassified as release corruption. Schema, volume and ledger remain strict.
    """
    for key in ("schema_sha256", "schema_live_sha256", "volume_identity"):
        if before.get(key) != after.get(key):
            raise ReleaseError("Live schema or database volume changed.")
    if after.get("inventory_mismatches") != 0:
        raise ReleaseError("Live inventory conservation failed.")
    for table, anchors in before["anchors"].items():
        current = after["anchors"].get(table, {})
        if any(current.get(key) != value for key, value in anchors.items()):
            raise ReleaseError("An existing immutable business anchor changed.")
    for order_id, state in before["statuses"].items():
        if after["statuses"].get(order_id) not in PROGRESS[state]:
            raise ReleaseError("An existing order made an invalid state transition.")
    return {
        "mode": "live-anchors",
        "preserved": True,
        "schema_sha256": after["schema_sha256"],
        "schema_live_sha256": after["schema_live_sha256"],
        "volume_identity": after["volume_identity"],
        "anchor_sha256": fingerprint(before["anchors"]),
        "protected_orders": len(before["statuses"]),
        "observed_orders": len(after["statuses"]),
        "inventory_mismatches": 0,
    }
