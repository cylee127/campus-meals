"""Pure, fail-closed checks for the reviewed two-database clock maintenance.

This module never opens files, launches processes, or connects to a service.
The caller owns identity checks, private snapshots, commands and durable state.
"""

import hashlib
import ipaddress
import math
import re
from collections.abc import Mapping, Sequence

NTP_ADDRESS = "cloudstack_egress_firewall.project_ntp[0]"
INGRESS_MARKER = b"        location / {\n            proxy_http_version 1.1;"
MAINTENANCE_MARKER = b"            # campus-meals clock maintenance\n"


class GuardRejected(ValueError):
    """The observed input does not satisfy the reviewed maintenance contract."""


def maintenance_config(original: bytes) -> bytes:
    """Insert the barrier only in the one reviewed business proxy location."""
    if (
        b"\x00" in original
        or MAINTENANCE_MARKER in original
        or original.count(INGRESS_MARKER) != 1
    ):
        raise GuardRejected("Ingress layout is not the reviewed unique layout.")
    replacement = (
        b"        location / {\n"
        + MAINTENANCE_MARKER
        + b"            return 503;\n            proxy_http_version 1.1;"
    )
    return original.replace(INGRESS_MARKER, replacement, 1)


def restore_ingress(current: bytes, original: bytes) -> bytes:
    """Return the exact stored bytes, refusing to overwrite unrelated changes."""
    if current not in {original, maintenance_config(original)}:
        raise GuardRejected("Ingress changed outside this maintenance operation.")
    return original


def _object(value: object, field: str) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise GuardRejected(f"Malformed {field} object.")
    return {str(key): item for key, item in value.items()}


def _list(value: object, field: str) -> list[object]:
    if not isinstance(value, list):
        raise GuardRejected(f"Malformed {field} list.")
    return list(value)


def _has_unknown(value: object) -> bool:
    if isinstance(value, dict):
        return any(_has_unknown(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_unknown(item) for item in value)
    if value is False or value is None:
        return False
    return True


def _sources(values: Sequence[str], count: int) -> set[str]:
    if isinstance(values, (str, bytes)) or len(values) != count:
        raise GuardRejected("Unexpected NTP source count.")
    result = set(values)
    if len(result) != count:
        raise GuardRejected("NTP sources must be distinct.")
    for value in result:
        try:
            parsed = ipaddress.IPv4Network(value, strict=True)
        except (ValueError, TypeError):
            raise GuardRejected("NTP sources must be IPv4 /32 values.") from None
        if parsed.prefixlen != 32 or str(parsed) != value:
            raise GuardRejected("NTP sources must be canonical IPv4 /32 values.")
    return result


def _rule_sources(rule: Mapping[str, object], count: int) -> set[str]:
    values = _list(rule.get("cidr_list"), "NTP cidr_list")
    if not all(isinstance(value, str) for value in values):
        raise GuardRejected("NTP source values must be strings.")
    return _sources([str(value) for value in values], count)


def _approved_computed_fields(
    resource: Mapping[str, object], change: Mapping[str, object]
) -> set[str]:
    """Recognize only provider 0.5.0's reviewed UDP rule recreation metadata.

    Its schema computes uuids and optional ICMP defaults for every rule. UDP
    creation sends neither ICMP parameter. Source changes recreate the concrete
    rule, making exactly these fields unknown; network, protocol and ports must
    remain known and are independently checked below.
    """
    unknown = change.get("after_unknown", {})
    if not _has_unknown(unknown):
        return set()
    if (
        resource.get("address") != NTP_ADDRESS
        or resource.get("provider_name")
        != "registry.terraform.io/cloudstack/cloudstack"
    ):
        raise GuardRejected("Unknown planned values require review.")
    unknown_object = _object(unknown, "unknown metadata")
    unknown_rules = _list(unknown_object.get("rule"), "unknown NTP rules")
    if len(unknown_rules) != 1 or _has_unknown(
        {k: v for k, v in unknown_object.items() if k != "rule"}
    ):
        raise GuardRejected("Unknown values extend beyond reviewed NTP metadata.")
    fields = {"uuids", "icmp_type", "icmp_code"}
    unknown_rule = _object(unknown_rules[0], "unknown NTP rule")
    if any(unknown_rule.get(field) is not True for field in fields) or _has_unknown(
        {k: v for k, v in unknown_rule.items() if k not in fields}
    ):
        raise GuardRejected("Unknown NTP fields differ from provider metadata.")
    before = _object(change.get("before"), "NTP before")
    after = _object(change.get("after"), "NTP after")
    old_rules = _list(before.get("rule"), "NTP before rule")
    new_rules = _list(after.get("rule"), "NTP after rule")
    if len(old_rules) != 1 or len(new_rules) != 1:
        raise GuardRejected("Computed metadata requires one reviewed rule.")
    old = _object(old_rules[0], "old NTP rule")
    new = _object(new_rules[0], "new NTP rule")
    if any(new.get(field) is not None for field in fields):
        raise GuardRejected("Unknown metadata must have absent or null planned values.")
    if any(
        type(old.get(field)) is not int or old[field] != 0
        for field in fields - {"uuids"}
    ):
        raise GuardRejected("Only unused zero ICMP defaults are reviewed.")
    identifiers = _object(old.get("uuids"), "old computed rule identifiers")
    if (
        set(identifiers) != {"123"}
        or not isinstance(identifiers["123"], str)
        or not identifiers["123"]
    ):
        raise GuardRejected("Computed identifiers must describe only UDP port 123.")
    return fields


def validate_ntp_plan(
    plan: Mapping[str, object],
    *,
    network_id: str,
    base_sources: Sequence[str],
    db_sources: Sequence[str],
) -> dict[str, object]:
    """Allow one in-place 3-to-5 source expansion and no other resource change."""
    if not network_id or plan.get("errored") is True:
        raise GuardRejected("Plan failed or the reviewed network is absent.")
    base = _sources(base_sources, 3)
    added = _sources(db_sources, 2)
    if base.intersection(added):
        raise GuardRejected("DB sources overlap existing NTP sources.")
    for raw in _list(plan.get("resource_drift", []), "resource_drift"):
        drift = _object(raw, "resource drift")
        change = _object(drift.get("change"), "resource drift change")
        if change.get("actions") != ["no-op"]:
            raise GuardRejected("Resource drift requires a separate review.")
    target: dict[str, object] | None = None
    computed_fields: set[str] = set()
    addresses: set[str] = set()
    for raw in _list(plan.get("resource_changes"), "resource_changes"):
        resource = _object(raw, "resource change")
        address = resource.get("address")
        if not isinstance(address, str) or not address or address in addresses:
            raise GuardRejected("Missing or duplicate resource address.")
        addresses.add(address)
        change = _object(resource.get("change"), "resource change body")
        allowed_computed_fields = _approved_computed_fields(resource, change)
        if change.get("replace_paths"):
            raise GuardRejected("Resource replacement is forbidden.")
        if address == NTP_ADDRESS:
            if change.get("actions") != ["update"]:
                raise GuardRejected("The NTP resource must have one update action.")
            target = change
            computed_fields = allowed_computed_fields
        elif change.get("actions") != ["no-op"] or change.get("before") != change.get(
            "after"
        ):
            raise GuardRejected("A resource outside the NTP rule would change.")
    if target is None:
        raise GuardRejected("The reviewed NTP resource update is missing.")
    before = _object(target.get("before"), "NTP before")
    after = _object(target.get("after"), "NTP after")
    for state in (before, after):
        if state.get("network_id") != network_id or state.get("managed") is not False:
            raise GuardRejected("NTP network or managed scope differs from review.")
    if {k: v for k, v in before.items() if k != "rule"} != {
        k: v for k, v in after.items() if k != "rule"
    }:
        raise GuardRejected("A non-rule NTP attribute would change.")
    old_rules = _list(before.get("rule"), "NTP before rule")
    new_rules = _list(after.get("rule"), "NTP after rule")
    if len(old_rules) != 1 or len(new_rules) != 1:
        raise GuardRejected("Exactly one NTP rule must exist before and after.")
    old = _object(old_rules[0], "old NTP rule")
    new = _object(new_rules[0], "new NTP rule")
    for rule in (old, new):
        if rule.get("protocol") != "udp" or rule.get("ports") != ["123"]:
            raise GuardRejected("Only UDP destination port 123 is reviewed.")
    ignored_fields = {"cidr_list"} | computed_fields
    if {k: v for k, v in old.items() if k not in ignored_fields} != {
        k: v for k, v in new.items() if k not in ignored_fields
    }:
        raise GuardRejected("A rule attribute other than sources would change.")
    if _rule_sources(old, 3) != base or _rule_sources(new, 5) != base | added:
        raise GuardRejected("NTP source expansion differs from the reviewed hosts.")
    return {
        "address": NTP_ADDRESS,
        "add": 0,
        "change": 1,
        "replace": 0,
        "destroy": 0,
        "before_sources": 3,
        "after_sources": 5,
        "reviewed_computed_fields": sorted(computed_fields),
    }


def _integer(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise GuardRejected(f"Invalid {field}.")
    if isinstance(value, str) and (
        not value or not value.isascii() or not value.isdigit()
    ):
        raise GuardRejected(f"Invalid {field}.")
    number = int(value)
    if number < 0:
        raise GuardRejected(f"Invalid {field}.")
    return number


def require_replica_caught_up(
    primary: Mapping[str, object], replica: Mapping[str, object]
) -> None:
    """Require actual executed coordinates and healthy threads, not lag alone."""
    filename = primary.get("File")
    if (
        not isinstance(filename, str)
        or not filename
        or any(c.isspace() for c in filename)
    ):
        raise GuardRejected("Primary binlog filename is invalid.")
    position = _integer(primary.get("Position"), "primary binlog position")
    if position < 4:
        raise GuardRejected("Primary binlog position is invalid.")
    if (
        replica.get("Slave_IO_Running") != "Yes"
        or replica.get("Slave_SQL_Running") != "Yes"
    ):
        raise GuardRejected("Both replica threads must be running.")
    for field in ("Last_IO_Errno", "Last_SQL_Errno", "Seconds_Behind_Master"):
        if _integer(replica.get(field), field) != 0:
            raise GuardRejected("Replication is not healthy and caught up.")
    for field in ("Last_IO_Error", "Last_SQL_Error"):
        if replica.get(field) != "":
            raise GuardRejected("Replication reports an error or missing error status.")
    if (
        replica.get("Relay_Master_Log_File") != filename
        or _integer(replica.get("Exec_Master_Log_Pos"), "executed binlog position")
        < position
    ):
        raise GuardRejected("Replica has not executed the primary cutoff position.")


def _finite(value: float, field: str, *, minimum: float = 0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GuardRejected(f"Invalid {field}.")
    number = float(value)
    if not math.isfinite(number) or number < minimum:
        raise GuardRejected(f"Invalid {field}.")
    return number


def clock_barrier(timestamps: Sequence[float], *, safety_margin: float = 2) -> float:
    """Find the old-time boundary; inputs exclude intentional future expirations."""
    if not timestamps:
        raise GuardRejected("At least one pre-correction timestamp is required.")
    margin = _finite(safety_margin, "clock safety margin")
    latest = max(
        _finite(value, "pre-correction timestamp", minimum=1) for value in timestamps
    )
    return _finite(latest + margin, "clock barrier", minimum=1)


def barrier_remaining(
    target_epoch: float,
    current_epoch: float,
    *,
    started_monotonic: float,
    now_monotonic: float,
    timeout: float,
) -> float:
    """Return wall-clock wait while enforcing a clock-step-independent deadline."""
    target = _finite(target_epoch, "clock barrier", minimum=1)
    current = _finite(current_epoch, "current timestamp", minimum=1)
    start = _finite(started_monotonic, "monotonic start")
    now = _finite(now_monotonic, "monotonic observation")
    limit = _finite(timeout, "monotonic timeout")
    if limit <= 0 or now < start or now - start >= limit:
        raise GuardRejected(
            "Clock barrier deadline expired or monotonic time is invalid."
        )
    return max(0.0, target - current)


def verify_counter_only_schema(
    before_sha256: str,
    current_schema: bytes,
    counter_index: int,
    previous_counter: int,
    current_max_id: int,
) -> dict[str, object]:
    """Prove a raw schema differs only at one safe AUTO_INCREMENT reservation.

    ``counter_index`` is zero-based among exact uppercase AUTO_INCREMENT=n
    occurrences. The caller must separately prove row hashes/counts unchanged
    and supply MAX(id) from the corresponding table. No SQL is executed here.
    """
    if not re.fullmatch(r"[0-9a-f]{64}", before_sha256):
        raise GuardRejected("The original schema SHA-256 is invalid.")
    if (
        not isinstance(current_schema, bytes)
        or not current_schema
        or b"\0" in current_schema
    ):
        raise GuardRejected("The current schema must be nonempty bytes without NUL.")
    if type(counter_index) is not int or counter_index < 0:
        raise GuardRejected("The selected AUTO_INCREMENT index is invalid.")
    maximum = (1 << 64) - 1
    if (
        type(previous_counter) is not int
        or not 1 <= previous_counter <= maximum
        or type(current_max_id) is not int
        or not 0 <= current_max_id < maximum
    ):
        raise GuardRejected("AUTO_INCREMENT or maximum row ID is invalid.")
    counters = list(re.finditer(rb"\bAUTO_INCREMENT=([0-9]+)\b", current_schema))
    if counter_index >= len(counters):
        raise GuardRejected("The selected AUTO_INCREMENT occurrence is absent.")
    selected = counters[counter_index]
    value_bytes = selected.group(1)
    current_counter = int(value_bytes)
    if (
        str(current_counter).encode("ascii") != value_bytes
        or not 1 <= current_counter <= maximum
    ):
        raise GuardRejected("The observed AUTO_INCREMENT value is invalid.")
    if current_counter <= current_max_id:
        raise GuardRejected("AUTO_INCREMENT does not exceed the actual maximum row ID.")
    restored = (
        current_schema[: selected.start(1)]
        + str(previous_counter).encode("ascii")
        + current_schema[selected.end(1) :]
    )
    if hashlib.sha256(restored).hexdigest() != before_sha256:
        raise GuardRejected(
            "Schema changes extend beyond the reviewed counter reservation."
        )
    return {
        "counter_only_verified": True,
        "counter_index": counter_index,
        "counter_occurrences": len(counters),
        "previous_counter": previous_counter,
        "current_counter": current_counter,
        "current_max_id": current_max_id,
        "counter_above_max_id": True,
        "restored_schema_sha256_matches": True,
        "current_schema_sha256": hashlib.sha256(current_schema).hexdigest(),
        "schema_bytes_changed": current_counter != previous_counter,
        "row_preservation_requires_separate_verification": True,
    }
