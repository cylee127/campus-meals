"""Allowlisted benchmark conditions and a shared, fail-closed operation lock."""

import json
import os
import re
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

PROFILES = {"work": "campus_meals", "benchmark": "campus_meals_bench"}
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
KST = timezone(timedelta(hours=9))
CORNERS = ("51장국밥", "경성카츠", "포포 420", "광뚝", "비비고고")


def validate_profile(value: str) -> str:
    if not isinstance(value, str) or value not in PROFILES:
        raise ValueError("Select the explicit work or benchmark profile.")
    return PROFILES[value]


def digest(value: Any) -> str:
    if not isinstance(value, str) or not SHA256.fullmatch(value):
        raise ValueError("Expected a SHA-256 digest.")
    return value


def current_day() -> date:
    return datetime.now(KST).date()


def canonical_file(path: Path) -> Path:
    """Reject redirected state paths before creating their owned parent directory."""
    for candidate in (path, *path.parents):
        if candidate.is_symlink() or candidate.is_junction():
            raise ValueError(
                "Operation state paths cannot traverse links or junctions."
            )
    path.parent.mkdir(parents=True, exist_ok=True)
    for candidate in (path, *path.parents):
        if candidate.is_symlink() or candidate.is_junction():
            raise ValueError(
                "Operation state paths cannot traverse links or junctions."
            )
    return path.parent.resolve(strict=True) / path.name


@contextmanager
def operation_lock(path: Path) -> Iterator[None]:
    """Reset and profile changes share this lock; stale locks require review."""
    path = canonical_file(path)
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    identity = os.fstat(descriptor)
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as stream:
            stream.write(str(os.getpid()))
            stream.flush()
            os.fsync(stream.fileno())
        yield
    finally:
        if path.exists() or path.is_symlink():
            current = path.stat(follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (identity.st_dev, identity.st_ino):
                raise ValueError(
                    "The operation lock was replaced; preserve it for review."
                )
            path.unlink()


def validate_baseline(value: Mapping[str, Any], *, today: date | None = None) -> None:
    required = {
        "format",
        "profile",
        "database",
        "service_date",
        "snapshot_sha256",
        "ledger_sha256",
        "schema_sha256",
        "students",
        "historical_orders",
        "historical_events",
    }
    if (
        not isinstance(value, Mapping)
        or not required <= value.keys()
        or set(value) - required - {"snapshot_id"}
    ):
        raise ValueError("Invalid benchmark baseline metadata.")
    if type(value["format"]) is not int or value["format"] != 1:
        raise ValueError("Unsupported baseline format.")
    if value["profile"] != "benchmark" or value["database"] != PROFILES["benchmark"]:
        raise ValueError("Only the benchmark database may be reset.")
    if not isinstance(value["service_date"], str):
        raise ValueError("A fixed benchmark business day is required.")
    day = date.fromisoformat(value["service_date"])
    if day.isoformat() != value["service_date"] or day != (today or current_day()):
        raise ValueError(
            "The benchmark business day has changed; prepare a new baseline."
        )
    for name in ("snapshot_sha256", "ledger_sha256", "schema_sha256"):
        digest(value[name])
    for key, expected in (
        ("students", 1000),
        ("historical_orders", 100000),
        ("historical_events", 400000),
    ):
        if type(value[key]) is not int or value[key] != expected:
            raise ValueError("The approved synthetic dataset is incomplete.")
    if "snapshot_id" in value and (
        not isinstance(value["snapshot_id"], str)
        or not re.fullmatch(
            r"snapshot-[0-9]{8}T[0-9]{6}Z-[A-Za-z0-9]{6}", value["snapshot_id"]
        )
    ):
        raise ValueError("Invalid snapshot identifier.")


def build_conditions(
    baseline: Mapping[str, Any],
    *,
    image_id: str,
    cache_ttl_ms: int,
    app_count: int = 2,
    seed: int = 20261203,
    target_rps: int = 10,
    active_students: int = 100,
    measurement_seconds: int = 600,
) -> dict[str, Any]:
    validate_baseline(baseline)
    value: dict[str, Any] = {
        "format": 1,
        "profile": "benchmark",
        "database": PROFILES["benchmark"],
        "image_id": image_id,
        "schema_sha256": baseline["schema_sha256"],
        "baseline": dict(baseline),
        "selected_corners": list(CORNERS),
        "app_count": app_count,
        "cache": {
            "enabled": True,
            "ttl_ms": cache_ttl_ms,
            "reset": "benchmark-namespace-only",
        },
        "replication": {
            "schemas": list(PROFILES.values()),
            "binlog_format": "ROW",
            "required": True,
        },
        "backup": {
            "required": True,
            "interval_seconds": 300,
            "phase_seconds": 0,
            "retain_latest": 3,
            "retain_days": 2,
        },
        "workload": {
            "seed": seed,
            "target_rps": target_rps,
            "active_students": active_students,
            "mix_percent": {"menu": 70, "order": 20, "history": 10},
            "warmup_seconds": 120,
            "measurement_seconds": measurement_seconds,
        },
        "comparison_boundary": "before-login-and-warmup",
    }
    validate_conditions(value)
    return value


def validate_conditions(value: Mapping[str, Any], *, today: date | None = None) -> None:
    required = {
        "format",
        "profile",
        "database",
        "image_id",
        "schema_sha256",
        "baseline",
        "selected_corners",
        "app_count",
        "cache",
        "replication",
        "backup",
        "workload",
        "comparison_boundary",
    }
    if (
        not isinstance(value, Mapping)
        or set(value) != required
        or type(value["format"]) is not int
        or value["format"] != 1
    ):
        raise ValueError("Unexpected condition manifest fields.")
    if value["profile"] != "benchmark" or value["database"] != PROFILES["benchmark"]:
        raise ValueError("Condition manifests are for the benchmark profile only.")
    if not isinstance(value["image_id"], str) or not re.fullmatch(
        r"sha256:[0-9a-f]{64}", value["image_id"]
    ):
        raise ValueError("Record the immutable runtime image ID.")
    digest(value["schema_sha256"])
    baseline = value["baseline"]
    if not isinstance(baseline, dict):
        raise ValueError("Missing baseline manifest.")
    validate_baseline(baseline, today=today)
    if baseline["schema_sha256"] != value["schema_sha256"]:
        raise ValueError("The baseline schema differs from the runtime schema.")
    if value["selected_corners"] != list(CORNERS):
        raise ValueError("The five selected food corners must stay fixed.")
    if type(value["app_count"]) is not int or value["app_count"] not in {2, 3}:
        raise ValueError("Only two or three benchmark apps are supported.")
    cache = value["cache"]
    if (
        not isinstance(cache, dict)
        or set(cache) != {"enabled", "ttl_ms", "reset"}
        or type(cache["enabled"]) is not bool
        or type(cache["ttl_ms"]) is not int
        or not 0 < cache["ttl_ms"] <= 5000
        or cache["reset"] != "benchmark-namespace-only"
    ):
        raise ValueError("Invalid cache boundary or TTL.")
    replication = value["replication"]
    if (
        not isinstance(replication, dict)
        or set(replication) != {"schemas", "binlog_format", "required"}
        or replication["schemas"] != list(PROFILES.values())
        or replication["binlog_format"] != "ROW"
        or replication["required"] is not True
    ):
        raise ValueError("Both databases must have ROW replication enabled.")
    backup = value["backup"]
    if (
        not isinstance(backup, dict)
        or set(backup)
        != {
            "required",
            "interval_seconds",
            "phase_seconds",
            "retain_latest",
            "retain_days",
        }
        or backup["required"] is not True
        or any(
            type(backup[key]) is not int
            for key in (
                "interval_seconds",
                "retain_latest",
                "retain_days",
                "phase_seconds",
            )
        )
        or backup["interval_seconds"] != 300
        or backup["retain_latest"] != 3
        or backup["retain_days"] != 2
        or not 0 <= backup["phase_seconds"] < 300
    ):
        raise ValueError("The five-minute backup policy and phase must be explicit.")
    workload = value["workload"]
    if (
        not isinstance(workload, dict)
        or set(workload)
        != {
            "seed",
            "target_rps",
            "active_students",
            "mix_percent",
            "warmup_seconds",
            "measurement_seconds",
        }
        or type(workload["seed"]) is not int
        or type(workload["target_rps"]) is not int
        or workload["target_rps"] not in {10, 25, 50, 100}
        or type(workload["active_students"]) is not int
        or workload["active_students"] not in {100, 1000}
        or not isinstance(workload["mix_percent"], dict)
        or any(type(amount) is not int for amount in workload["mix_percent"].values())
        or workload["mix_percent"] != {"menu": 70, "order": 20, "history": 10}
        or type(workload["warmup_seconds"]) is not int
        or workload["warmup_seconds"] != 120
        or type(workload["measurement_seconds"]) is not int
        or workload["measurement_seconds"] < 600
    ):
        raise ValueError("Invalid benchmark workload or warmup definition.")
    if value["comparison_boundary"] != "before-login-and-warmup":
        raise ValueError("Compare restored snapshots before login and warmup writes.")


def compare_conditions(
    left: Mapping[str, Any],
    right: Mapping[str, Any],
    *,
    allowed_changes: frozenset[str] = frozenset(),
    today: date | None = None,
) -> list[str]:
    """Reject unplanned confounders; timestamps/run IDs belong outside conditions."""
    if not allowed_changes <= {
        "app_count",
        "cache.enabled",
        "image_id",
        "workload.target_rps",
        "workload.active_students",
    }:
        raise ValueError("Data, replication and backup differences cannot be waived.")
    validate_conditions(left, today=today)
    validate_conditions(right, today=today)

    def flatten(value: Mapping[str, Any], prefix: str = "") -> dict[str, str]:
        out: dict[str, str] = {}
        for key, item in value.items():
            name = prefix + key
            if isinstance(item, dict):
                out.update(flatten(item, name + "."))
            else:
                out[name] = json.dumps(item, sort_keys=True, ensure_ascii=True)
        return out

    first, second = flatten(left), flatten(right)
    differences = sorted(
        key for key in first.keys() | second.keys() if first.get(key) != second.get(key)
    )
    if set(differences) - allowed_changes:
        raise ValueError(
            "Unplanned benchmark condition differences: " + ", ".join(differences)
        )
    return differences


def _growth_duration(trial: str) -> int:
    # Controller-side policy, independent of the executable load generator.
    if trial not in {"growth-1", "growth-2", "growth-3"}:
        raise ValueError("Select a reviewed three-app trial.")
    return 1800 if trial == "growth-3" else 600


def compare_growth_conditions(
    reference: Mapping[str, Any],
    candidate: Mapping[str, Any],
    *,
    trial: str,
) -> list[str]:
    """Compare the common first 600 seconds without rewriting either manifest."""
    for value, apps, duration in (
        (reference, 2, 600),
        (candidate, 3, _growth_duration(trial)),
    ):
        validate_conditions(value)
        workload = value["workload"]
        if (
            value["app_count"] != apps
            or value["cache"]["enabled"] is not True
            or value["cache"]["ttl_ms"] != 2000
            or value["backup"]["phase_seconds"] != 0
            or workload["measurement_seconds"] != duration
            or workload["target_rps"] != 100
            or workload["active_students"] != 1000
            or workload["seed"] != 731
        ):
            raise ValueError("Unexpected growth comparison conditions.")
    common = dict(
        candidate, workload=dict(candidate["workload"], measurement_seconds=600)
    )
    return compare_conditions(
        reference, common, allowed_changes=frozenset({"app_count"})
    )


def build_growth_conditions(
    reference: Mapping[str, Any],
    baseline: Mapping[str, Any],
    *,
    trial: str,
    image_id: str,
    cache_ttl_ms: int,
) -> dict[str, Any]:
    """Bind the independently observed candidate to the two-app 100 RPS control."""
    candidate = build_conditions(
        baseline,
        image_id=image_id,
        cache_ttl_ms=cache_ttl_ms,
        app_count=3,
        seed=731,
        target_rps=100,
        active_students=1000,
        measurement_seconds=_growth_duration(trial),
    )
    compare_growth_conditions(reference, candidate, trial=trial)
    return candidate


def backup_due(elapsed_seconds: int, *, phase_seconds: int = 0) -> bool:
    if (
        type(elapsed_seconds) is not int
        or elapsed_seconds < 0
        or type(phase_seconds) is not int
        or not 0 <= phase_seconds < 300
    ):
        raise ValueError("Use a nonnegative run time and a phase within five minutes.")
    return (
        elapsed_seconds >= phase_seconds
        and (elapsed_seconds - phase_seconds) % 300 == 0
    )
