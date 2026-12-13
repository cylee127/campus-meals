import copy
import math
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from deploy.p8.conditions import (
    backup_due,
    build_conditions,
    build_growth_conditions,
    compare_conditions,
    compare_growth_conditions,
    current_day,
    operation_lock,
    validate_baseline,
    validate_conditions,
    validate_profile,
)


@pytest.fixture
def baseline() -> dict[str, Any]:
    return {
        "format": 1,
        "profile": "benchmark",
        "database": "campus_meals_bench",
        "service_date": current_day().isoformat(),
        "snapshot_sha256": "1" * 64,
        "ledger_sha256": "2" * 64,
        "schema_sha256": "3" * 64,
        "students": 1000,
        "historical_orders": 100000,
        "historical_events": 400000,
    }


@pytest.fixture
def conditions(baseline: dict[str, Any]) -> dict[str, Any]:
    return build_conditions(baseline, image_id="sha256:" + "4" * 64, cache_ttl_ms=5000)


def test_same_restored_baseline_is_comparable(conditions: dict[str, Any]) -> None:
    assert compare_conditions(conditions, copy.deepcopy(conditions)) == []


@pytest.mark.parametrize(
    "profile",
    ["", "campus_meals", "WORK", "benchmark;DROP DATABASE campus_meals", "../work"],
)
def test_arbitrary_database_or_profile_is_refused(profile: str) -> None:
    with pytest.raises(ValueError):
        validate_profile(profile)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("profile", "work"),
        ("database", "campus_meals"),
        ("students", 999),
        ("historical_orders", 100001),
        ("historical_events", 399999),
        ("snapshot_sha256", "bad"),
        ("format", True),
        ("extra-secret", "do-not-export"),
    ],
)
def test_wrong_or_incomplete_baseline_is_refused(
    baseline: dict[str, Any], field: str, value: Any
) -> None:
    baseline[field] = value
    with pytest.raises(ValueError):
        validate_baseline(baseline)


def test_midnight_requires_a_new_baseline(baseline: dict[str, Any]) -> None:
    original = date.fromisoformat(baseline["service_date"])
    with pytest.raises(ValueError, match="business day"):
        validate_baseline(baseline, today=original + timedelta(days=1))


@pytest.mark.parametrize(
    "change", ["data", "schema", "cache_ttl", "backup_phase", "workload_seed"]
)
def test_hidden_comparison_changes_are_refused(
    conditions: dict[str, Any], change: str
) -> None:
    second = copy.deepcopy(conditions)
    if change == "data":
        second["baseline"]["ledger_sha256"] = "5" * 64
    elif change == "schema":
        second["baseline"]["schema_sha256"] = second["schema_sha256"] = "5" * 64
    elif change == "cache_ttl":
        second["cache"]["ttl_ms"] = 1000
    elif change == "backup_phase":
        second["backup"]["phase_seconds"] = 100
    else:
        second["workload"]["seed"] += 1
    with pytest.raises(ValueError, match="Unplanned"):
        compare_conditions(conditions, second)


@pytest.mark.parametrize("change", ["app_count", "cache.enabled", "image_id"])
def test_only_declared_experiment_factor_may_change(
    conditions: dict[str, Any], change: str
) -> None:
    second = copy.deepcopy(conditions)
    if change == "cache.enabled":
        second["cache"]["enabled"] = False
    elif change == "app_count":
        second["app_count"] = 3
    else:
        second["image_id"] = "sha256:" + "6" * 64
    with pytest.raises(ValueError):
        compare_conditions(conditions, second)
    assert compare_conditions(
        conditions, second, allowed_changes=frozenset({change})
    ) == [change]


def test_replication_and_backup_cannot_be_waived(conditions: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="cannot be waived"):
        compare_conditions(
            conditions, conditions, allowed_changes=frozenset({"backup.required"})
        )
    for name in ("replication", "backup"):
        candidate = copy.deepcopy(conditions)
        candidate[name]["required"] = False
        with pytest.raises(ValueError):
            validate_conditions(candidate)


def test_backup_phase_is_reproducible_without_claiming_wall_clock_wait() -> None:
    first = [tick for tick in range(1001) if backup_due(tick, phase_seconds=60)]
    second = [tick for tick in range(1001) if backup_due(tick, phase_seconds=60)]
    assert first == second == [60, 360, 660, 960]
    assert not backup_due(59, phase_seconds=60)


def test_reset_and_transition_cannot_overlap(tmp_path: Path) -> None:
    path = tmp_path / "operation.lock"
    with operation_lock(path):
        with pytest.raises(FileExistsError):
            with operation_lock(path):
                pytest.fail("Concurrent mutation was accepted.")
    assert not path.exists()


def test_stale_lock_is_preserved_for_review(tmp_path: Path) -> None:
    path = tmp_path / "operation.lock"
    path.write_text("previous-process")
    with pytest.raises(FileExistsError):
        with operation_lock(path):
            pytest.fail("Stale lock was ignored.")
    assert path.read_text() == "previous-process"


@pytest.mark.parametrize("value", [None, [], True, 1, "not-an-object"])
def test_non_object_json_is_rejected_with_a_validation_error(value: Any) -> None:
    with pytest.raises(ValueError):
        validate_baseline(value)
    with pytest.raises(ValueError):
        validate_conditions(value)


@pytest.mark.parametrize(
    "field,value",
    [
        ("measurement_seconds", math.nan),
        ("measurement_seconds", math.inf),
        ("measurement_seconds", 600.0),
        ("measurement_seconds", "600"),
        ("measurement_seconds", None),
        ("warmup_seconds", 120.0),
        ("seed", True),
        ("target_rps", 10.0),
        ("target_rps", 0),
        ("active_students", 250),
        ("active_students", 1000.0),
    ],
)
def test_workload_fields_use_finite_integer_contracts(
    conditions: dict[str, Any], field: str, value: Any
) -> None:
    conditions["workload"][field] = value
    with pytest.raises(ValueError):
        validate_conditions(conditions)


@pytest.mark.parametrize("field", ["interval_seconds", "retain_latest", "retain_days"])
def test_backup_numbers_are_not_coerced_from_json_floats(
    conditions: dict[str, Any], field: str
) -> None:
    conditions["backup"][field] = float(conditions["backup"][field])
    with pytest.raises(ValueError):
        validate_conditions(conditions)


def test_replication_required_is_an_actual_boolean(conditions: dict[str, Any]) -> None:
    conditions["replication"]["required"] = 1
    with pytest.raises(ValueError):
        validate_conditions(conditions)


def test_request_mix_does_not_coerce_float_percentages(
    conditions: dict[str, Any],
) -> None:
    conditions["workload"]["mix_percent"]["menu"] = 70.0
    with pytest.raises(ValueError):
        validate_conditions(conditions)


def test_growth_rate_and_participating_students_are_explicit_changes(
    conditions: dict[str, Any],
) -> None:
    growth = copy.deepcopy(conditions)
    growth["workload"].update(target_rps=100, active_students=1000)
    with pytest.raises(ValueError, match="Unplanned"):
        compare_conditions(conditions, growth)
    assert compare_conditions(
        conditions,
        growth,
        allowed_changes=frozenset({"workload.target_rps", "workload.active_students"}),
    ) == ["workload.active_students", "workload.target_rps"]
    scale = copy.deepcopy(growth)
    scale["app_count"] = 3
    assert compare_conditions(
        growth, scale, allowed_changes=frozenset({"app_count"})
    ) == ["app_count"]


@pytest.fixture
def two_apps(baseline: dict[str, Any]) -> dict[str, Any]:
    return build_conditions(
        baseline,
        image_id="sha256:" + "4" * 64,
        cache_ttl_ms=2000,
        seed=731,
        target_rps=100,
        active_students=1000,
    )


@pytest.mark.parametrize(
    ("trial", "seconds"), [("growth-1", 600), ("growth-2", 600), ("growth-3", 1800)]
)
def test_growth_compares_without_changing_duration(
    two_apps: dict[str, Any], trial: str, seconds: int
) -> None:
    from scenarios.formal import limits

    old = copy.deepcopy(two_apps)
    candidate = build_growth_conditions(
        two_apps,
        two_apps["baseline"],
        trial=trial,
        image_id=two_apps["image_id"],
        cache_ttl_ms=2000,
    )
    assert compare_growth_conditions(two_apps, candidate, trial=trial) == ["app_count"]
    assert (
        candidate["workload"]["measurement_seconds"]
        == seconds
        == limits(trial)["minutes"] * 60
    )
    assert two_apps == old
    if seconds == 1800:
        with pytest.raises(ValueError, match="measurement_seconds"):
            compare_conditions(
                two_apps, candidate, allowed_changes=frozenset({"app_count"})
            )


@pytest.mark.parametrize(
    ("section", "key", "value"),
    [
        ("workload", "seed", 20261203),
        ("workload", "target_rps", 50),
        ("workload", "active_students", 100),
        ("workload", "measurement_seconds", 600),
        ("backup", "phase_seconds", 1),
        ("cache", "enabled", False),
        ("cache", "ttl_ms", 2500),
        ("baseline", "snapshot_sha256", "6" * 64),
        ("baseline", "ledger_sha256", "7" * 64),
    ],
)
def test_growth_rejects_changed_conditions(
    two_apps: dict[str, Any], section: str, key: str, value: Any
) -> None:
    candidate = build_growth_conditions(
        two_apps,
        two_apps["baseline"],
        trial="growth-3",
        image_id=two_apps["image_id"],
        cache_ttl_ms=2000,
    )
    candidate[section][key] = value
    with pytest.raises(ValueError):
        compare_growth_conditions(two_apps, candidate, trial="growth-3")
    if section != "baseline":
        two_apps[section][key] = value
        with pytest.raises(ValueError):
            compare_growth_conditions(two_apps, candidate, trial="growth-3")


def test_growth_refuses_unapproved_trial_or_image(two_apps: dict[str, Any]) -> None:
    for trial, image in (
        ("growth-4", two_apps["image_id"]),
        ("growth-1", "sha256:" + "9" * 64),
    ):
        with pytest.raises(ValueError):
            build_growth_conditions(
                two_apps,
                two_apps["baseline"],
                trial=trial,
                image_id=image,
                cache_ttl_ms=2000,
            )


def test_lock_rejects_a_redirected_parent_before_creating_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = Path.is_symlink
    monkeypatch.setattr(
        Path, "is_symlink", lambda path: path.name == "redirected" or real(path)
    )
    path = tmp_path / "redirected" / "lock"
    with pytest.raises(ValueError, match="links or junctions"):
        with operation_lock(path):
            pytest.fail("Redirected lock parent was accepted.")
    assert not path.parent.exists()


def test_lock_cleanup_preserves_an_unexpected_replacement(tmp_path: Path) -> None:
    path = tmp_path / "lock"
    replacement = tmp_path / "replacement"
    replacement.write_text("another-operation")
    with pytest.raises(ValueError, match="replaced"):
        with operation_lock(path):
            path.unlink()
            replacement.replace(path)
    assert path.read_text() == "another-operation"
