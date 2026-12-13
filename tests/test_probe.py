import json
import math
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from scenarios.probe import parse_injected_utc, recovery


def samples(start: float, count: int = 10) -> list[dict[str, Any]]:
    return [
        {"request_utc": start + i, "response_utc": start + i + 0.25, "ok": True}
        for i in range(count)
    ]


def test_first_success_uses_response_completion_at_the_goal_boundary() -> None:
    rows = samples(129.1)
    rows[0]["response_utc"] = 132.1
    result = recovery(rows, 100)
    assert result["first_request_sent_s"] == pytest.approx(29.1)
    assert result["first_of_ten_s"] == pytest.approx(32.1)
    assert result["tenth_confirmed_s"] == pytest.approx(38.35)
    assert result["goal_met"] is False


def test_ten_confirmed_waits_for_the_slowest_response_in_request_order() -> None:
    rows = samples(10)
    rows[0]["response_utc"] = 40.0
    rows[-1]["response_utc"] = 20.0
    # The input may have been written in completion order.
    rows.sort(key=lambda row: row["response_utc"])
    result = recovery(rows, 0)
    assert result["first_request_sent_s"] == 10
    assert result["first_of_ten_s"] == 40
    assert result["tenth_confirmed_s"] == 40
    assert result["goal_met"] is False


def test_success_at_exactly_thirty_seconds_meets_the_goal() -> None:
    rows = samples(29.75)
    result = recovery(rows, 0)
    assert result["first_of_ten_s"] == 30
    assert result["goal_met"] is True


def test_pre_injection_requests_do_not_supply_recovery_successes() -> None:
    rows = samples(-9, 18)
    rows[0]["ok"] = False
    result = recovery(rows, 0)
    assert result["first_of_ten_s"] is None
    assert result["failures_before_confirmed"] == 0
    assert result["goal_met"] is False
    rows.extend(samples(9, 1))
    assert recovery(rows, 0)["first_of_ten_s"] == 0.25


def test_failure_resets_streak_and_preserves_failure_count() -> None:
    rows = samples(0, 20)
    rows[9]["ok"] = False
    result = recovery(rows, 0)
    assert result["first_of_ten_s"] == 10.25
    assert result["tenth_confirmed_s"] == 19.25
    assert result["failures_before_confirmed"] == 1


@pytest.mark.parametrize(
    "gap_record",
    [
        {"started": False, "completed": False, "outcome": "unsent"},
        {"completed": False, "outcome": "incomplete"},
        {"outcome": "timeout"},
        {"outcome": "unknown-outcome"},
    ],
)
def test_lifecycle_failure_cannot_complete_a_streak_even_if_ok_is_true(
    gap_record: dict[str, Any],
) -> None:
    rows = samples(0, 19)
    rows[9].update(gap_record)
    rows[9]["response_utc"] = None
    result = recovery(rows, 0)
    assert result["first_of_ten_s"] is None
    assert result["failures_before_confirmed"] == 1
    assert result["goal_met"] is False


def test_unsent_record_can_use_its_scheduled_time_without_a_request_time() -> None:
    rows = samples(0, 19)
    rows[9] = {
        "scheduled_utc": 9,
        "started": False,
        "completed": False,
        "ok": False,
        "outcome": "unsent",
    }
    assert recovery(rows, 0)["first_of_ten_s"] is None


def test_missing_index_breaks_streak_even_when_time_gap_is_short() -> None:
    rows = samples(0, 19)
    for i, row in enumerate(rows):
        row["request_index"] = i if i < 9 else i + 1
    result = recovery(rows, 0)
    assert result["first_of_ten_s"] == 9.25
    assert result["tenth_confirmed_s"] == 18.25


def test_large_sampling_gap_breaks_legacy_streak() -> None:
    rows = samples(0, 9) + samples(10, 10)
    result = recovery(rows, 0)
    assert result["first_of_ten_s"] == 10.25


@pytest.mark.parametrize(
    "change",
    [
        {"request_utc": math.nan},
        {"request_utc": math.inf},
        {"request_utc": "2026-12-02T00:00:00"},
        {"request_utc": True},
        {"response_utc": -1},
        {"response_utc": math.inf},
        {"response_utc": None},
        {"ok": "true"},
        {"started": 1},
        {"completed": "false"},
        {"outcome": []},
        {"request_index": -1},
        {"request_index": True},
    ],
)
def test_malformed_sample_rejects_the_entire_analysis(
    change: dict[str, Any],
) -> None:
    rows = samples(0)
    rows[0].update(change)
    with pytest.raises(ValueError):
        recovery(rows, 0)


def test_missing_ok_or_duplicate_request_does_not_manufacture_ten_successes() -> None:
    rows = samples(0)
    del rows[0]["ok"]
    with pytest.raises(ValueError):
        recovery(rows, 0)
    rows = samples(0, 9)
    rows.append(dict(rows[-1]))
    with pytest.raises(ValueError):
        recovery(rows, 0)


def test_mixed_or_duplicate_request_indices_are_rejected() -> None:
    rows = samples(0)
    rows[0]["request_index"] = 0
    with pytest.raises(ValueError):
        recovery(rows, 0)
    for i, row in enumerate(rows):
        row["request_index"] = i
    rows[-1]["request_index"] = 8
    with pytest.raises(ValueError):
        recovery(rows, 0)


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf, True, "0"])
def test_injection_time_must_be_a_finite_numeric_epoch(value: Any) -> None:
    with pytest.raises(ValueError):
        recovery(samples(0), value)


@pytest.mark.parametrize("value", [0, -1, math.nan, math.inf])
def test_invalid_goal_is_rejected(value: float) -> None:
    with pytest.raises(ValueError):
        recovery(samples(0), 0, goal_seconds=value)


@pytest.mark.parametrize(
    "value", ["2026-12-02T12:00:00", "2026-12-02", "not-a-time", "NaN"]
)
def test_cli_event_time_requires_valid_explicit_timezone(value: str) -> None:
    with pytest.raises(ValueError):
        parse_injected_utc(value)


def test_kst_and_utc_event_times_identify_the_same_instant() -> None:
    assert parse_injected_utc("2026-12-02T12:00:00+09:00") == parse_injected_utc(
        "2026-12-02T03:00:00Z"
    )


def test_analyze_cli_rejects_malformed_log_without_reporting_recovery(
    tmp_path: Path,
) -> None:
    log = tmp_path / "samples.jsonl"
    log.write_text(json.dumps({"request_utc": math.nan, "ok": True}), encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "scenarios.probe",
            "analyze",
            "--input",
            str(log),
            "--injected-utc",
            "2026-12-02T03:00:00Z",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 2
    assert proc.stdout == ""
    assert "Invalid sample log or event timestamp" in proc.stderr
