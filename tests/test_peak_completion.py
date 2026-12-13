"""An early final reply must not allow truncated or unproved windows."""

import json
from pathlib import Path
from typing import Any

import pytest

from scenarios.growth_run import _collection_closed


def run(
    tmp_path: Path, phase: str = "measurement"
) -> tuple[dict[str, Any], dict[str, Any]]:
    s = 120 if phase == "warmup" else 300
    folder = tmp_path / phase
    folder.mkdir()
    with (folder / "samples.jsonl").open("w", encoding="ascii") as f:
        for i in range(s * 10):
            f.write(
                json.dumps(
                    dict(
                        request_index=i,
                        started=True,
                        completed=True,
                        start=i / 10,
                        end=i / 10 + 0.014,
                    )
                )
                + "\n"
            )
    report = dict(
        finished_after_window_seconds=-0.072,
        collection_grace_seconds=10,
        scheduled=s * 10,
        started=s * 10,
        completed=s * 10,
        unsent_in_window=0,
        incomplete=0,
        started_utc="2026-12-13T03:00:00+00:00",
    )
    result = dict(
        measurement_kind="peak",
        limits=dict(minutes=5),
        measurement=dict(started_utc="2026-12-13T03:02:00.300000+00:00"),
        observed_utc="2026-12-13T03:05:00.300000+00:00",
    )
    return report, result


@pytest.mark.parametrize("phase", ["warmup", "measurement"])
def test_all_slots_and_clock_checkpoint(tmp_path, phase):
    report, result = run(tmp_path, phase)
    assert _collection_closed(tmp_path, phase, report, result, 10)
    assert report["finished_after_window_seconds"] == -0.072
    result["observed_utc"] = result["measurement"]["started_utc"] = (
        "2026-12-13T03:01:59.950000+00:00"
    )
    assert not _collection_closed(tmp_path, phase, report, result, 10)


@pytest.mark.parametrize(
    "offset", [-0.15, -0.095, 10.001, True, float("nan"), float("inf"), None]
)
def test_reject_unproved_clock(tmp_path, offset):
    report, result = run(tmp_path)
    report["finished_after_window_seconds"] = offset
    assert not _collection_closed(tmp_path, "measurement", report, result, 10)


@pytest.mark.parametrize(
    "defect",
    ["missing", "duplicate", "unsent", "incomplete", "late", "invalid", "wrong_start"],
)
def test_reject_bad_slots(tmp_path, defect):
    report, result = run(tmp_path)
    p = tmp_path / "measurement/samples.jsonl"
    lines = p.read_text().splitlines()
    last = json.loads(lines.pop())
    if defect == "duplicate":
        lines.append(lines[0])
    elif defect == "invalid":
        lines.append("[]")
    elif defect != "missing":
        key, val = {
            "unsent": ("started", False),
            "incomplete": ("completed", False),
            "late": ("end", 299.97),
            "wrong_start": ("start", 298.8),
        }[defect]
        last[key] = val
        lines.append(json.dumps(last))
    p.write_text("\n".join(lines) + "\n")
    assert not _collection_closed(tmp_path, "measurement", report, result, 10)


@pytest.mark.parametrize("kind", ["formal", "other"])
def test_negative_exception_never_applies_to_formal(tmp_path, kind):
    report, result = run(tmp_path)
    result["measurement_kind"] = kind
    assert not _collection_closed(tmp_path, "measurement", report, result, 10)


def test_overrun_budget_unchanged(tmp_path):
    report, result = run(tmp_path)
    for t in (0, 0.001, 10):
        report["finished_after_window_seconds"] = t
        assert _collection_closed(tmp_path, "measurement", report, result, 10)
