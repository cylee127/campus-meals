"""Local evidence cannot authorize a cloud trial or silently change its workload."""

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from deploy.p8.timing_manifest import Refused
from scenarios import local_comparison as lc


def stage(rate: int) -> dict[str, Any]:
    return {
        "verified": True,
        "ledger_match": True,
        "inventory_mismatches": 0,
        "work_rows_unchanged": True,
        "environment": "local-internal",
        "case": f"peak-{rate}",
        "minutes": 5,
        "rate": rate,
        "warmup": {"valid_offered_load": True},
        "measurement": {"valid_offered_load": True, "latency_error_targets_met": True},
    }


@pytest.mark.parametrize("top", [None, 10, 25, 50, 100])
def test_highest_passed_only(top: int | None, tmp_path: Path) -> None:
    group = {n: stage(n) for n in (10, 25, 50, 100)}
    for n, row in group.items():
        row["measurement"]["latency_error_targets_met"] = top is not None and n <= top
        out = tmp_path / f"peak-{n}"
        out.mkdir()
        lc.save(out / "result.json", row)
    assert lc.highest(group) == top
    for r in group:
        if r == top:
            assert lc.settings(f"confirm-{r}", tmp_path) == (r, 2, 10)
        else:
            with pytest.raises(Refused):
                lc.settings(f"confirm-{r}", tmp_path)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("case", "reference"),
        ("ledger_match", False),
        ("inventory_mismatches", 1),
        ("work_rows_unchanged", False),
        ("environment", "cloud"),
        ("minutes", 4),
        ("verified", 1),
        ("rate", 10),
        ("warmup", {"valid_offered_load": False}),
    ],
)
def test_require_real_phase(key: str, value: Any) -> None:
    group = {n: stage(n) for n in (10, 25, 50, 100)}
    group[100][key] = value
    assert lc.highest(group) == 50
    del group[100]
    with pytest.raises(Refused):
        lc.highest(group)


def test_no_accidental_switch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lc, "ROOT", tmp_path)
    folder = tmp_path / ".local"
    folder.mkdir()
    v = folder / "versions.json"
    lc.save(v, {"remote_enabled": True})
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "local",
            "--versions",
            str(v),
            "--folder",
            str(folder / "data"),
            "--case",
            "reference",
        ],
    )
    with pytest.raises(Refused):
        lc.main()
    assert not (folder / "data").exists()
    for path in (folder, tmp_path, folder / ".." / "other"):
        with pytest.raises(Refused):
            lc.root_path(path)
    with pytest.raises(FileExistsError):
        lc.save(v, {})
    with pytest.raises(ValueError):
        lc.settings("peak-101", folder)
    assert json.loads(v.read_bytes()) == {"remote_enabled": True}
    assert (
        lc.CASES["reference"]
        == lc.CASES["after-1"]
        == lc.CASES["after-2"]
        == (100, 2, 10)
    )
    assert lc.CASES["after-3"] == (100, 2, 30)


def test_reject_missed_sample(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import Mock

    monkeypatch.setattr(lc, "docker", lambda *args, **kwargs: '{"started":false}\n')
    with pytest.raises(ValueError, match="preserved"):
        lc.collect(Mock(), tmp_path, 10, 60, "warmup", {"valid_offered_load": False})
    assert (tmp_path / "warmup/samples.jsonl").exists()
    with pytest.raises(Refused):
        lc.collect(Mock(), tmp_path, 10, 60, "../disallowed", {})
