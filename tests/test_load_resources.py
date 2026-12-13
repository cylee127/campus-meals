"""Resource observation stays bounded and never overwrites existing evidence."""

import json
from pathlib import Path

import pytest

from scenarios import resources


def proc_fixture(tmp_path: Path) -> Path:
    (tmp_path / "net").mkdir()
    (tmp_path / "meminfo").write_text(
        "MemTotal: 4096000 kB\nMemAvailable: 3000000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"
    )
    (tmp_path / "stat").write_text("cpu 10 2 3 80 4 1 0 0 7 1\n")
    (tmp_path / "loadavg").write_text("0.2 0.3 0.4 1/100 123\n")
    (tmp_path / "net/dev").write_text(
        "header\nheader\nens3: 100 1 0 2 0 0 0 0 200 2 0 3 0 0 0 0\n"
    )
    return tmp_path


def test_linux_counter_semantics(tmp_path: Path) -> None:
    result = resources.read_sample(proc_fixture(tmp_path))
    assert result["cpu_total_ticks"] == 100
    assert result["cpu_idle_ticks"] == 84
    assert result["memory_kib"]["MemAvailable"] == 3000000
    assert result["network"]["ens3"] == {
        "rx_bytes": 100,
        "tx_bytes": 200,
        "rx_drops": 2,
        "tx_drops": 3,
    }


@pytest.mark.parametrize(
    "seconds,interval",
    [
        (0, 1),
        (7201, 1),
        (True, 1),
        (1, 0),
        (1, 0.1),
        (1, 11),
        (1, float("nan")),
        (1, float("inf")),
    ],
)
def test_invalid_windows_rejected(seconds: int, interval: float) -> None:
    with pytest.raises(ValueError):
        resources.validate_window(seconds, interval)


@pytest.mark.parametrize(
    "filename,value",
    [
        ("meminfo", "MemTotal: 1 MB\n"),
        ("stat", "cpu 1 2 3\n"),
        ("loadavg", "nan 0 0\n"),
        ("net/dev", "a\nb\nens3: 1 2\n"),
    ],
)
def test_incomplete_counters_rejected(
    tmp_path: Path, filename: str, value: str
) -> None:
    proc = proc_fixture(tmp_path)
    (proc / filename).write_text(value)
    with pytest.raises(ValueError):
        resources.read_sample(proc)


def test_never_overwrites_prior_output(tmp_path: Path) -> None:
    p = tmp_path / "existing.jsonl"
    p.write_text("original")
    with pytest.raises(FileExistsError):
        resources.collect(p, 1, 1, {})
    assert p.read_text() == "original"


def test_stops_at_window_and_writes_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [0.0]
    monkeypatch.setattr(resources.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        resources.time, "sleep", lambda delay: clock.__setitem__(0, clock[0] + delay)
    )
    monkeypatch.setattr(resources, "read_sample", lambda: {"memory_kib": {}})
    p = tmp_path / "new.jsonl"
    resources.collect(p, 3, 1, {"kind": "fixed-ingress"})
    rows = [json.loads(x) for x in p.read_text().splitlines()]
    assert rows[0]["kind"] == "manifest"
    assert [r["index"] for r in rows if r["kind"] == "sample"] == [0, 1, 2]
    assert rows[-1] == {
        "kind": "complete",
        "samples": 3,
        "interrupted": False,
        "elapsed_seconds": 3,
    }
