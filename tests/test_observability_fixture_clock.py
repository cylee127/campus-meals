"""Synthetic collection completion must precede the Prometheus scrape timestamp."""

import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

HEARTBEAT = "campus_ingress_collector_last_success_timestamp_seconds"


@pytest.fixture
def fixture_module(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    read_text = Path.read_text

    def fixture_buckets(path: Path, *args: Any, **kwargs: Any) -> str:
        if path.as_posix() == "/fixture/buckets.json":
            return json.dumps([0.025, 0.05, 0.1, 0.3, 0.6, 0.7, 1, 2, 5])
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fixture_buckets)
    source = (
        Path(__file__).resolve().parents[1]
        / "deploy/p6/observability_fixture_server.py"
    )
    spec = importlib.util.spec_from_file_location(
        "test_synthetic_metrics_clock", source
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def metric(output: str, name: str) -> float:
    values = [
        float(line.split()[1])
        for line in output.splitlines()
        if line.startswith(name + " ")
    ]
    assert len(values) == 1
    return values[0]


@pytest.mark.parametrize("mode", ["normal", "bad", "recovery"])
@pytest.mark.parametrize("render_delay", [0.0, 0.0173, 0.024, 0.5])
def test_completed_synthetic_collection_is_not_in_the_future(
    fixture_module: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    render_delay: float,
) -> None:
    scrape_started = 1_796_246_859.0
    monkeypatch.setattr(
        fixture_module.time, "time", lambda: scrape_started + render_delay
    )
    output = str(fixture_module.Samples().advance(mode))
    age = scrape_started - metric(output, HEARTBEAT)
    assert 0 <= age <= 30
    assert age == pytest.approx(2.0 - render_delay, abs=0.000001)


def test_stale_and_missing_cases_keep_their_original_meaning(
    fixture_module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1_796_246_859.0
    monkeypatch.setattr(fixture_module.time, "time", lambda: now)
    samples = fixture_module.Samples()
    stale = str(samples.advance("normal", heartbeat="stale"))
    missing = str(samples.advance("normal", heartbeat="missing"))
    assert now - metric(stale, HEARTBEAT) == 120
    assert HEARTBEAT not in missing


def test_empty_traffic_still_advances_a_completed_collection_heartbeat(
    fixture_module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    wall = [1_796_246_859.0]
    monkeypatch.setattr(fixture_module.time, "time", lambda: wall[0])
    monkeypatch.setattr(fixture_module.time, "monotonic", lambda: 50.0)
    samples = fixture_module.Samples()
    first = str(samples.advance("normal"))
    wall[0] += 5
    second = str(samples.advance("normal"))
    assert metric(second, HEARTBEAT) - metric(first, HEARTBEAT) == 5
    assert (
        samples.values['campus_ingress_collector_events_total{result="accepted"}'] == 0
    )
