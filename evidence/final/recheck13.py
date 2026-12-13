"""Recompute the 13 December cloud experiment without connecting to a VM."""

from __future__ import annotations

import csv
import gzip
import json
from collections import Counter
from pathlib import Path
from typing import Any

from capacity import window
from verify import OPS, consume, p95

HERE = Path(__file__).resolve().parent
Pool = dict[str, list[float]]
Record = dict[str, Any]


def empty() -> Pool:
    return {verb: [] for verb in OPS}


def check_sample(folder: Path, entry: Record, pool: Pool) -> int:
    """Check the SHA, schedule, nearest ranks, status distribution and counts."""
    name = entry["file"]
    assert Path(name).name == name and name.endswith(".csv.gz")
    path = folder / name
    consume(path, entry, pool)
    verbs: Counter[str] = Counter()
    codes: Counter[str] = Counter()
    late = 0
    orders = 0
    with gzip.open(path, "rt", encoding="ascii", newline="") as raw:
        for row in csv.DictReader(raw):
            verbs[row["verb"]] += 1
            codes[row["status"] or "null"] += 1
            if row["ok"] == "1" and row["verb"] == "order":
                orders += 1
            if row["completed"] == "1" and float(row["end"]) > entry["seconds"]:
                late += 1
    size = entry["scheduled"]
    assert verbs == {"menu": size * 7 // 10, "order": size // 5, "history": size // 10}
    assert codes == entry["status_counts"]
    assert entry["started"] == size and entry["valid_offered_load"]
    assert entry["successful"] / size == entry["observed_success_ratio"]
    assert (
        entry["completed_in_window_rps"]
        == (entry["completed"] - late) / entry["seconds"]
    )
    return orders


def slo_windows(path: Path) -> list[Record]:
    """Group successful orders by their scheduled five-minute slice."""
    parts: list[list[float]] = [[] for _ in range(6)]
    with gzip.open(path, "rt", encoding="ascii", newline="") as stream:
        for row in csv.DictReader(stream):
            if row["verb"] == "order" and row["ok"] == "1":
                parts[int(row["index"]) // 30000].append(float(row["ms"]))
    return [
        {
            "start_minute": i * 5,
            "orders_ok": len(part),
            "above_700_ms": sum(v > 700 for v in part),
            "order_p95_ms": p95({"order": part})["order"],
        }
        for i, part in enumerate(parts)
    ]


def compare(folder: Path) -> Record:
    """Use the first ten minutes of each repeat, keeping the SLO window intact."""
    assert __debug__, "Do not disable assertions."
    pooled = empty()
    probes: list[int] = []
    confirmed: int | None = None
    measurements: Record = {}
    first_windows: Record = {}
    total = 0
    names = [f"growth-{i}" for i in (1, 2, 3)]
    probes_order = [f"peak-{i}" for i in (10, 25, 50, 100)]
    non_growth = {p.stem[8:] for p in folder.glob("cloud13-*.json")} - set(names)
    for name in (
        names + probes_order + sorted(k for k in non_growth if k.startswith("confirm-"))
    ):
        entry = folder / f"cloud13-{name}.json"
        if not entry.exists():
            assert name in probes_order
            break
        trial = json.loads(entry.read_bytes())
        growth = name in names
        measure = trial["measurement"]
        rate = 100 if growth else int(name.split("-")[1])
        duration = (
            1800 if name == "growth-3" else 300 if name.startswith("peak-") else 600
        )
        orders = 0
        sample = empty()
        for phase, suffix, seconds in (
            ("warmup", "-warm", 120),
            ("measurement", "", duration),
        ):
            row = trial[phase]
            assert row["rps"] == rate and row["seconds"] == seconds
            assert row["file"] == f"cloud13-{name}{suffix}.csv.gz"
            orders += check_sample(
                folder, row, sample if phase == "measurement" else empty()
            )
        ledger = trial["ledger"]
        assert all(
            ledger[key] is True
            for key in ("raw_verified", "valid_load", "ledger_match", "work_preserved")
        )
        assert ledger["acknowledged"] == orders
        assert orders + ledger["late_or_unconfirmed"] == ledger["committed"]
        assert (
            ledger["committed"] + ledger["not_committed"]
            == rate * (duration + 120) // 5
        )
        if growth:
            first_windows[name] = window(sample, 100, 1)
            for verb in OPS:
                pooled[verb].extend(sample[verb])
        elif name.startswith("peak-"):
            if (
                measure["latency_error_targets_met"]
                and ledger["late_or_unconfirmed"] == 0
            ):
                probes.append(rate)
        else:
            assert rate == max(probes) and all(k in measurements for k in probes_order)
            if (
                measure["latency_error_targets_met"]
                and ledger["late_or_unconfirmed"] == 0
            ):
                confirmed = rate
        measurements[name] = measure["successful_p95_ms"]
        total += rate * (duration + 120)
    assert set(measurements) == set(names) | non_growth
    return dict(
        verified_mixed_requests_including_warmup=total,
        equal_duration=window(pooled, 100, 3),
        first_10_minutes=first_windows,
        slo_5min=slo_windows(folder / "cloud13-growth-3.csv.gz"),
        successful_p95_ms=measurements,
        passed_probes_rps=probes,
        highest_confirmed_among_tested_rps=confirmed,
    )


if __name__ == "__main__":
    output = compare(HERE)
    assert output == json.loads((HERE / "dec13-comparison.json").read_bytes())
    print("PASS", json.dumps(output, indent=2))
