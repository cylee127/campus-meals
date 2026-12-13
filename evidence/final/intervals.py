"""Reconstruct per-window order tails from the submitted, de-identified rows."""

import csv
import gzip
import hashlib
import json
import math
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
RATES = (10, 25, 50, 100)


def threshold_window(values: list[float]) -> dict[str, int | float]:
    ordered = sorted(values)
    above = sum(value > 700 for value in ordered)
    return {
        "orders": len(ordered),
        "p95_ms": round(ordered[math.ceil(len(ordered) * 0.95) - 1], 2),
        "p99_ms": round(ordered[math.ceil(len(ordered) * 0.99) - 1], 2),
        "above_700_ms": above,
        "above_pct": round(100 * above / len(ordered), 2),
    }


def audit(folder: Path, name: str, meta: dict[str, Any]) -> dict[str, Any]:
    """Use request start time. Include delayed replies in their original window."""
    source = folder / (name + ".csv.gz")
    assert hashlib.sha256(source.read_bytes()).hexdigest() == meta["csv_gzip_sha256"]
    seconds, rate = meta["seconds"], meta["rps"]
    assert seconds in (300, 600, 1800) and rate in RATES
    assert meta["started"] == meta["successful"] == rate * seconds
    seen = bytearray(rate * seconds)
    groups: list[list[float]] = [[] for _ in range(seconds // 300)]
    with gzip.open(source, "rt", encoding="ascii", newline="") as stream:
        for row in csv.DictReader(stream):
            idx = int(row["index"])
            assert 0 <= idx < len(seen) and not seen[idx]
            seen[idx] = 1
            assert row["ok"] == row["completed"] == "1"
            assert row["verb"] in ("menu", "history", "order")
            assert row["status"] == ("201" if row["verb"] == "order" else "200")
            start, end, ms = map(float, (row["start"], row["end"], row["ms"]))
            assert idx / rate - 1e-9 <= start < (idx + 1) / rate
            assert 0 <= start <= end <= seconds + 10 and 0 <= ms < 4000
            assert math.isclose((end - start) * 1000, ms, abs_tol=1e-5)
            if row["verb"] == "order":
                groups[int(start // 300)].append(ms)
    assert all(seen) and all(len(group) == rate * 60 for group in groups)
    full = threshold_window([ms for group in groups for ms in group])
    assert full["p95_ms"] == meta["successful_p95_ms"]["order"]
    assert full["orders"] == seconds * meta["successful_order_tps"]
    return {
        "rps": rate,
        "seconds": seconds,
        "all_requests": len(seen),
        "order_tps": full["orders"] / seconds,
        "menu_p95_ms": meta["successful_p95_ms"]["menu"],
        "order": full,
        "five_minute_windows": [threshold_window(group) for group in groups],
    }


def compute(folder: Path) -> dict[str, Any]:
    cloud = json.loads((folder / "runs.json").read_bytes())
    local = json.loads((folder / "local-runs.json").read_bytes())
    runs = {"growth-3": audit(folder, "growth-3", cloud["growth-3"])}
    assert runs["growth-3"]["seconds"] == 1800
    for rate in RATES:
        name = f"local-peak-{rate}"
        runs[name] = audit(folder, name, local[name])
        assert (runs[name]["seconds"], runs[name]["rps"]) == (300, rate)
    for name in ("local-confirm-100", "local-after-3"):
        runs[name] = audit(folder, name, local[name])
    assert runs["local-confirm-100"]["seconds"] == 600
    assert runs["local-after-3"]["seconds"] == 1800
    return runs


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions are required.")
    observed = compute(HERE)
    if observed != json.loads((HERE / "intervals.json").read_bytes()):
        raise SystemExit("Submitted window summary differs from samples.")
    for key, metrics in observed.items():
        value = metrics["order"]
        print(
            key,
            value["orders"],
            "orders | p95",
            value["p95_ms"],
            "ms | above 700 ms",
            value["above_700_ms"],
        )
    print("intervals PASS | recorded windows only")
