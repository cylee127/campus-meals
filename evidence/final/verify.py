"""Recompute S1 and S2 from the numeric, de-identified files. Standard library only."""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import math
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
OPS = ("menu", "order", "history")


def read(path: str) -> dict[str, Any]:
    obj: dict[str, Any] = json.loads((HERE / path).read_bytes())
    return obj


def p95(times: dict[str, list[float]]) -> dict[str, float | None]:
    return {
        k: round(sorted(v)[math.ceil(len(v) * 0.95) - 1], 2) if v else None
        for k, v in times.items()
    }


def s1() -> None:
    expected = read("s1.json")
    with (HERE / "s1.csv").open(encoding="ascii", newline="") as file:
        rows = list(csv.DictReader(file))
    assert len(rows) == 900 and len(expected) == 6
    for case, goal in expected.items():
        samples = [x for x in rows if x["case"] == case]
        assert [int(x["index"]) for x in samples] == list(range(150))
        assert all(
            x["ok"] in ("0", "1") and (x["code"] == "201") == bool(int(x["ok"]))
            for x in samples
        )
        assert sum(int(x["ok"]) for x in samples) == goal["success"]
        if not goal["accepted_trial"]:
            assert case in ("app", "improved")
            print(f"{case:16s} retained separately, protocol interrupted")
            continue
        fault = datetime.fromisoformat(goal["injected_utc"]).timestamp()
        chain: list[float] = []
        for sample in samples:
            if float(sample["sent_epoch"]) < fault:
                continue
            if sample["ok"] == "1":
                chain.append(float(sample["ended_epoch"]) - fault)
                if len(chain) == 10:
                    break
            else:
                chain.clear()
        if len(chain) < 10:
            assert goal["first_of_ten_s"] is None and not goal["goal_met"]
            print(f"{case:16s} {goal['success']:3d}/150 | no recovery sequence")
        else:
            for observed, key in [
                (chain[0], "first_of_ten_s"),
                (chain[-1], "tenth_confirmed_s"),
            ]:
                assert abs(observed - goal[key]) < 0.00001
            assert goal["goal_met"] == (chain[0] <= 30)
            print(
                f"{case:16s} {goal['success']:3d}/150 | first={chain[0]:.2f}s, tenth={chain[-1]:.2f}s"
            )
    assert sum(int(x["ok"]) for x in rows) == 772
    print("S1 PASS | 900 rows | 2 interrupted trials retained separately")


def consume(path: Path, goal: dict[str, Any], pooled: dict[str, list[float]]) -> None:
    assert hashlib.sha256(path.read_bytes()).hexdigest() == goal["csv_gzip_sha256"]
    seconds = goal["seconds"]
    rate = goal["rps"]
    size = seconds * rate
    seen = bytearray(size)
    times: dict[str, list[float]] = {k: [] for k in OPS}
    completed = 0
    with gzip.open(path, "rt", encoding="ascii", newline="") as stream:
        for row in csv.DictReader(stream):
            i = int(row["index"])
            assert 0 <= i < size and not seen[i]
            seen[i] = 1
            a, b, ms = map(float, (row["start"], row["end"], row["ms"]))
            assert i / rate - 1e-9 <= a < i / rate + 1 / rate and b >= a
            assert math.isclose(ms, (b - a) * 1000, abs_tol=1e-5)
            verb = row["verb"]
            assert (
                verb in OPS
                and row["ok"] in ("0", "1")
                and row["completed"] in ("0", "1")
            )
            completed += int(row["completed"])
            if row["ok"] == "1":
                assert row["completed"] == "1" and row["status"] == (
                    "201" if verb == "order" else "200"
                )
                times[verb].append(ms)
                if i < 600 * rate:
                    pooled[verb].append(ms)
    assert all(seen) and len(seen) == goal["started"] and completed == goal["completed"]
    n = sum(map(len, times.values()))
    assert n == goal["successful"] and size - n == goal["failed"]
    assert p95(times) == goal["successful_p95_ms"]
    assert abs(len(times["order"]) / seconds - goal["successful_order_tps"]) < 1e-8
    latencies = p95(times)
    menu = latencies["menu"]
    order = latencies["order"]
    assert goal["latency_error_targets_met"] == (
        menu is not None
        and menu <= 300
        and order is not None
        and order <= 700
        and 1 - n / size < 0.01
    )
    if seconds == 1800:
        assert goal["slo_30min"] == (n / size >= 0.99)
    else:
        assert goal["slo_30min"] is None


def s2(name: str) -> None:
    data = read(name)
    pools: dict[str, dict[str, list[float]]] = {}
    counts: Counter[str] = Counter()
    for trial, result in data.items():
        assert trial.isascii() and trial.replace("-", "").isalnum()
        group = result["group"]
        count = result["started"]
        counts[group] += count
        pool = pools.setdefault(group, {k: [] for k in OPS})
        consume(HERE / (trial + ".csv.gz"), result, pool)
    if name == "runs.json":
        assert counts == {
            "cloud-2": 180000,
            "cloud-3": 300000,
            "cloud-2-low": 30000,
            "cloud-probe": 120000,
        }
        for k, expected, total in (
            ("cloud-2", (1905.56, 2211.83, 2192.93), 41498),
            ("cloud-3", (275.20, 774.17, 764.54), 180000),
        ):
            assert p95(pools[k]) == dict(zip(OPS, expected, strict=True))
            assert sum(map(len, pools[k].values())) == total
            print(
                k,
                "first 600 seconds x 3 | successful",
                total,
                "| p95 ms",
                p95(pools[k]),
            )
    else:
        assert name == "local-runs.json"
        assert len(data) == 10 and sum(counts.values()) == 476100
        assert (
            counts["docker-reference"] == 60000 and counts["docker-compare"] == 300000
        )
        assert sum(d["committed"] for d in data.values()) == 111780
        for d in data.values():
            assert d["environment"] == "local-internal"
            assert d["removed"] and d["work_rows_unchanged"] and d["ledger_match"]
            assert d["inventory_mismatches"] == 0 and d["latency_error_targets_met"]
            assert d["successful"] == d["started"] == d["completed"]
            assert d["warmup"]["valid_offered_load"]
            assert d["warmup"]["started"] == d["warmup"]["successful"]
            assert d["measurement_accepted"] * 5 == d["successful"]
            assert d["measurement_accepted"] + d["warmup"]["accepted"] == d["committed"]
        for rate in (10, 25, 50, 100):
            peak = data["local-peak-" + str(rate)]
            assert peak["rps"] == rate and peak["seconds"] == 300
        check = data["local-confirm-100"]
        assert check["rps"] == 100 and check["seconds"] == 600
        assert check["successful_p95_ms"]["order"] == 51.05
        assert data["local-after-3"]["slo_30min"] is True
        assert data["local-after-3"]["seconds"] == 1800
        assert len(pools["docker-compare"]["order"]) == 36000
        before = p95(pools["docker-reference"])["order"]
        after = p95(pools["docker-compare"])["order"]
        assert (before, after) == (103.11, 50.36)
        print("Local order p95 (first 600 s per run)", before, "to", after, "ms")
    print(name, "PASS", len(data), "runs,", sum(counts.values()), "rows")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without Python optimization.")
    s1()
    s2("runs.json")
    s2("local-runs.json")
