"""Offline S2 check using equal windows, including unsuccessful requests."""

import json
import math
from collections import Counter
from typing import Any

from verify import HERE, OPS, consume, p95, read

RUNS = {"r10": (2, 10), "r100": (2, 100), "growth": (3, 100)}
Groups = dict[str, list[float]]


def window(pool: Groups, rps: int, repetitions: int) -> dict[str, Any]:
    """Count missed deadlines without converting missing responses to fast replies."""
    assert rps in (10, 100) and repetitions in (1, 3)
    seconds = repetitions * 600
    offered = seconds * rps
    order_count = offered // 5
    success = sum(map(len, pool.values()))
    orders = pool["order"]
    p = p95(pool)
    assert 0 < success <= offered and 0 < len(orders) <= order_count
    assert p["menu"] is not None and p["order"] is not None
    passed = (
        (offered - success) * 100 < offered and p["menu"] <= 300 and p["order"] <= 700
    )
    timely = sum(ms <= 700 for ms in orders)
    minimum = math.ceil(len(orders) * 95 / 100)
    return {
        "offered": offered,
        "successes": success,
        "successful_p95_ms": p,
        "offered_orders": order_count,
        "order_responses_ok": len(orders),
        "order_responses_missing_or_failed": order_count - len(orders),
        "successful_orders_above_700_ms": len(orders) - timely,
        "timely_successes": timely,
        "order_success_tps": round(len(orders) / seconds, 4),
        "order_timely_success_tps": round(timely / seconds, 4),
        "shortfall_to_p95_count_at_fixed_successes": max(minimum - timely, 0),
        "latency_and_error_targets_met": passed,
    }


def compute() -> dict[str, Any]:
    import csv
    import gzip

    assert __debug__
    table = read("runs.json")
    result: dict[str, Any] = {}
    for group, (apps, rate) in RUNS.items():
        pool: Groups = {v: [] for v in OPS}
        rows = []
        for index in range(1, 4):
            key = f"{group}-{index}"
            meta = table[key]
            source = HERE / (key + ".csv.gz")
            assert meta["seconds"] >= 600 and meta["rps"] == rate
            hits: Groups = {v: [] for v in OPS}
            consume(source, meta, hits)
            with gzip.open(source, "rt", encoding="ascii", newline="") as f:
                verbs = Counter(
                    x["verb"] for x in csv.DictReader(f) if float(x["start"]) < 600
                )
            assert verbs == {
                "menu": 420 * rate,
                "order": 120 * rate,
                "history": 60 * rate,
            }
            rows.append(window(hits, rate, 1))
            for verb, values in hits.items():
                pool[verb].extend(values)
        result[group] = {
            "apps": apps,
            "rps": rate,
            "seconds_each": 600,
            "individual": rows,
            "pooled": window(pool, rate, 3),
            "all_three_meet_targets": all(
                item["latency_and_error_targets_met"] for item in rows
            ),
        }
    return result


if __name__ == "__main__":
    data = compute()
    assert data == json.loads((HERE / "capacity.json").read_bytes())
    for name, group in data.items():
        stats = group["pooled"]
        print(
            name,
            "responses within 700 ms / submitted orders",
            stats["timely_successes"],
            stats["offered_orders"],
            "all trials met targets",
            group["all_three_meet_targets"],
        )
    print("equal_window_recalculation=PASS")
