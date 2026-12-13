"""Validate complete scheduled order windows from filtered JSONL; no server access."""

import argparse
import json
from collections import Counter, defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any, get_args

from app.order_timing import LIMITS, NODES, Schedule, SQLStep

REQUIRED = {
    "handler",
    "auth",
    "write",
    "response",
    "auth_connect",
    "auth_commit",
    "write_connect",
    "write_commit",
    *get_args(SQLStep),
}
OUTCOMES = {"created", "replayed", "failed"}
KEYS = {
    "schema",
    "node",
    "run",
    "version",
    "minute_utc",
    "pid",
    "outcomes",
    "sql_calls",
    "handler_over_700ms",
    "write_retries",
    "rollbacks",
    "upper_ms",
    "created",
}


def require(ok: bool) -> None:
    if not ok:
        raise ValueError("Incomplete, conflicting or invalid timing data")


def natural(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("Expected a non-negative integer")
    return value


def fields(value: object, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or not set(value) <= allowed:
        raise ValueError("Invalid timing fields")
    return value


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def check(row: dict[str, Any], plan: Schedule) -> None:
    current = row.get("schema") == "order_timing_v3"
    require(row.get("schema") in ("order_timing_v2", "order_timing_v3"))
    require(set(row) == (KEYS | {"created_connections"} if current else KEYS))
    require(row["run"] == plan.run and row["version"] == plan.version)
    require(row["node"] in NODES and natural(row["pid"]) > 0)
    stamp = natural(row["minute_utc"])
    require(plan.start <= stamp < plan.end and stamp % 60 == 0)
    require(row["upper_ms"] == [*LIMITS, None])
    outcomes = fields(row["outcomes"], OUTCOMES)
    sql = fields(row["sql_calls"], OUTCOMES)
    require(set(outcomes) == set(sql))
    for key in outcomes:
        require(natural(outcomes[key]) > 0)
        natural(sql[key])
    retries = natural(row["write_retries"])
    natural(row["rollbacks"])
    n = outcomes.get("created", 0)
    stages = fields(row["created"], REQUIRED | {"write_rollback"})
    require(REQUIRED <= set(stages) if n else not stages)
    if current:
        conn = fields(row["created_connections"], {"opened", "reused"})
        require(set(conn) == {"opened", "reused"})
        opened, reused = natural(conn["opened"]), natural(conn["reused"])
        # Each successful order reuses one authenticated connection. Retries reopen.
        require(reused == n and n <= opened <= n + retries)
        require(opened == (natural(stages["write_connect"]["calls"]) if n else 0))
    slow = fields(row["handler_over_700ms"], {"count", "stage_ns"})
    slow_n = natural(slow["count"])
    sums = fields(slow["stage_ns"], set(stages))
    require(slow_n <= n and (REQUIRED <= set(sums) if slow_n else not sums))
    for name, item in stages.items():
        fields(item, {"calls", "bins", "total_ns"})
        calls = natural(item["calls"])
        require((n if name != "write_rollback" else 1) <= calls <= n + retries)
        if name in (
            "auth",
            "write",
            "response",
            "handler",
            "write_commit",
            "auth_connect",
            "auth_commit",
            "session_read",
        ):
            require(calls == n)
        bins = item["bins"]
        require(isinstance(bins, list) and len(bins) == len(LIMITS) + 1)
        samples = sum(natural(x) for x in bins)
        require(
            samples == n if name != "write_rollback" else 0 < samples <= min(n, calls)
        )
        total = natural(item["total_ns"])
        require(natural(sums.get(name, 0)) <= total)
        require(
            total
            >= sum(
                c * int(lim * 1_000_000 + 1)
                for c, lim in zip(bins[1:], LIMITS, strict=True)
            )
        )
        if not bins[-1]:
            require(
                total
                <= sum(
                    c * lim * 1_000_000
                    for c, lim in zip(bins[:-1], LIMITS, strict=True)
                )
            )
        if name == "handler":
            require(sum(bins[LIMITS.index(700) + 1 :]) == slow_n)
            require(sums.get("handler", 0) >= slow_n * 700_000_001)
            require(total - sums.get("handler", 0) <= (n - slow_n) * 700_000_000)
    require(
        sum(stages[k]["calls"] for k in get_args(SQLStep) if k in stages)
        == sql.get("created", 0)
    )
    if n:
        require(
            stages["handler"]["total_ns"]
            >= sum(stages[k]["total_ns"] for k in ("auth", "write", "response"))
        )


def aggregate(
    lines: Iterable[str], plan: Schedule, expected_created: int
) -> dict[str, Any]:
    """Expected count must come independently from the diagnostic order ledger."""
    require(natural(expected_created) > 0)
    groups: dict[tuple[str, int], set[int]] = defaultdict(set)
    outcomes: Counter[str] = Counter()
    sql: Counter[str] = Counter()
    slow_times: Counter[str] = Counter()
    total: Counter[str] = Counter()
    calls: Counter[str] = Counter()
    merged: dict[str, list[int]] = defaultdict(lambda: [0] * (len(LIMITS) + 1))
    versions: set[str] = set()
    connections: Counter[str] = Counter()
    slow = rollbacks = retries = 0
    for line in lines:
        require(len(line) <= 65536)
        row = fields(
            json.loads(line, object_pairs_hook=unique), KEYS | {"created_connections"}
        )
        check(row, plan)
        versions.add(row["schema"])
        require(len(versions) == 1)
        connections.update(row.get("created_connections", {}))
        group = groups[row["node"], row["minute_utc"]]
        require(row["pid"] not in group and len(group) < 2)
        group.add(row["pid"])
        outcomes.update(row["outcomes"])
        sql.update(row["sql_calls"])
        slow += row["handler_over_700ms"]["count"]
        slow_times.update(row["handler_over_700ms"]["stage_ns"])
        rollbacks += row["rollbacks"]
        retries += row["write_retries"]
        for name, item in row["created"].items():
            calls[name] += item["calls"]
            total[name] += item["total_ns"]
            for i, count in enumerate(item["bins"]):
                merged[name][i] += count
    for node in NODES:
        workers = groups[node, plan.start]
        require(len(workers) == 2)
        for t in range(plan.start, plan.end, 60):
            require(groups[node, t] == workers)
    require(outcomes["created"] == expected_created)
    summary = {}
    for name, bins in merged.items():
        n = sum(bins)
        rank = (95 * n + 99) // 100
        for i, count in enumerate(bins):
            rank -= count
            if rank <= 0:
                break
        summary[name] = dict(
            calls=calls[name],
            samples=n,
            total_ns=total[name],
            slow_handler_stage_ns=slow_times[name],
            p95_lower_ms=LIMITS[i - 1] if i else 0,
            p95_upper_ms=LIMITS[i] if i < len(LIMITS) else None,
        )
    current = versions == {"order_timing_v3"}
    return dict(
        schema="order_timing_summary_v3" if current else "order_timing_summary_v2",
        **({"created_connections": dict(connections)} if current else {}),
        run=plan.run,
        version=plan.version,
        start_utc=plan.start,
        minutes=plan.minutes,
        workers=6,
        outcomes=dict(outcomes),
        sql_calls=dict(sql),
        handler_over_700ms=slow,
        write_retries=retries,
        rollbacks=rollbacks,
        created=summary,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl", type=Path)
    parser.add_argument("--run", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--start-utc", type=int, required=True)
    parser.add_argument("--minutes", type=int, required=True)
    parser.add_argument("--expected-created", type=int, required=True)
    args = parser.parse_args()
    try:
        plan = Schedule(args.run, args.version, args.start_utc, args.minutes)
        with args.jsonl.open(encoding="utf8") as src:
            result = aggregate(src, plan, args.expected_created)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        parser.error(
            "Rejected input or schedule. Check worker coverage and ledger count."
        )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
