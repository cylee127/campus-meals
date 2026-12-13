"""Deterministic scheduled windows, late completion and fail-closed merging."""

import json
from copy import deepcopy

import pytest

from app import create_app
from app import order_timing as tm
from scenarios.timing_report import REQUIRED, aggregate

PLAN = tm.Schedule("p9-0123456789abcdef", "p4-aaaaaaaaaaaaaaaa", 120, 2)


def trace(ms):
    t = tm._Trace()
    for k in REQUIRED:
        t.elapsed[k] = 0
        t.calls[k] = 1
    t.calls["sql"] = 11
    t.elapsed["handler"] = ms * 1_000_000
    return t


def test_cutoff_and_late_completion(monkeypatch):
    reports = []
    now = 119
    monkeypatch.setattr(tm, "time", lambda: now)
    store = tm.ScheduledTimings(PLAN, tm.NODES[0], reports.append)
    t = trace(701)
    assert not store.begin(t)
    now = 120
    assert store.begin(t)
    now = 180
    store.flush()
    assert reports == []
    store.record(t, "created")
    store.flush()
    assert len(reports) == 1 and reports[0]["minute_utc"] == 120
    now = 240
    assert not store.begin(trace(0))
    store.flush()
    store.flush()
    assert len(reports) == 2 and reports[1]["outcomes"] == {}
    assert reports[1]["minute_utc"] == 180


def test_schedule_bound_to_test_db(monkeypatch):
    monkeypatch.setattr(tm, "time", lambda: 1)
    monkeypatch.setenv("ORDER_TIMING", "1")
    monkeypatch.setenv("ORDER_TIMING_RUN", PLAN.run)
    monkeypatch.setenv("ORDER_TIMING_FROM", "120")
    monkeypatch.setenv("ORDER_TIMING_MINUTES", "2")
    monkeypatch.setenv("APP_VERSION", PLAN.version)
    monkeypatch.setenv("APP_NODE", "app-03")
    work = create_app({"TESTING": True, "DB_NAME": "campus_meals"})
    assert "order_timing" not in work.extensions
    app = create_app({"TESTING": True, "DB_NAME": "campus_meals_bench"})
    assert app.extensions["order_timing"].plan == PLAN
    assert app.test_client().post("/api/orders").status_code == 401
    monkeypatch.setenv("APP_NODE", "other")
    rejected = create_app({"TESTING": True, "DB_NAME": "campus_meals_bench"})
    assert "order_timing" not in rejected.extensions
    monkeypatch.setattr(tm, "time", lambda: 120)
    with pytest.raises(ValueError):
        tm.ScheduledTimings(PLAN, "app-03")


@pytest.mark.parametrize(
    "start,minutes", [(1, 1), (0, 1), (120, 0), (120, 31), (120, True)]
)
def test_invalid_window(start, minutes):
    with pytest.raises(ValueError):
        tm.Schedule(PLAN.run, PLAN.version, start, minutes)


@pytest.fixture
def rows():
    result = []
    for node in tm.NODES:
        for pid in [21, 22]:
            for minute in (2, 3):
                bucket = tm._Window(minute)
                if node == "app-03" and pid == 22 and minute == 2:
                    for _ in range(20):
                        bucket.record(trace(11), "created")
                    bucket.record(trace(800), "created")
                rec = bucket.report()
                rec.update(
                    schema="order_timing_v2",
                    run=PLAN.run,
                    version=PLAN.version,
                    node=node,
                    pid=pid,
                )
                result.append(rec)
    return result


def test_sum_counts_before_quantiles(rows):
    s = aggregate(map(json.dumps, reversed(rows)), PLAN, 21)
    assert s["handler_over_700ms"] == 1 and s["workers"] == 6
    assert s["created"]["handler"]["p95_upper_ms"] == 25
    assert s["created"]["handler"]["slow_handler_stage_ns"] == 800_000_000
    assert s["sql_calls"] == {"created": 231}
    with pytest.raises(ValueError):
        aggregate(map(json.dumps, rows), PLAN, 22)


@pytest.mark.parametrize(
    "bad",
    [
        "missing",
        "duplicate",
        "worker",
        "node",
        "warmup",
        "run",
        "version",
        "label",
        "limit",
        "bin",
        "slow",
        "outcome",
        "pid",
        "count",
        "sql",
        "missing_stage",
        "extra",
        "repeat_field",
        "non_json",
    ],
)
def test_reject_incomplete_or_invalid_aggregate(rows, bad):
    record = rows[-2]
    handler = record["created"]["handler"]
    if bad == "missing":
        rows.pop()
    elif bad == "duplicate":
        rows.append(deepcopy(rows[0]))
    elif bad == "worker":
        record["pid"] = 32
    elif bad == "node":
        record["node"] = "not-app"
    elif bad == "warmup":
        record["minute_utc"] = 60
    elif bad == "run":
        record["run"] = "p9-1111111111111111"
    elif bad == "version":
        record["version"] = "p4-1234567890abcdef"
    elif bad == "label":
        record["created"]["untrusted"] = handler
    elif bad == "limit":
        record["upper_ms"][0] = 0
    elif bad == "bin":
        handler["bins"][0] = -1
    elif bad == "slow":
        record["handler_over_700ms"]["count"] = 0
    elif bad == "outcome":
        record["outcomes"]["created"] = True
    elif bad == "pid":
        record["pid"] = 0
    elif bad == "count":
        handler["calls"] += 1
    elif bad == "sql":
        record["sql_calls"]["created"] += 1
    elif bad == "missing_stage":
        del record["created"]["auth"]
    elif bad == "extra":
        record["detail"] = "excluded"
    lines = list(map(json.dumps, rows))
    if bad == "repeat_field":
        lines[0] = '{"pid":21,' + lines[0][1:]
    elif bad == "non_json":
        lines[0] = "unexpected log"
    with pytest.raises(ValueError):
        aggregate(lines, PLAN, 21)


def test_ordinary_worker_requires_full_schedule(monkeypatch):
    monkeypatch.setenv("ORDER_TIMING", "1")
    monkeypatch.delenv("ORDER_TIMING_RUN", raising=False)
    app = create_app({"DB_NAME": "campus_meals_bench"})
    assert "order_timing" not in app.extensions
    assert app.test_client().post("/api/orders").status_code == 401


def _current(rows):
    for record in rows:
        count = record["outcomes"].get("created", 0)
        record.update(
            schema="order_timing_v3",
            created_connections={"opened": count, "reused": count},
        )
    return rows


def test_acquisitions_are_counted_separately_from_physical_opens(rows):
    values = aggregate(map(json.dumps, _current(rows)), PLAN, 21)
    assert values["created_connections"] == dict(opened=21, reused=21)
    assert values["created"]["write_connect"]["calls"] == 21
    assert values["schema"] == "order_timing_summary_v3"


@pytest.mark.parametrize(
    "bad", ["mix", "missing", "reused", "opened", "extra", "negative", "flag", "retry"]
)
def test_reject_inconsistent_connection_totals(rows, bad):
    _current(rows)
    full = next(x for x in rows if x["outcomes"])
    stats = full["created_connections"]
    if bad == "mix":
        rows[0]["schema"] = "order_timing_v2"
        del rows[0]["created_connections"]
    elif bad == "missing":
        del full["created_connections"]
    elif bad == "extra":
        stats["unreviewed"] = 0
    elif bad == "negative":
        stats["opened"] = -1
    elif bad == "flag":
        rows[0]["created_connections"]["opened"] = False
    elif bad == "retry":
        full["write_retries"] = 1
        stats["opened"] += 1
    else:
        stats[bad] -= 1
    with pytest.raises(ValueError):
        aggregate(map(json.dumps, rows), PLAN, 21)
