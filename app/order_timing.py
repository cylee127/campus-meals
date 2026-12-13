"""Opt-in, per-worker aggregates for the synthetic order endpoint only."""

import atexit
import json
import logging
import os
import re
from bisect import bisect_left
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import wraps
from threading import Event, Lock, Thread
from time import perf_counter_ns, time
from typing import Literal

from flask import Flask, Response, current_app, request
from pymysql.cursors import DictCursor

# Milliseconds, upper inclusive. The last bin has no upper bound.
LIMITS = (
    1,
    5,
    10,
    25,
    50,
    100,
    200,
    300,
    500,
    600,
    650,
    700,
    800,
    1000,
    1500,
    2000,
    4000,
)
SQLStep = Literal[
    "session_read",
    "key_reserve",
    "key_lock",
    "menu_lookup",
    "menu_lock",
    "stock_lock",
    "stock_update",
    "order_insert",
    "key_link",
    "event_insert",
    "order_read",
]
Phase = Literal["auth", "write", "response", "connect", "commit", "rollback"]


@dataclass
class _Trace:
    minute: int = 0
    elapsed: Counter[str] = field(default_factory=Counter)
    calls: Counter[str] = field(default_factory=Counter)
    scope: str = "auth"

    def add(self, name: str, start: int) -> None:
        self.elapsed[name] += perf_counter_ns() - start
        self.calls[name] += 1


_active: ContextVar[_Trace | None] = ContextVar("order_timing", default=None)


_OFF = nullcontext()


def acquired(*, reused: bool) -> None:
    trace = _active.get()
    if trace is not None:
        trace.calls["db_reused" if reused else "db_opened"] += 1


def phase(name: Phase) -> AbstractContextManager[None]:
    """Auth and write are inclusive; their nested DB spans are diagnostics."""
    trace = _active.get()
    return _OFF if trace is None else _measure(trace, name)


@contextmanager
def _measure(trace: _Trace, name: Phase) -> Iterator[None]:
    prior = trace.scope
    label: str
    if name in ("auth", "write", "response"):
        trace.scope = name
        label = name
    else:
        label = f"{prior}_{name}"
    start = perf_counter_ns()
    try:
        yield
    finally:
        trace.add(label, start)
        trace.scope = prior


def execute(cur: DictCursor, step: SQLStep, sql: str, args: tuple[object, ...]) -> int:
    """Measure the driver call, including any wait, without storing SQL or data."""
    trace = _active.get()
    if trace is None:
        return cur.execute(sql, args)
    start = perf_counter_ns()
    try:
        return cur.execute(sql, args)
    finally:
        trace.calls["sql"] += 1
        trace.add(step, start)


@dataclass
class _Stage:
    calls: int = 0
    total_ns: int = 0
    bins: list[int] = field(default_factory=lambda: [0] * (len(LIMITS) + 1))

    def observe(self, elapsed: int, calls: int) -> None:
        self.calls += calls
        self.total_ns += elapsed
        self.bins[bisect_left(LIMITS, elapsed / 1_000_000)] += 1


@dataclass
class _Window:
    minute: int
    outcomes: Counter[str] = field(default_factory=Counter)
    sql: Counter[str] = field(default_factory=Counter)
    stages: dict[str, _Stage] = field(default_factory=dict)
    db_opened: int = 0
    db_reused: int = 0
    slow_count: int = 0
    slow_ns: Counter[str] = field(default_factory=Counter)
    retries: int = 0
    rollbacks: int = 0

    def record(self, trace: _Trace, outcome: str) -> None:
        self.outcomes[outcome] += 1
        self.sql[outcome] += trace.calls["sql"]
        self.rollbacks += trace.calls["write_rollback"] + trace.calls["auth_rollback"]
        self.retries += max(0, trace.calls["write_connect"] - 1)
        if outcome != "created":
            return
        self.db_opened += trace.calls["db_opened"]
        self.db_reused += trace.calls["db_reused"]
        if trace.elapsed["handler"] > 700_000_000:
            self.slow_count += 1
            self.slow_ns.update(trace.elapsed)
        # Each stage contributes once per created order, including internal retries.
        for name, elapsed in trace.elapsed.items():
            if name not in self.stages:
                self.stages[name] = _Stage()
            self.stages[name].observe(elapsed, trace.calls[name])

    def report(self) -> dict[str, object]:
        return {
            "schema": "order_timing_v1",
            "minute_utc": self.minute * 60,
            "pid": os.getpid(),
            "outcomes": dict(self.outcomes),
            "sql_calls": dict(self.sql),
            "handler_over_700ms": {
                "count": self.slow_count,
                "stage_ns": dict(self.slow_ns),
            },
            "write_retries": self.retries,
            "rollbacks": self.rollbacks,
            "upper_ms": [*LIMITS, None],
            "created": {
                k: {"calls": v.calls, "total_ns": v.total_ns, "bins": v.bins.copy()}
                for k, v in self.stages.items()
            },
        }


def _emit(report: dict[str, object]) -> None:
    logging.getLogger("gunicorn.error").info(
        "campus_order_timing %s", json.dumps(report, separators=(",", ":"))
    )


class OrderTimings:
    """One bounded window per worker. Never average percentiles across workers."""

    def __init__(self, emit: Callable[[dict[str, object]], None] = _emit) -> None:
        self._lock = Lock()
        self._window: _Window | None = None
        self._emit = emit

    def begin(self, trace: _Trace) -> bool:
        return True

    def record(self, trace: _Trace, outcome: str) -> None:
        previous = None
        with self._lock:
            minute = int(time() // 60)
            if self._window is None or self._window.minute != minute:
                previous = self._window
                self._window = _Window(minute)
            self._window.record(trace, outcome)
        if previous is not None:
            self._emit(previous.report())

    def flush(self) -> None:
        with self._lock:
            previous, self._window = self._window, None
        if previous is not None:
            self._emit(previous.report())


NODES = ("edge-app-01", "edge-app-02", "app-03")


@dataclass(frozen=True)
class Schedule:
    run: str
    version: str
    start: int
    minutes: int

    def __post_init__(self) -> None:
        if not (
            re.fullmatch(r"p9-[0-9a-f]{16}", self.run)
            and re.fullmatch(r"p4-[0-9a-f]{16}", self.version)
            and type(self.start) is int
            and self.start > 0
            and self.start % 60 == 0
            and type(self.minutes) is int
            and 1 <= self.minutes <= 30
        ):
            raise ValueError("Invalid order timing schedule")

    @property
    def end(self) -> int:
        return self.start + self.minutes * 60


class ScheduledTimings(OrderTimings):
    """Admit by UTC handler start. Hold a closed minute until its last request finishes."""

    def __init__(
        self,
        plan: Schedule,
        node: str,
        emit: Callable[[dict[str, object]], None] = _emit,
    ) -> None:
        super().__init__(emit)
        if node not in NODES or time() >= plan.start:
            raise ValueError("Unreviewed node or missed start of timing window")
        self.plan = plan
        self.node = node
        self._pending: Counter[int] = Counter()
        self._remaining = {t: _Window(t // 60) for t in range(plan.start, plan.end, 60)}
        self._stop = Event()

    def begin(self, trace: _Trace) -> bool:
        with self._lock:
            minute = int(time() // 60) * 60
            if minute not in self._remaining:
                return False
            self._pending[minute] += 1
            trace.minute = minute
            return True

    def record(self, trace: _Trace, outcome: str) -> None:
        with self._lock:
            self._remaining[trace.minute].record(trace, outcome)
            self._pending[trace.minute] -= 1

    def flush(self) -> None:
        # Never emit partial windows as complete. A missing record invalidates analysis.
        with self._lock:
            now = time()
            ready = [
                self._remaining.pop(t)
                for t in list(self._remaining)
                if now >= t + 60 and not self._pending[t]
            ]
        for window in ready:
            report = window.report()
            report.update(
                schema="order_timing_v3",
                created_connections={
                    "opened": window.db_opened,
                    "reused": window.db_reused,
                },
                node=self.node,
                run=self.plan.run,
                version=self.plan.version,
            )
            self._emit(report)

    def _watch(self) -> None:
        while not self._stop.wait(1):
            try:
                self.flush()
            except Exception:
                # Never replay a possibly emitted record. The offline validator fails closed.
                pass
            if not self._remaining:
                break

    def start(self) -> None:
        worker = Thread(target=self._watch, name="order-timing", daemon=True)
        worker.start()

        def finish() -> None:
            self._stop.set()
            worker.join(timeout=2)
            self.flush()

        atexit.register(finish)


def _synthetic(app: Flask) -> bool:
    db = app.config.get("DB_NAME", os.environ.get("DB_NAME"))
    return db in ("campus_meals_test", "campus_meals_bench")


def configure(app: Flask) -> None:
    enabled = app.config.get("ORDER_TIMING", os.environ.get("ORDER_TIMING") == "1")
    if enabled is True and _synthetic(app):
        fields = ("ORDER_TIMING_RUN", "ORDER_TIMING_FROM", "ORDER_TIMING_MINUTES")
        if not app.testing or any(key in os.environ for key in fields):
            try:
                plan = Schedule(
                    os.environ.get(fields[0], ""),
                    os.environ.get("APP_VERSION", ""),
                    int(os.environ.get(fields[1], "0")),
                    int(os.environ.get(fields[2], "0")),
                )
                scheduled = ScheduledTimings(plan, os.environ.get("APP_NODE", ""))
                if not app.testing:
                    scheduled.start()
            except (ValueError, RuntimeError):
                logging.getLogger("gunicorn.error").warning(
                    "Order timing disabled: invalid or missed schedule"
                )
                return
            app.extensions["order_timing"] = scheduled
            return
        timings = OrderTimings()
        app.extensions["order_timing"] = timings


def measure_submit(view: Callable[[], Response]) -> Callable[[], Response]:
    @wraps(view)
    def measured() -> Response:
        timings: OrderTimings | None = current_app.extensions.get("order_timing")
        if (
            timings is None
            or request.endpoint != "meals.api_place_order"
            or not _synthetic(current_app)
        ):
            return view()
        trace = _Trace()
        if not timings.begin(trace):
            return view()
        token = _active.set(trace)
        outcome = "failed"
        start = perf_counter_ns()
        try:
            response = view()
            outcome = {201: "created", 200: "replayed"}.get(
                response.status_code, "failed"
            )
            return response
        finally:
            _active.reset(token)
            try:
                trace.add("handler", start)
                timings.record(trace, outcome)
            except Exception:
                # Never turn an already committed order into a failure on telemetry errors.
                pass

    return measured
