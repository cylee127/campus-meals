import json
import ssl
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import pytest

from scenarios import load, probe
from scenarios.http_deadline import InvalidResponse, RequestDeadline
from scenarios.load import Scheduled, Student, Target, perform, run_schedule, summarize

STUDENT = Student("synthetic-student", "synthetic-cookie", "synthetic-csrf")


@pytest.fixture
def target() -> Target:
    # The fake request method below never opens this loopback endpoint.
    return Target(443, ssl.create_default_context(), "127.0.0.1", request_timeout=4)


def good_response() -> tuple[int, dict[str, Any], str]:
    return 201, {"order": {"id": 17, "inventory_id": 3, "status": "PLACED"}}, ""


def test_worker_does_not_start_http_after_the_sampling_window(
    target: Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def request(self: Target, *args: Any, **kwargs: Any) -> tuple[int, Any, str]:
        calls.append("sent")
        return good_response()

    monkeypatch.setattr(Target, "request", request)
    with monkeypatch.context() as clock:
        clock.setattr(time, "monotonic", lambda: 100.0)
        row = perform(
            target,
            STUDENT,
            "order",
            3,
            "new-key",
            90,
            deadline=110,
            start_deadline=100,
            scheduled=9.9,
            request_index=7,
        )
    assert calls == []
    assert row["started"] is False and row["completed"] is False
    assert row["reason"] == "window_closed"
    assert row["start"] is None and row["end"] is None
    assert row["request_index"] == 7


@pytest.mark.parametrize("global_deadline, expected", [(100.3, 100.3), (120.0, 104.0)])
def test_perform_passes_the_earlier_request_or_global_deadline(
    target: Target,
    monkeypatch: pytest.MonkeyPatch,
    global_deadline: float,
    expected: float,
) -> None:
    deadlines: list[float] = []

    def request(self: Target, *args: Any, **kwargs: Any) -> tuple[int, Any, str]:
        deadlines.append(kwargs["deadline"])
        return good_response()

    monkeypatch.setattr(Target, "request", request)
    times = iter([100.0, 100.2])
    with monkeypatch.context() as clock:
        clock.setattr(time, "monotonic", lambda: next(times))
        row = perform(
            target, STUDENT, "order", 3, "new-key", 90, deadline=global_deadline
        )
    assert deadlines == [expected]
    assert row["started"] is True and row["completed"] is True
    assert row["outcome"] == "success" and row["ok"] is True


def test_response_arriving_after_deadline_is_not_a_success(
    target: Target,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(Target, "request", lambda *args, **kwargs: good_response())
    times = iter([100.0, 100.31])
    with monkeypatch.context() as clock:
        clock.setattr(time, "monotonic", lambda: next(times))
        row = perform(target, STUDENT, "order", 3, "new-key", 90, deadline=100.3)
    assert row["completed"] is True  # A whole response arrived, but too late.
    assert row["ok"] is False and row["outcome"] == "timeout"


@pytest.mark.parametrize(
    "error, outcome, completed, status",
    [
        (RequestDeadline(), "timeout", False, 0),
        (ConnectionResetError(), "transport_error", False, 0),
        (InvalidResponse(502, True), "invalid_response", True, 502),
        (InvalidResponse(200, False), "invalid_response", False, 200),
    ],
)
def test_transport_failures_keep_started_requests_and_completion_state(
    target: Target,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    outcome: str,
    completed: bool,
    status: int,
) -> None:
    def request(self: Target, *args: Any, **kwargs: Any) -> tuple[int, Any, str]:
        raise error

    monkeypatch.setattr(Target, "request", request)
    row = perform(target, STUDENT, "order", 3, "new-key", time.monotonic())
    assert row["started"] is True and row["ok"] is False
    assert row["completed"] is completed
    assert row["outcome"] == outcome and row["status"] == status


def test_schedule_records_post_window_slots_without_sending_them(
    target: Target,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent_at: list[float] = []

    def request(self: Target, *args: Any, **kwargs: Any) -> tuple[int, Any, str]:
        sent_at.append(time.monotonic())
        return good_response()

    monkeypatch.setattr(Target, "request", request)
    zero = time.monotonic() + 0.02
    duration = 0.15
    schedule = [
        Scheduled(i, at, STUDENT, "order", 3, f"key-{i}")
        for i, at in enumerate([0.0, duration, duration + 0.1])
    ]
    written: list[dict[str, Any]] = []
    rows = run_schedule(
        target,
        schedule,
        zero,
        duration,
        written.append,
        max_workers=1,
        max_lateness=0.1,
        drain_seconds=0.2,
    )
    assert rows == written and len(rows) == 3
    assert len(sent_at) == 1 and sent_at[0] < zero + duration
    by_index = {row["request_index"]: row for row in rows}
    assert by_index[0]["ok"] is True
    assert all(by_index[i]["reason"] == "window_closed" for i in [1, 2])


def test_capacity_slots_are_logged_and_workers_finish_before_return(
    target: Target,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    release = threading.Event()
    worker_ids: list[int] = []
    deadlines: list[float] = []

    def request(self: Target, *args: Any, **kwargs: Any) -> tuple[int, Any, str]:
        worker_ids.append(threading.get_ident())
        deadlines.append(kwargs["deadline"])
        if not release.wait(timeout=0.5):
            raise TimeoutError(
                "The synthetic capacity test did not release its worker."
            )
        return good_response()

    monkeypatch.setattr(Target, "request", request)
    zero = time.monotonic() + 0.02
    written: list[dict[str, Any]] = []

    def write(row: dict[str, Any]) -> None:
        written.append(row)
        if row.get("reason") == "capacity":
            release.set()

    schedule = [
        Scheduled(0, 0, STUDENT, "order", 3, "key-0"),
        Scheduled(1, 0.04, STUDENT, "order", 3, "key-1"),
    ]
    try:
        rows = run_schedule(
            target,
            schedule,
            zero,
            0.15,
            write,
            max_workers=1,
            max_lateness=0.1,
            drain_seconds=0.2,
        )
    finally:
        release.set()
    assert rows == written and len(rows) == 2
    by_index = {row["request_index"]: row for row in rows}
    assert by_index[0]["ok"] is True
    assert by_index[1]["started"] is False and by_index[1]["reason"] == "capacity"
    # The final half of this short drain window is reserved for worker cleanup.
    assert deadlines == [pytest.approx(zero + 0.25)]
    assert len(worker_ids) == 1
    assert not (set(worker_ids) & {thread.ident for thread in threading.enumerate()})


def test_late_schedule_does_not_send_a_catch_up_burst(
    target: Target,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[str] = []

    def request(self: Target, *args: Any, **kwargs: Any) -> tuple[int, Any, str]:
        sent.append("sent")
        return good_response()

    monkeypatch.setattr(Target, "request", request)
    zero = time.monotonic() - 0.5
    schedule = [Scheduled(i, i * 0.01, STUDENT, "order", 3, str(i)) for i in range(5)]
    rows = run_schedule(
        target,
        schedule,
        zero,
        1,
        lambda row: None,
        max_lateness=0.1,
        drain_seconds=0.2,
    )
    assert sent == []
    assert len(rows) == 5 and all(row["reason"] == "late_schedule" for row in rows)


def successful_rows(count: int) -> list[dict[str, Any]]:
    return [
        dict(
            user=STUDENT.name,
            verb=("order", "menu", "history")[i % 3],
            start=float(i),
            end=i + 0.1,
            ms=100.0,
            ok=True,
            status=201 if i % 3 == 0 else 200,
            started=True,
            completed=True,
            outcome="success",
        )
        for i in range(count)
    ]


def test_summary_keeps_timeouts_and_incomplete_requests_in_success_denominator() -> (
    None
):
    rows = successful_rows(60)
    rows[1].update(
        ok=False, status=0, completed=False, outcome="timeout", end=5, ms=4000
    )
    rows[2].update(
        ok=False, status=0, completed=False, outcome="transport_error", end=3
    )
    rows[3].update(ok=False, status=503, outcome="http_error", end=13, ms=10000)
    rows[4].update(
        end=71, ms=67000
    )  # Complete, but outside the 10-second drain budget.
    rows[5] = load.unsent(STUDENT, "history", 5, 5, "capacity")
    report = summarize(rows, users=1, minutes=1, rps=1)
    assert report["scheduled"] == 60
    assert report["started"] == 59 and report["unsent_in_window"] == 1
    assert report["completed"] == 57 and report["incomplete"] == 2
    assert report["successful"] == 55 and report["failed"] == 4
    assert report["timeouts"] == 1
    assert report["observed_success_ratio"] == pytest.approx(55 / 59)
    assert sum(report["outcome_counts"].values()) == 59
    assert report["successful_p95_ms"] == {"menu": 100, "order": 100, "history": 100}
    assert report["completed_in_window_rps"] == pytest.approx(56 / 60)
    assert report["valid_offered_load"] is False
    assert report["latency_error_targets_met"] is False


def test_all_uncompleted_requests_cannot_report_success_or_latency() -> None:
    rows = successful_rows(60)
    for row in rows:
        row.update(ok=False, completed=False, outcome="timeout", status=0)
    report = summarize(rows, users=1, minutes=1, rps=1)
    assert report["started"] == report["failed"] == report["incomplete"] == 60
    assert report["completed"] == report["successful"] == 0
    assert report["observed_success_ratio"] == 0
    assert all(value is None for value in report["successful_p95_ms"].values())


def test_thirty_minute_slo_uses_actual_success_count_and_requires_valid_load() -> None:
    rows = successful_rows(1800)
    for row in rows[:18]:
        row.update(ok=False, completed=False, outcome="timeout", status=0)
    report = summarize(rows, users=1, minutes=30, rps=1)
    assert report["valid_offered_load"] is True
    assert report["observed_success_ratio"] == 0.99 and report["slo_30min"] is True
    rows[18].update(ok=False, completed=False, outcome="timeout", status=0)
    assert summarize(rows, users=1, minutes=30, rps=1)["slo_30min"] is False
    rows = successful_rows(1800)
    rows[-1] = load.unsent(STUDENT, "history", 1799, 1799, "capacity")
    report = summarize(rows, users=1, minutes=30, rps=1)
    assert report["observed_success_ratio"] == 1 and report["slo_30min"] is False


def test_observer_preserves_utc_and_null_completion_contract(
    target: Target,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def fake_schedule(
        actual_target: Target,
        schedule: Iterable[Scheduled],
        zero: float,
        duration: float,
        write: Callable[[dict[str, Any]], None],
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        assert actual_target is target
        assert zero == pytest.approx(100.05) and duration == 3
        slots = list(schedule)
        assert [slot.at for slot in slots] == [0, 1, 2]
        assert len({slot.key for slot in slots}) == 3
        rows = successful_rows(2)
        rows[0].update(scheduled=0, start=0.1, end=0.3, request_index=0)
        rows[1].update(
            scheduled=1,
            start=1.2,
            end=2.7,
            request_index=1,
            ok=False,
            completed=False,
            outcome="timeout",
        )
        rows.append(load.unsent(STUDENT, "order", 2, 2, "capacity"))
        for row in rows:
            write(row)
        return rows

    monkeypatch.setattr(probe, "run_schedule", fake_schedule)
    output = tmp_path / "observation.jsonl"
    with monkeypatch.context() as clock:
        clock.setattr(time, "monotonic", lambda: 100.0)
        clock.setattr(time, "time", lambda: 1000.0)
        probe.observe(target, STUDENT, 3, 3, output)
    rows = [
        json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()
    ]
    assert rows[0]["scheduled_utc"] == pytest.approx(1000.05)
    assert rows[0]["request_utc"] == pytest.approx(1000.15)
    assert rows[0]["response_utc"] == pytest.approx(1000.35)
    assert rows[0]["ended_utc"] == rows[0]["response_utc"]
    assert rows[1]["request_utc"] == pytest.approx(1001.25)
    assert rows[1]["response_utc"] is None
    assert rows[1]["ended_utc"] == pytest.approx(1002.75)
    assert rows[2]["scheduled_utc"] == pytest.approx(1002.05)
    assert (
        rows[2]["request_utc"]
        is rows[2]["response_utc"]
        is rows[2]["ended_utc"]
        is None
    )
    assert all(row["timestamp"].endswith("+00:00") for row in rows)
