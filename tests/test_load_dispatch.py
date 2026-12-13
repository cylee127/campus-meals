"""Dispatch and evidence collection must not hold each other up."""

import gc
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from scenarios import load


def target():
    return load.Target(443, ssl.create_default_context(), "127.0.0.1")


def student():
    return load.Student("synthetic", "synthetic-cookie", "synthetic-csrf")


def response():
    return 201, {"order": {"id": 1, "inventory_id": 3, "status": "PLACED"}}, ""


def test_slow_result_output_does_not_block_later_dispatch(monkeypatch):
    third_sent = threading.Event()
    sent = []
    written = []

    def request(*args, **kwargs):
        sent.append(time.monotonic())
        if len(sent) == 3:
            third_sent.set()
        return response()

    def write(row):
        assert third_sent.wait(0.5), "Writing evidence blocked subsequent requests"
        written.append(row)

    monkeypatch.setattr(load.Target, "request", request)
    zero = time.monotonic() + 0.05
    rows = load.run_schedule(
        target(),
        [load.Scheduled(i, i * 0.06, student(), "order", 3, str(i)) for i in range(3)],
        zero,
        0.3,
        write,
        max_workers=3,
        max_lateness=0.05,
        drain_seconds=1,
    )
    assert len(sent) == 3 and len(rows) == 3 and rows == written
    assert all(r["ok"] for r in rows)
    assert not any(t.name == "meals-result-writer" for t in threading.enumerate())


def test_writer_failure_invalidates_run_and_joins_workers(monkeypatch):
    monkeypatch.setattr(load.Target, "request", lambda *a, **k: response())

    def write(row):
        raise OSError("simulated full result disk")

    with pytest.raises(RuntimeError, match="Result writer failed"):
        load.run_schedule(
            target(),
            [load.Scheduled(0, 0, student(), "order", 3, "key")],
            time.monotonic() + 0.05,
            0.2,
            write,
            max_workers=1,
            drain_seconds=1,
        )
    assert not any(
        t.name.startswith(("meals-sample", "meals-result-writer"))
        for t in threading.enumerate()
    )


def test_actual_worker_start_past_slot_deadline_never_sends(monkeypatch):
    calls = []
    monkeypatch.setattr(load.Target, "request", lambda *a, **k: calls.append(True))
    actual = target()
    monkeypatch.setattr(load.time, "monotonic", lambda: 100.02)
    row = load.perform(
        actual,
        student(),
        "order",
        3,
        "key",
        100,
        start_deadline=101,
        dispatch_deadline=100.01,
    )
    assert not calls
    assert row["reason"] == "late_worker_start" and not row["started"]


def test_warm_pool_creates_all_workers_before_measurement():
    barrier = threading.Barrier(5)

    def identity():
        barrier.wait(timeout=2)
        return threading.get_ident()

    with ThreadPoolExecutor(max_workers=4) as pool:
        load.warm_workers(pool, 4)
        futures = [pool.submit(identity) for _ in range(4)]
        barrier.wait(timeout=2)
        assert len({f.result(timeout=2) for f in futures}) == 4


def test_schedule_is_materialized_before_clock_and_dispatch(tmp_path, monkeypatch):
    cohort = [student()] * 10
    seen = []
    original = load.actions

    def actions(users, seed):
        seen.append(seed)
        return original(users, seed)

    def dispatch(actual, schedule, zero, duration, write, **kwargs):
        assert seen == [731, 732]
        assert isinstance(schedule, list) and len(schedule) == 120
        assert kwargs["executor"] is not None
        assert kwargs["max_lateness"] == 1 and duration == 120
        raise RuntimeError("inspected before network")

    monkeypatch.setattr(load, "actions", actions)
    monkeypatch.setattr(load, "generator_counters", lambda: {})
    monkeypatch.setattr(load, "run_schedule", dispatch)
    with pytest.raises(RuntimeError, match="before network"):
        load.measure(target(), cohort, [3], 2, 1, 731, tmp_path)


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("crash", [True, False])
def test_bounded_sampling_restores_gc_policy_on_success_and_failure(
    tmp_path, monkeypatch, enabled, crash
):
    original = gc.isenabled()

    def measured(*args):
        assert not gc.isenabled()
        if crash:
            raise RuntimeError("simulated sampling failure")
        return {"status": "synthetic"}

    monkeypatch.setattr(load, "_measure", measured)
    try:
        gc.enable() if enabled else gc.disable()
        if crash:
            with pytest.raises(RuntimeError, match="sampling failure"):
                load.measure(target(), [student()] * 10, [3], 2, 1, 731, tmp_path)
        else:
            assert load.measure(
                target(), [student()] * 10, [3], 2, 1, 731, tmp_path
            ) == {"status": "synthetic"}
        assert gc.isenabled() == enabled
    finally:
        gc.enable() if original else gc.disable()


def test_unbounded_sampling_rejected_before_pool_or_artifact(tmp_path, monkeypatch):
    monkeypatch.setattr(
        load, "warm_workers", lambda *a: pytest.fail("pool was started")
    )
    with pytest.raises(ValueError, match="bounded supported"):
        load.measure(target(), [student()] * 10, [3], 60, 1, 731, tmp_path)
    assert not list(tmp_path.iterdir())
