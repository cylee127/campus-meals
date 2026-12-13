"""Offline controller contract tests; no SSH or cloud operations."""

import importlib.util
import json
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

source = Path(__file__).resolve().parents[1] / "driver.py"
sys.path.insert(0, str(source.parent))
spec = importlib.util.spec_from_file_location("s1_driver_tests", source)
assert spec and spec.loader
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
REAL_WORK = d.WORK


@pytest.mark.parametrize("error", [RuntimeError, KeyboardInterrupt])
def test_emergency_runs_before_observer_executor_waits(error):
    from sequence import guarded_observer_pool

    ready, release = threading.Event(), threading.Event()
    events = []

    def observe():
        ready.set()
        assert release.wait(2), "Recovery must not wait for observer termination"
        events.append("observer-finished")

    def emergency():
        events.append("cancel-and-recover")
        release.set()

    with pytest.raises(error):
        with guarded_observer_pool(emergency) as pool:
            pool.submit(observe)
            assert ready.wait(1)
            raise error("synthetic controller error")
    assert events == ["cancel-and-recover", "observer-finished"]


@pytest.mark.parametrize("skew", [0.01, 2.0])
def test_vip_pair_is_collected_concurrently_at_the_same_time(monkeypatch, skew):
    import sequence

    barrier = threading.Barrier(2, timeout=2)
    requested = []

    def read_snapshot(role, action, label, *, g, extra):
        requested.append(extra["sample_at_epoch"])
        barrier.wait()
        observed = extra["sample_at_epoch"] + (skew if role.endswith("02") else 0)
        return {
            "vip_observation_start_epoch": observed,
            "vip_observation_end_epoch": observed + 0.01,
        }

    monkeypatch.setattr(sequence.d, "call", read_snapshot)
    if skew < 0.5:
        assert len(sequence.state(None, "offline")) == 2
    else:
        with pytest.raises(AssertionError, match="contemporaneous"):
            sequence.state(None, "offline")
    assert len(set(requested)) == 1


def test_remote_observer_schedule_stops_when_cancelled(tmp_path):
    from observer_guest import cancellable_schedule

    from scenarios.load import Student

    cancel = tmp_path / "cancel"
    schedule = cancellable_schedule(
        Student("synthetic", "unused", "unused"), 200, "s1-test", cancel
    )
    assert next(schedule).index == 0
    cancel.touch()
    with pytest.raises(StopIteration):
        next(schedule)


@pytest.mark.parametrize(
    "count,approved,allowed",
    [(3, False, True), (4, False, False), (4, True, True), (5, True, False)],
)
def test_planned_order_budget_includes_failed_observations(
    tmp_path, monkeypatch, count, approved, allowed
):
    monkeypatch.setattr(d, "WORK", tmp_path)
    (tmp_path / "intents").mkdir()
    for i in range(count):
        (tmp_path / "intents" / (str(i) + "-observe.json")).write_text("{}")
    if approved:
        (tmp_path / "additional-approval.json").write_text(
            '{"approved_extra_s1_a_trials":1}'
        )
    if allowed:
        d.guard_order_budget()
    else:
        with pytest.raises(AssertionError):
            d.guard_order_budget()


def test_guest_call_asserts_lock_through_gateway_control_path(tmp_path, monkeypatch):
    inv = d.read(REAL_WORK / "inventory.json")
    binding = d.read(REAL_WORK / "binding.json")
    events = []

    class OfflineTransport:
        def send(self, role, envelope):
            events.append(envelope["action"])
            if envelope["action"] == "identity":
                return d.expected_identity(inv, role)
            if envelope["action"] == "lock.acquire":
                return {"token": "a" * 64}
            return {"owned": True}

    monkeypatch.setattr(d, "WORK", tmp_path)
    monkeypatch.setattr(d, "OUT", tmp_path / "public")
    monkeypatch.setattr(d, "bound", lambda: binding)
    monkeypatch.setattr(d, "inventory", lambda: inv)
    monkeypatch.setattr(
        d, "SshTransport", lambda *a, **k: SimpleNamespace(verify_settings=lambda: None)
    )
    monkeypatch.setattr(d, "ssh_runtime", lambda: ("not-executed", {}))
    monkeypatch.setattr(
        d.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                {"status": "PASS", "role": "edge-app-01", "action": "status"}
            ).encode(),
        ),
    )
    (tmp_path / "guest.py").write_text("# offline source")
    gateway = d.Gateway(
        inv, OfflineTransport(), tmp_path / "journal.json", "s1-offline-lock-contract"
    )
    with gateway.exclusive("profile"):
        d.call("edge-app-01", "status", "readback", g=gateway)
    assert events.count("lock.assert") == 1
    assert events[-1] == "lock.release"
