import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from deploy.p8 import conditions, reset_fixture
from deploy.p8.conditions import current_day, operation_lock
from deploy.p8.reset_fixture import reset_benchmark
from deploy.remote.core import RemoteUncertain


class FakeBackend:
    def __init__(self, failure: str = "") -> None:
        self.failure = failure
        self.calls: list[str] = []
        self.blocked = False

    def call(self, name: str) -> None:
        self.calls.append(name)
        if name == self.failure:
            raise RuntimeError("controlled local failure")

    def preflight(self, baseline: dict[str, Any]) -> None:
        self.call("preflight")

    def block(self) -> None:
        self.blocked = True
        self.call("block")

    def drain(self) -> None:
        self.call("drain")

    def assert_idle(self) -> None:
        self.call("assert_idle")

    def work_digest(self) -> str:
        self.call("work_digest")
        return (
            "9" if self.failure == "work_changed" and "restore" in self.calls else "1"
        ) * 64

    def restore_benchmark(self, baseline: dict[str, Any]) -> None:
        self.call("restore")

    def wait_replica(self) -> None:
        self.call("wait_replica")

    def benchmark_digest(self) -> str:
        self.call("benchmark_digest")
        return ("9" if self.failure == "bench_changed" else "2") * 64

    def clear_benchmark_cache(self) -> None:
        self.call("clear_cache")

    def verify_benchmark_cache(self) -> None:
        self.call("verify_cache")

    def resume(self) -> None:
        self.call("resume")
        self.blocked = False


@pytest.fixture
def baseline() -> dict[str, Any]:
    return {
        "format": 1,
        "profile": "benchmark",
        "database": "campus_meals_bench",
        "service_date": current_day().isoformat(),
        "snapshot_sha256": "1" * 64,
        "ledger_sha256": "2" * 64,
        "schema_sha256": "3" * 64,
        "students": 1000,
        "historical_orders": 100000,
        "historical_events": 400000,
    }


def test_reset_verifies_both_databases_before_resuming(
    baseline: dict[str, Any], tmp_path: Path
) -> None:
    backend = FakeBackend()
    result = reset_benchmark(
        backend,
        baseline,
        lock_path=tmp_path / "lock",
        journal_path=tmp_path / "journal.json",
    )
    assert result["status"] == "committed" and not backend.blocked
    assert backend.calls == [
        "preflight",
        "block",
        "drain",
        "assert_idle",
        "work_digest",
        "preflight",
        "restore",
        "wait_replica",
        "benchmark_digest",
        "work_digest",
        "clear_cache",
        "verify_cache",
        "work_digest",
        "resume",
    ]


@pytest.mark.parametrize(
    "failure",
    [
        "drain",
        "assert_idle",
        "restore",
        "wait_replica",
        "bench_changed",
        "work_changed",
        "clear_cache",
        "verify_cache",
        "resume",
    ],
)
def test_any_unverified_reset_keeps_traffic_blocked(
    baseline: dict[str, Any], tmp_path: Path, failure: str
) -> None:
    backend = FakeBackend(failure)
    journal = tmp_path / "journal.json"
    with pytest.raises((RuntimeError, ValueError)):
        reset_benchmark(
            backend, baseline, lock_path=tmp_path / "lock", journal_path=journal
        )
    assert backend.blocked
    record = json.loads(journal.read_text())
    assert record["status"] == (
        "failed_unconfirmed" if failure == "drain" else "failed_blocked"
    )
    assert record["maintenance_confirmed"] is (failure != "drain")
    if failure in {"drain", "assert_idle"}:
        assert "restore" not in backend.calls


@pytest.mark.parametrize(
    "invalid", ["work", "bad_snapshot", "preflight", "locked", "old_journal"]
)
def test_preflight_refusals_have_no_database_mutations(
    baseline: dict[str, Any], tmp_path: Path, invalid: str
) -> None:
    backend = FakeBackend("preflight" if invalid == "preflight" else "")
    lock, journal = tmp_path / "lock", tmp_path / "journal.json"
    profile = "work" if invalid == "work" else "benchmark"
    if invalid == "bad_snapshot":
        baseline["snapshot_sha256"] = "invalid"
    if invalid == "locked":
        lock.write_text("another-operation")
    if invalid == "old_journal":
        journal.write_text("prior-record")
    with pytest.raises((RuntimeError, ValueError, FileExistsError)):
        reset_benchmark(
            backend, baseline, profile=profile, lock_path=lock, journal_path=journal
        )
    assert not backend.blocked and "restore" not in backend.calls


def test_reset_shares_lock_with_profile_operations(
    baseline: dict[str, Any], tmp_path: Path
) -> None:
    lock = tmp_path / "lock"
    backend = FakeBackend()
    with operation_lock(lock), pytest.raises(FileExistsError):
        reset_benchmark(
            backend, baseline, lock_path=lock, journal_path=tmp_path / "journal.json"
        )
    assert not backend.calls


def test_journal_created_before_lock_acquisition_is_preserved(
    baseline: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "journal.json"

    @contextmanager
    def concurrent_lock(lock: Path) -> Iterator[None]:
        path.write_text("concurrent finished record")
        with operation_lock(lock):
            yield

    monkeypatch.setattr(reset_fixture, "operation_lock", concurrent_lock)
    backend = FakeBackend()
    with pytest.raises(ValueError, match="existing reset journals"):
        reset_benchmark(
            backend, baseline, lock_path=tmp_path / "lock", journal_path=path
        )
    assert path.read_text() == "concurrent finished record"
    assert not backend.calls


def test_predictable_old_partial_file_is_not_used_for_atomic_writes(
    baseline: dict[str, Any], tmp_path: Path
) -> None:
    partial = tmp_path / "journal.json.part"
    partial.write_text("unrelated existing partial")
    reset_benchmark(
        FakeBackend(),
        baseline,
        lock_path=tmp_path / "lock",
        journal_path=tmp_path / "journal.json",
    )
    assert partial.read_text() == "unrelated existing partial"
    assert not list(tmp_path.glob(".e-reset-*"))


def test_midnight_during_replica_wait_does_not_resume_an_old_business_day(
    baseline: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = date.fromisoformat(baseline["service_date"])
    day = [original]
    monkeypatch.setattr(conditions, "current_day", lambda: day[0])
    backend = FakeBackend()

    def crossed_midnight() -> None:
        backend.call("wait_replica")
        day[0] = original + timedelta(days=1)

    monkeypatch.setattr(backend, "wait_replica", crossed_midnight)
    with pytest.raises(RuntimeError, match="reset failed"):
        reset_benchmark(
            backend,
            baseline,
            lock_path=tmp_path / "lock",
            journal_path=tmp_path / "journal.json",
        )
    assert backend.blocked and "resume" not in backend.calls


def test_backend_cannot_redefine_the_frozen_baseline(
    baseline: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend()

    def alter_input(value: dict[str, Any]) -> None:
        backend.call("preflight")
        value["ledger_sha256"] = "f" * 64

    monkeypatch.setattr(backend, "preflight", alter_input)
    result = reset_benchmark(
        backend,
        baseline,
        lock_path=tmp_path / "lock",
        journal_path=tmp_path / "journal.json",
    )
    assert result["status"] == "committed"
    assert baseline["ledger_sha256"] == "2" * 64


def test_failed_barrier_is_recorded_as_unconfirmed_not_blocked(
    baseline: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend()

    def unavailable_barrier() -> None:
        backend.call("block")
        raise RuntimeError("fixture credential must not reach a journal")

    monkeypatch.setattr(backend, "block", unavailable_barrier)
    path = tmp_path / "journal.json"
    with pytest.raises(RuntimeError, match="review the journal") as error:
        reset_benchmark(
            backend, baseline, lock_path=tmp_path / "lock", journal_path=path
        )
    record = json.loads(path.read_text())
    assert record["status"] == "failed_unconfirmed"
    assert record["maintenance_confirmed"] is False
    assert "resume" not in backend.calls
    assert "credential" not in path.read_text() and "credential" not in str(error.value)


def test_snapshot_changed_after_drain_is_rejected_before_restore(
    baseline: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend()

    def preflight_again(value: dict[str, Any]) -> None:
        backend.call("preflight")
        if backend.calls.count("preflight") > 1:
            raise ValueError("snapshot changed")

    monkeypatch.setattr(backend, "preflight", preflight_again)
    with pytest.raises(RuntimeError, match="reset failed"):
        reset_benchmark(
            backend,
            baseline,
            lock_path=tmp_path / "lock",
            journal_path=tmp_path / "journal.json",
        )
    assert backend.blocked and "restore" not in backend.calls


def test_partial_resume_failure_restores_the_actual_write_fence(
    baseline: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend()
    write_fenced = [False]

    def drain_and_fence() -> None:
        backend.call("drain")
        assert backend.blocked
        write_fenced[0] = True

    def partial_resume() -> None:
        backend.call("resume")
        write_fenced[0] = False
        backend.blocked = False
        raise RuntimeError("Ingress reopen failed after restoring DB permissions.")

    monkeypatch.setattr(backend, "drain", drain_and_fence)
    monkeypatch.setattr(backend, "resume", partial_resume)
    journal = tmp_path / "journal.json"
    with pytest.raises(RuntimeError, match="reset failed"):
        reset_benchmark(
            backend, baseline, lock_path=tmp_path / "lock", journal_path=journal
        )
    assert backend.calls[-3:] == ["resume", "block", "drain"]
    assert backend.blocked and write_fenced[0]
    record = json.loads(journal.read_text())
    assert record["status"] == "failed_blocked"
    assert record["maintenance_confirmed"] is True


def test_failed_recovery_drain_cannot_claim_verified_maintenance(
    baseline: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend("resume")

    def drain_fails_after_resume() -> None:
        backend.call("drain")
        if "resume" in backend.calls:
            raise TimeoutError("Old workers or write permissions remain unverified.")

    monkeypatch.setattr(backend, "drain", drain_fails_after_resume)
    journal = tmp_path / "journal.json"
    with pytest.raises(RuntimeError, match="reset failed"):
        reset_benchmark(
            backend, baseline, lock_path=tmp_path / "lock", journal_path=journal
        )
    assert backend.calls[-3:] == ["resume", "block", "drain"]
    record = json.loads(journal.read_text())
    assert record["status"] == "failed_unconfirmed"
    assert record["maintenance_confirmed"] is False


def test_unknown_restore_never_retries_or_attempts_another_remote_barrier(
    baseline: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend()

    def lost_restore_reply(value: dict[str, Any]) -> None:
        backend.call("restore")
        raise RemoteUncertain("No acknowledgement")

    monkeypatch.setattr(backend, "restore_benchmark", lost_restore_reply)
    path = tmp_path / "journal.json"
    with pytest.raises(RemoteUncertain):
        reset_benchmark(
            backend, baseline, lock_path=tmp_path / "lock", journal_path=path
        )
    assert backend.calls[-1] == "restore"
    assert backend.calls.count("block") == 1
    record = json.loads(path.read_text())
    assert record["status"] == "uncertain"
    assert record["maintenance_confirmed"] is False
