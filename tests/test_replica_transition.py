"""Crash, retry, deadline and identity contracts without any guest connection."""

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from deploy.p7.replica_transition import (
    FILTERS,
    Contract,
    Controller,
    TransitionError,
    fingerprint,
    read_private,
    save_private,
)
from deploy.p8.conditions import operation_lock


@pytest.fixture
def approval() -> dict[str, Any]:
    return {
        "format": 1,
        "reviewed": True,
        "run_id": "align-20261206T030000Z",
        "primary_host": "10.22.1.20",
        "instance_id": "11111111-1111-4111-8111-111111111111",
        "old_id": "a" * 64,
        "image_id": "sha256:" + "b" * 64,
        "expires_at": 1600,
        "minimum_free_bytes": 4 * 1024**3,
        "maintenance": {
            "both_ingresses_blocked": True,
            "requests_drained": True,
            "backup_timers_paused": True,
            "source_ddl_and_writers_paused": True,
            "primary_preflight_passed": True,
            "project_operation_lock_held": True,
        },
    }


class FakeGuest:
    def __init__(self, journal: Path, fail: str = "") -> None:
        self.journal, self.fail = journal, fail
        self.calls: list[str] = []
        self.old_volume = {"orders": [1, 2, 3]}
        self.running = "old"

    def step(self, name: str) -> None:
        self.calls.append(name)
        if name != "preflight":
            state = read_private(self.journal)
            assert state["phase"] == name + "_pending"
        if name == self.fail:
            raise TimeoutError("sensitive SQL password=do-not-print")

    def preflight(self, contract: Contract) -> dict[str, Any]:
        self.step("preflight")
        return {"old_rows": fingerprint(self.old_volume), "original_position": 4321}

    def preserve(self, contract: Contract, baseline: dict[str, Any]) -> None:
        self.step("preserve")
        self.running = "none"

    def seed(self, contract: Contract, baseline: dict[str, Any]) -> None:
        self.step("seed")
        assert self.running == "none", "Two server-id=2 processes must never overlap"
        self.running = "candidate"

    def restart(self, contract: Contract, baseline: dict[str, Any]) -> None:
        self.step("restart")
        assert self.running == "candidate"

    def verify(self, contract: Contract, baseline: dict[str, Any]) -> dict[str, Any]:
        self.step("verify")
        assert fingerprint(self.old_volume) == baseline["old_rows"]
        return {"verified": True, "databases": 2, "new_write_test": False}

    def rollback(self, contract: Contract, baseline: dict[str, Any]) -> None:
        self.step("rollback")
        self.running = "old"
        assert fingerprint(self.old_volume) == baseline["old_rows"]
        assert baseline["original_position"] == 4321


def controller(tmp_path: Path, fail: str = "") -> tuple[Controller, FakeGuest]:
    journal = tmp_path / "runs" / "run" / "journal.json"
    guest = FakeGuest(journal, fail)
    return Controller(guest, journal, now=lambda: 1000, monotonic=lambda: 200), guest


def test_success_is_journaled_and_keeps_old_data(
    tmp_path: Path, approval: dict[str, Any]
) -> None:
    control, guest = controller(tmp_path)
    result = control.execute(approval)
    assert guest.calls == ["preflight", "preserve", "seed", "restart", "verify"]
    assert result == {
        "phase": "verified",
        "needs_review": False,
        "old_volume_preserved": True,
        "service_reopened": False,
        "benchmark_new_write_test": "not_performed",
        "vm_reboot": False,
    }
    state = read_private(control.journal)
    assert state["receipts"] == ["preserve", "seed", "restart", "verify"]
    assert guest.old_volume == {"orders": [1, 2, 3]}


@pytest.mark.parametrize("stage", ["preserve", "seed", "restart", "verify"])
def test_partial_failure_has_pending_intent_and_never_retries_or_leaks(
    tmp_path: Path, approval: dict[str, Any], stage: str
) -> None:
    control, guest = controller(tmp_path, stage)
    with pytest.raises(TransitionError) as error:
        control.execute(approval)
    assert "password" not in str(error.value)
    state = read_private(control.journal)
    assert state["phase"] == stage + "_pending"
    assert state["needs_review"] is True
    assert "do-not-print" not in control.journal.read_text()
    calls = guest.calls.copy()
    with pytest.raises(TransitionError, match="no automatic retry"):
        control.execute(approval)
    assert guest.calls == calls
    guest.fail = ""
    assert control.rollback(approval)["phase"] == "rolled_back"
    assert guest.running == "old"


def test_preflight_failure_does_not_create_journal_or_mutate(
    tmp_path: Path, approval: dict[str, Any]
) -> None:
    control, guest = controller(tmp_path, "preflight")
    with pytest.raises(TransitionError, match="Preflight rejected"):
        control.execute(approval)
    assert guest.calls == ["preflight"]
    assert not control.journal.exists()


@pytest.mark.parametrize(
    "field,value",
    [
        ("reviewed", False),
        ("reviewed", 1),
        ("format", True),
        ("run_id", "../other"),
        ("run_id", "align-20261206T030000Z;echo secret"),
        ("primary_host", "127.0.0.1"),
        ("primary_host", "8.8.8.8"),
        ("primary_host", "169.254.169.254"),
        ("primary_host", "::1"),
        ("primary_host", 169214228),
        ("instance_id", "other-vm"),
        ("old_id", "campus-meals-primary"),
        ("old_id", "a" * 12),
        ("image_id", "mariadb:latest"),
        ("expires_at", 999),
        ("expires_at", 2801),
        ("expires_at", True),
        ("minimum_free_bytes", 1024),
        ("minimum_free_bytes", True),
        ("maintenance", {}),
        ("maintenance", "yes"),
    ],
)
def test_invalid_scope_rejected_before_any_guest_call(
    tmp_path: Path, approval: dict[str, Any], field: str, value: Any
) -> None:
    approval[field] = value
    control, guest = controller(tmp_path)
    with pytest.raises(TransitionError):
        control.execute(approval)
    assert guest.calls == []


@pytest.mark.parametrize("value", [False, 1, "yes"])
def test_every_maintenance_condition_requires_actual_boolean(
    approval: dict[str, Any], value: Any
) -> None:
    for key in approval["maintenance"]:
        edited = copy.deepcopy(approval)
        edited["maintenance"][key] = value
        with pytest.raises(TransitionError):
            Contract.parse(edited, now=1000)


def test_extra_secret_field_is_rejected(approval: dict[str, Any]) -> None:
    approval["password"] = "forbidden"
    with pytest.raises(TransitionError, match="fields"):
        Contract.parse(approval, now=1000)


def test_exact_filters_and_owned_names(approval: dict[str, Any]) -> None:
    contract = Contract.parse(approval, now=1000)
    assert FILTERS == ("campus\\_meals.%", "campus\\_meals\\_bench.%")
    assert contract.new_volume != "campus-meals-replica-data"
    assert contract.saved_name != "campus-meals-replica"


def test_shared_lock_blocks_other_run_before_preflight(
    tmp_path: Path, approval: dict[str, Any]
) -> None:
    control, guest = controller(tmp_path)
    other = Controller(guest, control.journal.parent.parent / "other" / "journal.json")
    assert control.lock == other.lock
    with operation_lock(control.lock):
        with pytest.raises(FileExistsError):
            control.execute(approval)
    assert guest.calls == []


def test_deadline_blocks_mutation_even_if_wall_clock_moves_back(
    tmp_path: Path, approval: dict[str, Any]
) -> None:
    control, guest = controller(tmp_path)
    ticks = iter([200.0, 801.0])
    control.monotonic = lambda: next(ticks)
    with pytest.raises(TransitionError, match="deadline"):
        control.execute(approval)
    assert guest.calls == ["preflight"]
    assert read_private(control.journal)["needs_review"] is True


def test_expired_exact_approval_can_recover_but_modified_one_cannot(
    tmp_path: Path, approval: dict[str, Any]
) -> None:
    control, guest = controller(tmp_path, "seed")
    with pytest.raises(TransitionError):
        control.execute(approval)
    control.now = lambda: 9999
    guest.fail = ""
    edited = {**approval, "old_id": "c" * 64}
    with pytest.raises(TransitionError, match="exact recorded"):
        control.rollback(edited)
    assert "rollback" not in guest.calls
    assert control.rollback(approval)["phase"] == "rolled_back"


def test_uncertain_rollback_keeps_state_and_blocks_blind_retry(
    tmp_path: Path, approval: dict[str, Any]
) -> None:
    control, guest = controller(tmp_path)
    control.execute(approval)
    guest.fail = "rollback"
    with pytest.raises(TransitionError, match="uncertain"):
        control.rollback(approval)
    assert read_private(control.journal)["phase"] == "rollback_pending"
    previous = guest.calls.copy()
    with pytest.raises(TransitionError):
        control.rollback(approval)
    assert guest.calls == previous


def test_false_verification_never_reports_success(
    tmp_path: Path, approval: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    control, guest = controller(tmp_path)
    monkeypatch.setattr(guest, "verify", lambda *_: {"verified": False})
    with pytest.raises(TransitionError):
        control.execute(approval)
    assert read_private(control.journal)["phase"] == "verify_pending"


def test_private_json_rejects_nonobject_and_oversize(tmp_path: Path) -> None:
    path = tmp_path / "journal.json"
    path.write_text("[]")
    with pytest.raises(TransitionError):
        read_private(path)
    path.write_text("x" * (1024**2 + 1))
    with pytest.raises(TransitionError):
        read_private(path)
    save_private(path, {"phase": "verified"})
    assert json.loads(path.read_text()) == {"phase": "verified"}


def test_default_cli_describes_and_does_not_import_guest() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "deploy.p7.replica_transition"],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    assert json.loads(result.stdout)["default_executes"] is False
    rejected = subprocess.run(
        [sys.executable, "-m", "deploy.p7.replica_transition", "transition"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert rejected.returncode == 2
    assert "rejected" in rejected.stderr
