"""Controller journal failures stop all following synthetic guest operations."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from test_release import NEW, NEW_VERSION, OLD, ROLES, FakeBackend, manifest
from test_remote_core import inventory_document
from test_remote_journal_controllers import ControllerTransport

from deploy.p4 import release
from deploy.p4.release_remote import execute
from deploy.remote.core import Gateway, RemoteUncertain


@pytest.mark.parametrize("persistent", [False, True], ids=["transient", "persistent"])
@pytest.mark.parametrize("operation", ["rollout", "rollback"])
@pytest.mark.parametrize(
    "event,occurrence",
    [
        ("preflight_passed", 1),
        ("drain_start", 1),
        ("drain_start", 3),
        ("drained", 1),
        ("drained", 3),
        ("replace_start", 1),
        ("replace_start", 2),
        ("direct_ready", 1),
        ("direct_ready", 2),
        ("business_verified", 1),
        ("business_verified", 2),
        ("node_committed", 1),
        ("node_committed", 2),
        ("terminal_commit", 1),
    ],
)
def test_controller_record_failure_preserves_both_locks_and_stops_transport(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    persistent: bool,
    operation: str,
    event: str,
    occurrence: int,
) -> None:
    transport = ControllerTransport(tmp_path / "guest", inventory_document())
    candidate = manifest()
    candidate["format"] = 2
    candidate.pop("settings_sha256")
    candidate["settings_refs"] = dict(transport.settings_refs)
    previous = None
    if operation == "rollback":
        setup = Gateway(
            transport.inventory, transport, tmp_path / "setup.json", "journal-setup-01"
        )
        previous = execute(setup, tmp_path / "setup", candidate)
        transport.calls.clear()
    gateway = Gateway(
        transport.inventory, transport, tmp_path / "gateway.json", "journal-record-01"
    )
    folder = tmp_path / "release"
    failure: dict[str, Any] = {}
    seen = 0
    save = release.write_json
    target = (
        event
        if event != "terminal_commit"
        else ("release_committed" if operation == "rollout" else "rollback_committed")
    )

    def fail_record(path: Path, value: dict[str, Any]) -> None:
        nonlocal seen
        if path != folder / "release.json":
            save(path, value)
            return
        if failure and persistent:
            raise OSError("synthetic persistent controller storage failure")
        if not failure and value["events"][-1]["action"] == target:
            seen += 1
        if not failure and seen == occurrence:
            failure["calls"] = len(transport.calls)
            failure["event"] = copy.deepcopy(value["events"][-1])
            raise OSError("synthetic controller storage failure")
        save(path, value)

    monkeypatch.setattr(release, "write_json", fail_record)
    with pytest.raises(RemoteUncertain, match="journal could not be persisted"):
        execute(gateway, folder, candidate, previous=previous)
    assert failure["event"]["action"] == target
    assert transport.calls[failure["calls"] :] == []
    assert gateway.uncertain
    assert (folder / "controller.lock").is_file()
    shared_lock = (
        transport.root / "var/lib/campus-meals/remote/operation.lock/owner.json"
    )
    assert shared_lock.is_file()
    assert not any(action == "lock.release" for _, action in transport.calls)
    if not persistent:
        saved = json.loads((folder / "release.json").read_text(encoding="utf-8"))
        assert saved["status"] == "reconciliation_required"
        assert saved["journal_failed"] is True
    monkeypatch.setattr(release, "write_json", save)
    with pytest.raises(RemoteUncertain):
        gateway.request(ROLES[0], "release.config", {})
    assert transport.calls[failure["calls"] :] == []


@pytest.mark.parametrize("persistent", [False, True], ids=["transient", "persistent"])
@pytest.mark.parametrize(
    "event",
    [
        "node_failed",
        "node_restored",
        "node_recovery_complete",
        "node_recovery_failed",
        "release_aborted_and_restored",
        "release_recovery_failed",
        "rollback_failed",
    ],
)
def test_record_failure_during_recovery_never_continues_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, persistent: bool, event: str
) -> None:
    backend = FakeBackend(tmp_path)
    previous = None
    if event == "rollback_failed":
        previous = release.Controller(backend, tmp_path / "setup.json").rollout(
            manifest()
        )
        backend.ready_errors.add((ROLES[1], OLD))
    else:
        backend.ready_errors.add(
            (ROLES[1] if event == "release_recovery_failed" else ROLES[0], NEW)
        )
        if event in {"node_recovery_failed", "release_recovery_failed"}:
            backend.replace_errors.add((ROLES[0], OLD))
    backend.calls.clear()
    controller = release.Controller(backend, tmp_path / "release.json")
    failure: dict[str, Any] = {}
    save = release.write_json

    def fail_record(path: Path, value: dict[str, Any]) -> None:
        if failure and persistent:
            raise OSError("synthetic persistent storage failure during recovery")
        if not failure and value["events"][-1]["action"] == event:
            failure["calls"] = len(backend.calls)
            raise OSError("synthetic storage failure during recovery")
        save(path, value)

    monkeypatch.setattr(release, "write_json", fail_record)
    with pytest.raises(RemoteUncertain):
        if previous is None:
            controller.rollout(manifest())
        else:
            controller.rollback(previous)
    assert failure
    assert backend.calls[failure["calls"] :] == []
    assert controller.state["status"] == "reconciliation_required"
    assert controller.state["journal_failed"] is True
    assert backend.lock_path.is_file()


@pytest.mark.parametrize(
    "entry", ["record", "begin", "change_one", "verify_data", "rollout", "rollback"]
)
def test_controller_remains_quarantined_after_local_storage_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry: str
) -> None:
    backend = FakeBackend(tmp_path)
    controller = release.Controller(backend, tmp_path / "release.json")
    save = release.write_json

    def fail_record(path: Path, value: dict[str, Any]) -> None:
        raise OSError("synthetic unavailable storage")

    monkeypatch.setattr(release, "write_json", fail_record)
    with pytest.raises(RemoteUncertain):
        controller.rollout(manifest())
    calls = list(backend.calls)
    monkeypatch.setattr(release, "write_json", save)
    with pytest.raises(RemoteUncertain):
        if entry == "record":
            controller.record("retry")
        elif entry == "begin":
            controller.begin(manifest())
        elif entry == "change_one":
            controller.change_one(ROLES[0], NEW, NEW_VERSION)
        elif entry == "verify_data":
            controller.verify_data()
        elif entry == "rollout":
            controller.rollout(manifest())
        else:
            controller.rollback({})
    assert backend.calls == calls
    with pytest.raises(release.ReleaseError, match="Another release"):
        release.Controller(backend, tmp_path / "different.json").rollout(manifest())
    assert backend.calls == calls


def test_uncertain_marker_failure_does_not_mask_original_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend(tmp_path)
    controller = release.Controller(backend, tmp_path / "release.json")
    original = RemoteUncertain("synthetic lost guest response")
    replace = backend.replace

    def lost_response(role: str, image: str, version: str) -> None:
        replace(role, image, version)
        raise original

    save = release.write_json

    def fail_marker(path: Path, value: dict[str, Any]) -> None:
        if value["status"] == "reconciliation_required":
            raise OSError("synthetic marker storage failure")
        save(path, value)

    monkeypatch.setattr(backend, "replace", lost_response)
    monkeypatch.setattr(release, "write_json", fail_marker)
    with pytest.raises(RemoteUncertain) as caught:
        controller.rollout(manifest())
    assert caught.value is original
    assert controller.quarantined
    assert controller.state["journal_failed"] is True
    assert backend.lock_path.exists()
    assert backend.replacements() == [("replace", ROLES[0], NEW, NEW_VERSION)]


@pytest.mark.parametrize("stage", ["archive_settings", "data"])
def test_uncertain_begin_before_state_initialization_quarantines_controller(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    backend = FakeBackend(tmp_path)
    controller = release.Controller(backend, tmp_path / "release.json")
    failure: dict[str, Any] = {}
    original = RemoteUncertain("synthetic preparation outcome unknown")

    def uncertain_archive(destination: Path) -> None:
        failure["calls"] = len(backend.calls)
        raise original

    def uncertain_data() -> dict[str, Any]:
        failure["calls"] = len(backend.calls)
        raise original

    if stage == "archive_settings":
        monkeypatch.setattr(backend, stage, uncertain_archive)
    else:
        monkeypatch.setattr(backend, stage, uncertain_data)
    with pytest.raises(RemoteUncertain) as caught:
        controller.rollout(manifest())
    assert caught.value is original
    assert controller.quarantined
    assert controller.state["status"] == "reconciliation_required"
    assert backend.calls[failure["calls"] :] == []
    assert backend.lock_path.exists()
    with pytest.raises(RemoteUncertain):
        controller.begin(manifest())
    assert backend.calls[failure["calls"] :] == []
