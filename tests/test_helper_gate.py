"""Synthetic roots only: maintenance excludes existing C/E protocol activity."""

import copy
import json
from contextlib import contextmanager
from pathlib import Path

import pytest

from deploy.maintenance import helper_gate as gate
from deploy.remote import guest
from deploy.remote.core import RemoteRejected

OLD, NEW = "a" * 64, "b" * 64
RUN = "helper-update-test-20261210"


@pytest.fixture
def case(tmp_path):
    root = tmp_path / "guest"
    (root / gate.STATE.lstrip("/")).mkdir(parents=True)
    identity = {
        "role": "ops-01",
        "account_id": "11111111-1111-4111-8111-111111111111",
        "zone_id": "22222222-2222-4222-8222-222222222222",
        "network_id": "33333333-3333-4333-8333-333333333333",
        "vm_id": "44444444-4444-4444-8444-444444444444",
        "instance_id": "synthetic-instance",
        "hostname": "campus-meals-ops-01",
        "ip": "10.42.0.31",
        "bundle_sha256": OLD,
    }
    return root, RUN, identity, OLD, NEW


def at(case, absolute):
    return case[0] / absolute.lstrip("/")


def test_hold_blocks_new_rpc_and_old_operation_then_explicit_finalization(case):
    root, _, identity, _, _ = case
    with gate.exclusive(root):
        gate.begin_hold(*case)
        assert gate.require_hold(*case)["kind"] == "helper-maintenance"
    assert gate.blocked(root)
    context = guest.GuestContext("ops-01", root, identity, "synthetic-old-run", None)
    with pytest.raises(RemoteRejected, match="maintenance"):
        guest.dispatch({}, context)
    with pytest.raises(RuntimeError):
        guest.lock_action("lock.acquire", {"operation": "release"}, context)
    with pytest.raises(gate.MaintenanceError):
        with gate.shared(root):
            pytest.fail("maintenance RPC was admitted")
    with gate.exclusive(root):
        gate.release_hold(*case)
    assert not gate.blocked(root)
    with gate.shared(root):
        assert not gate.blocked(root)
    receipt = at(case, gate.STATE + "/helper-maintenance-finish-" + RUN + ".json")
    assert json.loads(receipt.read_text())["status"] == "unlock_intent"


@pytest.mark.parametrize("operation", ["release", "profile", "reset"])
def test_normal_operation_owner_does_not_block_existing_rpc(case, operation):
    root, _, identity, _, _ = case
    ctx = guest.GuestContext("ops-01", root, identity, "synthetic-existing", None)
    guest.lock_action("lock.acquire", {"operation": operation}, ctx)
    before = at(case, gate.OPERATION + "/owner.json").read_bytes()
    assert not gate.blocked(root)
    with gate.exclusive(root):
        with pytest.raises(gate.MaintenanceError, match="operation"):
            gate.begin_hold(*case)
    assert at(case, gate.OPERATION + "/owner.json").read_bytes() == before
    assert not at(case, gate.MARKER).exists()


@pytest.mark.parametrize("part", ["marker", "owner", "empty-directory"])
def test_partial_or_corrupted_hold_is_never_considered_clear(case, part):
    root = case[0]
    if part == "marker":
        gate.persist(at(case, gate.MARKER), {"incomplete": True})
    else:
        at(case, gate.OPERATION).mkdir()
        if part == "owner":
            path = at(case, gate.OPERATION + "/owner.json")
            path.write_text("not-json")
            path.chmod(0o600)
    assert gate.blocked(root)
    with pytest.raises(gate.MaintenanceError):
        gate.require_hold(*case)


@pytest.mark.parametrize("fail_call", [1, 2])
def test_hold_persistence_failure_retains_blocking_directory(
    case, monkeypatch, fail_call
):
    calls = 0
    original = gate.persist

    def fault(path, value):
        nonlocal calls
        calls += 1
        if calls == fail_call:
            raise OSError("synthetic storage failure")
        original(path, value)

    monkeypatch.setattr(gate, "persist", fault)
    with gate.exclusive(case[0]):
        with pytest.raises(gate.MaintenanceUncertain):
            gate.begin_hold(*case)
    assert gate.blocked(case[0])
    assert at(case, gate.OPERATION).is_dir()
    with pytest.raises(gate.MaintenanceError):
        gate.begin_hold(*case)


def test_binding_allows_new_identity_but_not_changed_target(case):
    with gate.exclusive(case[0]):
        gate.begin_hold(*case)
        current = list(copy.deepcopy(case))
        current[2]["bundle_sha256"] = NEW
        gate.require_hold(*current)
        current[2]["vm_id"] = "55555555-5555-4555-8555-555555555555"
        with pytest.raises(gate.MaintenanceError, match="scope"):
            gate.require_hold(*current)


@pytest.mark.parametrize(
    "field,value",
    [
        ("role", "db-replica"),
        ("hostname", "other"),
        ("vm_id", "invalid"),
        ("bundle_sha256", "c" * 64),
    ],
)
def test_unreviewed_binding_rejected_without_creating_hold(case, field, value):
    altered = list(copy.deepcopy(case))
    altered[2][field] = value
    with pytest.raises(gate.MaintenanceError):
        gate.begin_hold(*altered)
    assert not at(case, gate.OPERATION).exists()


def test_finalize_failure_after_unlink_does_not_claim_hold_retained(case, monkeypatch):
    with gate.exclusive(case[0]):
        gate.begin_hold(*case)
        sync = gate.sync_directory

        def fail_after_unlock(path):
            if path == at(case, gate.STATE) and not at(case, gate.OPERATION).exists():
                raise OSError("synthetic final directory fsync failure")
            sync(path)

        monkeypatch.setattr(gate, "sync_directory", fail_after_unlock)
        with pytest.raises(gate.MaintenanceUncertain, match="inspection"):
            gate.release_hold(*case)
    assert not gate.blocked(case[0])
    with pytest.raises(gate.MaintenanceError):
        gate.release_hold(*case)


def test_unexpected_lock_file_prevents_finalization(case):
    with gate.exclusive(case[0]):
        gate.begin_hold(*case)
        gate.persist(at(case, gate.OPERATION + "/unexpected.json"), {})
        with pytest.raises(gate.MaintenanceError):
            gate.release_hold(*case)
    assert gate.blocked(case[0])


def test_guest_entry_holds_shared_gate_before_context_and_dispatch(monkeypatch):
    events = []

    @contextmanager
    def shared(root):
        assert root == Path("/")
        events.append("lock")
        yield
        events.append("unlock")

    def context():
        assert events == ["lock"]
        events.append("context")
        return object()

    def dispatch(packet, context):
        assert events == ["lock", "context"]
        events.append("dispatch")
        return {"status": "synthetic"}

    import io

    monkeypatch.setattr(guest.helper_gate, "shared", shared)
    monkeypatch.setattr(guest, "production_context", context)
    monkeypatch.setattr(guest, "dispatch", dispatch)
    monkeypatch.setattr(guest.sys, "stdin", io.StringIO("{}"))
    guest.main()
    assert events == ["lock", "context", "dispatch", "unlock"]
