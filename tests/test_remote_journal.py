"""PC journal failures never authorize another remote action or automatic unlock."""

import json

import pytest

from deploy.remote import core
from deploy.remote.core import Gateway, RemoteError, RemoteRejected, RemoteUncertain
from tests.test_remote_core import LocalGuestTransport, inventory_document


class PcWriteFault:
    """Fail only the PC journal; the temp guest keeps its real lock dispatcher."""

    def __init__(self, monkeypatch, gateway, predicate, *, persistent=False):
        self.original = core.atomic_json
        self.journal = gateway.journal
        self.predicate = predicate
        self.persistent = persistent
        self.triggered = False
        self.enabled = True
        monkeypatch.setattr(core, "atomic_json", self.write)

    def write(self, path, value):
        if self.enabled and path == self.journal:
            selected = (not self.triggered and self.predicate(value)) or (
                self.triggered and self.persistent
            )
            if selected:
                self.triggered = True
                raise OSError("synthetic private journal path must not escape")
        self.original(path, value)


def event_is(action, status):
    def selected(state):
        return bool(state["events"]) and (
            state["events"][-1]["action"],
            state["events"][-1]["status"],
        ) == (action, status)

    return selected


@pytest.fixture
def pc_run(tmp_path):
    inventory = inventory_document()
    transport = LocalGuestTransport(tmp_path / "guest", inventory)
    gateway = Gateway(inventory, transport, tmp_path / "pc.json", "pc-journal-test")
    owner = transport.root / "var/lib/campus-meals/remote/operation.lock/owner.json"
    return gateway, transport, owner


def switch_profile(gateway):
    return gateway.request(
        "edge-app-01", "e.switch", {"profile": "benchmark"}, mutate=True
    )


def assert_stopped_after_storage_recovers(gateway, transport, fault):
    assert fault.triggered
    fault.enabled = False
    assert_run_stopped(gateway, transport)


def assert_run_stopped(gateway, transport):
    assert gateway.uncertain is True
    assert gateway.state["status"] == "uncertain"
    before = list(transport.calls)
    with pytest.raises(RemoteUncertain):
        gateway.ensure_identity("ops-01")
    with pytest.raises(RemoteUncertain):
        switch_profile(gateway)
    with pytest.raises(RemoteUncertain):
        gateway.hold("manual_review")
    with pytest.raises(RemoteUncertain):
        with gateway.exclusive("profile"):
            pytest.fail("A stopped run must not enter a new operation.")
    assert gateway.state["status"] == "uncertain"
    assert transport.calls == before


@pytest.mark.parametrize("persistent", [False, True], ids=["transient", "persistent"])
def test_first_requested_write_failure_sends_nothing(pc_run, monkeypatch, persistent):
    gateway, transport, owner = pc_run
    fault = PcWriteFault(
        monkeypatch, gateway, event_is("identity", "requested"), persistent=persistent
    )
    with pytest.raises(RemoteUncertain):
        gateway.ensure_identity("ops-01")
    assert transport.calls == []
    assert not owner.exists()
    assert_stopped_after_storage_recovers(gateway, transport, fault)


@pytest.mark.parametrize("status", ["requested", "confirmed"])
@pytest.mark.parametrize("persistent", [False, True], ids=["transient", "persistent"])
def test_lock_acquisition_journal_failure_never_enters_body(
    pc_run, monkeypatch, status, persistent
):
    gateway, transport, owner = pc_run
    fault = PcWriteFault(
        monkeypatch,
        gateway,
        event_is("lock.acquire", status),
        persistent=persistent,
    )
    with pytest.raises(RemoteUncertain):
        with gateway.exclusive("profile"):
            pytest.fail("The acquisition journal did not become durable.")
    acquired = status == "confirmed"
    assert owner.exists() is acquired
    assert transport.calls.count(("ops-01", "lock.acquire")) == int(acquired)
    assert ("ops-01", "lock.release") not in transport.calls
    assert_stopped_after_storage_recovers(gateway, transport, fault)


@pytest.mark.parametrize("persistent", [False, True], ids=["transient", "persistent"])
def test_active_snapshot_failure_keeps_target_lock(pc_run, monkeypatch, persistent):
    gateway, transport, owner = pc_run
    fault = PcWriteFault(
        monkeypatch,
        gateway,
        lambda state: state["status"] == "active",
        persistent=persistent,
    )
    with pytest.raises(RemoteUncertain):
        with gateway.exclusive("profile"):
            pytest.fail("The active operation was not durably recorded.")
    assert owner.exists()
    assert ("ops-01", "lock.release") not in transport.calls
    assert_stopped_after_storage_recovers(gateway, transport, fault)


@pytest.mark.parametrize("status", ["requested", "confirmed"])
@pytest.mark.parametrize("persistent", [False, True], ids=["transient", "persistent"])
def test_mutation_journal_failure_blocks_replay_and_rollback(
    pc_run, monkeypatch, status, persistent
):
    gateway, transport, owner = pc_run
    fault = PcWriteFault(
        monkeypatch, gateway, event_is("e.switch", status), persistent=persistent
    )
    with pytest.raises(RemoteUncertain):
        with gateway.exclusive("profile"):
            switch_profile(gateway)
    changed = status == "confirmed"
    assert transport.changed is changed
    assert transport.calls.count(("edge-app-01", "e.switch")) == int(changed)
    assert owner.exists()
    assert ("ops-01", "lock.release") not in transport.calls
    assert_stopped_after_storage_recovers(gateway, transport, fault)


@pytest.mark.parametrize(
    ("failure", "status"),
    [
        (RemoteUncertain("Synthetic lost response."), "uncertain"),
        (RemoteRejected("Synthetic known rejection."), "rejected"),
        (OSError("Synthetic transport failure."), "uncertain"),
    ],
    ids=["uncertain", "rejected", "transport-error"],
)
@pytest.mark.parametrize("persistent", [False, True], ids=["transient", "persistent"])
def test_error_record_write_failure_preserves_uncertain_contract(
    pc_run, monkeypatch, failure, status, persistent
):
    gateway, transport, owner = pc_run
    original_send = transport.send

    def fail_mutation(role, packet):
        if packet["action"] == "e.switch":
            transport.calls.append((role, packet["action"]))
            raise failure
        return original_send(role, packet)

    monkeypatch.setattr(transport, "send", fail_mutation)
    fault = PcWriteFault(
        monkeypatch, gateway, event_is("e.switch", status), persistent=persistent
    )
    with pytest.raises(RemoteUncertain) as caught:
        with gateway.exclusive("profile"):
            switch_profile(gateway)
    if isinstance(failure, RemoteUncertain):
        assert caught.value is failure
    assert transport.calls.count(("edge-app-01", "e.switch")) == 1
    assert owner.exists()
    assert ("ops-01", "lock.release") not in transport.calls
    assert_stopped_after_storage_recovers(gateway, transport, fault)


@pytest.mark.parametrize("boundary", ["hold", "known-error", "uncertain-error"])
@pytest.mark.parametrize("persistent", [False, True], ids=["transient", "persistent"])
def test_operation_exit_record_failure_retains_lock(
    pc_run, monkeypatch, boundary, persistent
):
    gateway, transport, owner = pc_run
    status = "uncertain" if boundary == "uncertain-error" else "review_required"
    fault = PcWriteFault(
        monkeypatch,
        gateway,
        lambda state: state["status"] == status,
        persistent=persistent,
    )
    with pytest.raises(RemoteUncertain):
        with gateway.exclusive("profile"):
            if boundary == "hold":
                gateway.hold("manual_review")
            elif boundary == "known-error":
                raise RemoteError("Synthetic controller failure.")
            else:
                raise RemoteUncertain("Synthetic controller uncertainty.")
    assert owner.exists()
    assert ("ops-01", "lock.release") not in transport.calls
    assert_stopped_after_storage_recovers(gateway, transport, fault)


@pytest.mark.parametrize("boundary", ["requested", "confirmed", "complete"])
@pytest.mark.parametrize("persistent", [False, True], ids=["transient", "persistent"])
def test_final_release_record_failure_never_reacquires_or_releases_again(
    pc_run, monkeypatch, boundary, persistent
):
    gateway, transport, owner = pc_run
    predicate = (
        (lambda state: state["status"] == "complete")
        if boundary == "complete"
        else event_is("lock.release", boundary)
    )
    fault = PcWriteFault(monkeypatch, gateway, predicate, persistent=persistent)
    with pytest.raises(RemoteUncertain):
        with gateway.exclusive("profile"):
            switch_profile(gateway)
    released = boundary != "requested"
    assert owner.exists() is not released
    assert transport.calls.count(("ops-01", "lock.acquire")) == 1
    assert transport.calls.count(("ops-01", "lock.release")) == int(released)
    if released:
        assert gateway.token is None
        assert gateway.operation is None
    assert_stopped_after_storage_recovers(gateway, transport, fault)


def test_healthy_journal_keeps_normal_operation_flow(pc_run, monkeypatch):
    gateway, transport, owner = pc_run
    fault = PcWriteFault(monkeypatch, gateway, lambda state: False)
    with gateway.exclusive("profile"):
        assert switch_profile(gateway) == {"verified": True}
    assert not fault.triggered
    assert gateway.uncertain is False
    assert gateway.token is None
    assert gateway.operation is None
    assert not owner.exists()
    assert transport.calls.count(("ops-01", "lock.acquire")) == 1
    assert transport.calls.count(("edge-app-01", "e.switch")) == 1
    assert transport.calls.count(("ops-01", "lock.release")) == 1
    assert (
        json.loads(gateway.journal.read_text(encoding="utf-8"))["status"] == "complete"
    )


@pytest.mark.parametrize("reply", [{}, {"owned": False}, {"owned": 1}])
def test_unverified_release_reply_blocks_reacquisition(pc_run, monkeypatch, reply):
    gateway, transport, owner = pc_run
    original_send = transport.send

    def unverified_release(role, packet):
        result = original_send(role, packet)
        return reply if packet["action"] == "lock.release" else result

    monkeypatch.setattr(transport, "send", unverified_release)
    with pytest.raises(RemoteUncertain):
        with gateway.exclusive("profile"):
            switch_profile(gateway)
    # The guest released its lock, but the PC must not infer success from this reply.
    assert not owner.exists()
    assert transport.calls.count(("ops-01", "lock.acquire")) == 1
    assert transport.calls.count(("ops-01", "lock.release")) == 1
    assert_run_stopped(gateway, transport)
