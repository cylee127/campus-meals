import base64
import copy
import hashlib
import ipaddress
import json
import struct
from uuid import UUID, uuid4

import pytest

from deploy.remote.cli import preview
from deploy.remote.core import (
    Gateway,
    RemoteError,
    RemoteUncertain,
    expected_identity,
    validate_inventory,
)
from deploy.remote.guest import GuestContext, dispatch


def inventory_document():
    roles = ("edge-app-01", "edge-app-02", "db-primary", "db-replica", "ops-01")
    blob = (
        struct.pack(">I", 11)
        + b"ssh-ed25519"
        + struct.pack(">I", 32)
        + bytes(range(32))
    )
    protected_ids = [str(UUID(int=100 + i)) for i in range(3)]
    return {
        "format": 1,
        "account_id": str(UUID(int=1)),
        "zone_id": str(UUID(int=2)),
        "network_id": str(UUID(int=3)),
        "network_cidr": "10.77.12.0/24",
        "protected_vm_ids": protected_ids,
        "protected_vm_ids_sha256": hashlib.sha256(
            "\n".join(sorted(protected_ids)).encode("utf-8")
        ).hexdigest(),
        "hosts": {
            role: {
                "vm_id": str(UUID(int=10 + index)),
                "instance_id": str(UUID(int=20 + index)),
                "hostname": "campus-meals-" + role,
                "ip": f"10.77.12.{index + 10}",
                "host_key": "ssh-ed25519 " + base64.b64encode(blob).decode(),
            }
            for index, role in enumerate(roles)
        },
    }


@pytest.fixture
def remote_inventory():
    return inventory_document()


class LocalGuestTransport:
    """Same target lock dispatcher on a temp filesystem; no SSH process exists."""

    def __init__(self, root, inventory):
        self.root = root
        self.inventory = inventory
        self.calls = []
        self.lose_reply = False
        self.changed = False

    def send(self, role, packet):
        self.calls.append((role, packet["action"]))
        if packet["action"].startswith("e."):
            self.changed = True
            if self.lose_reply:
                raise RemoteUncertain("simulated response loss after mutation")
            return {"verified": True}
        context = GuestContext(role, self.root, expected_identity(self.inventory, role))
        return dispatch(packet, context)


@pytest.mark.parametrize(
    "change",
    [
        lambda value: value.update(format=True),
        lambda value: value.update(network_id="not-a-uuid"),
        lambda value: value.update(network_cidr="8.8.8.0/24"),
        lambda value: value.update(protected_vm_ids=[]),
        lambda value: value["protected_vm_ids"].pop(),
        lambda value: value["protected_vm_ids"].append(str(uuid4())),
        lambda value: value.update(protected_vm_ids_sha256="0" * 64),
        lambda value: value.pop("protected_vm_ids_sha256"),
        lambda value: value["hosts"].pop("ops-01"),
        lambda value: value["hosts"]["edge-app-01"].update(
            vm_id=value["protected_vm_ids"][0]
        ),
        lambda value: value["hosts"]["edge-app-01"].update(ip="10.88.12.10"),
        lambda value: value["hosts"]["edge-app-01"].update(ip="10.77.12.11"),
        lambda value: value["hosts"]["edge-app-01"].update(hostname="other-guest"),
        lambda value: value["hosts"]["edge-app-01"].update(host_key="ssh-ed25519 AAAA"),
        lambda value: value.update(bundle_sha256="changed"),
    ],
)
def test_unreviewed_target_rejected_before_any_transport(remote_inventory, change):
    change(remote_inventory)
    with pytest.raises(RemoteError):
        validate_inventory(remote_inventory)


@pytest.mark.parametrize(
    "cidr", ["127.0.0.0/24", "169.254.12.0/24", "192.0.2.0/24", "100.64.0.0/24"]
)
def test_non_rfc1918_network_with_matching_hosts_is_rejected(remote_inventory, cidr):
    network = ipaddress.IPv4Network(cidr)
    remote_inventory["network_cidr"] = cidr
    for index, host in enumerate(remote_inventory["hosts"].values()):
        host["ip"] = str(network.network_address + index + 10)
    with pytest.raises(RemoteError, match="RFC1918"):
        validate_inventory(remote_inventory)


def test_preview_is_offline_and_inventory_is_copied(remote_inventory):
    accepted = validate_inventory(remote_inventory)
    remote_inventory["hosts"]["ops-01"]["ip"] = "10.77.12.200"
    assert accepted["hosts"]["ops-01"]["ip"] != "10.77.12.200"
    result = preview(accepted, "release")
    assert result["ssh_calls"] == result["cloud_api_calls"] == 0
    assert result["executable"] is False
    assert result["network_verified_live"] is False


def test_mutation_requires_shared_lock_and_fixed_action(tmp_path, remote_inventory):
    transport = LocalGuestTransport(tmp_path, remote_inventory)
    gateway = Gateway(
        remote_inventory, transport, tmp_path / "run.json", "remote-test-01"
    )
    for role, action, mutate in [
        ("edge-app-01", "e.switch", True),
        ("db-primary", "e.switch", True),
        ("edge-app-01", "e.switch", False),
        ("edge-app-01", "arbitrary.shell", True),
    ]:
        with pytest.raises(RemoteError):
            gateway.request(role, action, {}, mutate=mutate)
    assert all(action == "identity" for _, action in transport.calls)
    assert transport.changed is False


@pytest.mark.parametrize("handler_fails", [False, True])
def test_guest_journal_failure_after_mutation_is_uncertain(
    tmp_path, remote_inventory, monkeypatch, handler_fails
):
    from deploy.remote import guest

    context = GuestContext(
        "edge-app-01", tmp_path, expected_identity(remote_inventory, "edge-app-01")
    )
    request = packet(remote_inventory)
    request.update(
        role="edge-app-01",
        action="e.switch",
        expected=context.inventory_identity,
        token="a" * 64,
        payload={"profile": "benchmark"},
    )
    effects = []

    def action(*args):
        effects.append("changed")
        if handler_fails:
            raise OSError("synthetic post-change error")
        return {"changed": True}

    def broken_record(*args):
        raise OSError("synthetic journal I/O failure")

    monkeypatch.setattr(guest, "dispatch_action", action)
    monkeypatch.setattr(guest, "atomic_json", broken_record)
    with pytest.raises(RemoteUncertain):
        dispatch(request, context)
    assert effects == ["changed"]
    with pytest.raises(RemoteError):
        dispatch(request, context)
    assert effects == ["changed"]


def test_target_lock_excludes_release_and_profile_from_other_pc(
    tmp_path, remote_inventory
):
    transport = LocalGuestTransport(tmp_path / "guest", remote_inventory)
    first = Gateway(
        remote_inventory, transport, tmp_path / "pc-one.json", "remote-pc-one"
    )
    second = Gateway(
        remote_inventory, transport, tmp_path / "pc-two.json", "remote-pc-two"
    )
    with first.exclusive("release"):
        with pytest.raises(RemoteError):
            with second.exclusive("profile"):
                pytest.fail("The second PC acquired the same target lock")
        first.request("edge-app-01", "e.switch", {"profile": "work"}, mutate=True)
    assert first.state["status"] == "complete"
    assert not (transport.root / "var/lib/campus-meals/remote/operation.lock").exists()


def test_response_loss_blocks_replay_rollback_and_unlock(tmp_path, remote_inventory):
    transport = LocalGuestTransport(tmp_path / "guest", remote_inventory)
    gateway = Gateway(
        remote_inventory, transport, tmp_path / "run.json", "remote-test-01"
    )
    with pytest.raises(RemoteUncertain):
        with gateway.exclusive("profile"):
            transport.lose_reply = True
            gateway.request(
                "edge-app-01", "e.switch", {"profile": "benchmark"}, mutate=True
            )
    calls = list(transport.calls)
    with pytest.raises(RemoteUncertain):
        gateway.request("edge-app-01", "e.switch", {"profile": "work"}, mutate=True)
    assert transport.calls == calls
    assert transport.changed
    assert (
        transport.root / "var/lib/campus-meals/remote/operation.lock/owner.json"
    ).is_file()
    assert gateway.state["status"] == "uncertain"
    assert "lock.release" not in [action for _, action in transport.calls]
    assert "simulated response loss" not in gateway.journal.read_text()


@pytest.mark.parametrize("return_normally", [True, False])
def test_unresolved_known_failure_keeps_lock(
    tmp_path, remote_inventory, return_normally
):
    transport = LocalGuestTransport(tmp_path / "guest", remote_inventory)
    gateway = Gateway(
        remote_inventory, transport, tmp_path / "run.json", "remote-test-01"
    )
    if return_normally:
        with gateway.exclusive("reset"):
            gateway.hold("failed_blocked")
    else:
        with pytest.raises(RemoteError):
            with gateway.exclusive("reset"):
                raise RemoteError("Known failed restore")
    assert gateway.state["status"] == "review_required"
    assert (
        transport.root / "var/lib/campus-meals/remote/operation.lock/owner.json"
    ).is_file()


def packet(inventory, *, action="lock.acquire", mutate=True):
    return {
        "format": 1,
        "run_id": "remote-test-01",
        "request_id": str(uuid4()),
        "role": "ops-01",
        "action": action,
        "mutate": mutate,
        "expected": expected_identity(inventory, "ops-01"),
        "payload": {"operation": "release"},
        "token": None,
    }


def test_guest_rejects_duplicate_mutation_without_second_execution(
    tmp_path, remote_inventory
):
    context = GuestContext(
        "ops-01", tmp_path, expected_identity(remote_inventory, "ops-01")
    )
    request = packet(remote_inventory)
    first = dispatch(request, context)
    with pytest.raises(RemoteError):
        dispatch(request, context)
    owner = json.loads(
        (tmp_path / "var/lib/campus-meals/remote/operation.lock/owner.json").read_text()
    )
    assert owner["token"] == first["token"]


def test_wrong_guest_identity_has_zero_filesystem_changes(tmp_path, remote_inventory):
    request = packet(remote_inventory)
    identity = copy.deepcopy(request["expected"])
    identity["instance_id"] = "different-guest"
    with pytest.raises(RemoteError):
        dispatch(request, GuestContext("ops-01", tmp_path, identity))
    assert list(tmp_path.iterdir()) == []


def test_journal_cannot_be_reused_or_redirected(tmp_path, remote_inventory):
    path = tmp_path / "run.json"
    path.write_text("original")
    with pytest.raises(RemoteError):
        Gateway(
            remote_inventory,
            LocalGuestTransport(tmp_path, remote_inventory),
            path,
            "remote-test-01",
        )
    assert path.read_text() == "original"


def test_inventory_role_is_rechecked_immediately_before_mutation(
    tmp_path, remote_inventory
):
    transport = LocalGuestTransport(tmp_path / "guest", remote_inventory)
    gateway = Gateway(
        remote_inventory, transport, tmp_path / "run.json", "remote-test-01"
    )
    with pytest.raises(RemoteError):
        with gateway.exclusive("release"):
            transport.inventory = copy.deepcopy(remote_inventory)
            transport.inventory["hosts"]["edge-app-01"]["instance_id"] = "new-guest"
            gateway.request("edge-app-01", "e.switch", {}, mutate=True)
    assert transport.changed is False


@pytest.mark.parametrize("count", [2, 3])
def test_preview_binds_approved_topology_only(count, remote_inventory, tmp_path):
    from deploy.remote.execute import dispatch as run_operation

    if count == 3:
        row = dict(remote_inventory["hosts"]["edge-app-01"])
        row.update(
            vm_id=str(uuid4()),
            instance_id=str(uuid4()),
            hostname="campus-meals-app-03",
            ip="10.77.12.93",
        )
        remote_inventory["hosts"]["app-03"] = row
        remote_inventory["app_count"] = count
    expected = set(remote_inventory["hosts"])
    for operation in ("profile", "reset"):
        view = preview(remote_inventory, operation)
        assert set(view["roles"]) == expected
        actions = {row["action"]: set(row["roles"]) for row in view["actions_catalog"]}
        assert actions["e.preflight"] == expected
        assert actions["e.block"] == {"edge-app-01", "edge-app-02"}
        assert actions["e.switch"] == expected - {"ops-01", "db-primary", "db-replica"}
    if count == 3:
        transport = LocalGuestTransport(tmp_path, remote_inventory)
        gateway = Gateway(
            remote_inventory, transport, tmp_path / "guard.json", "guard-test-01"
        )
        for operation in ("release", "ingress"):
            with pytest.raises(RemoteError):
                preview(remote_inventory, operation)
            with pytest.raises(RemoteError):
                with gateway.exclusive(operation):
                    pytest.fail("Old two-app workflow reached the growth inventory.")
        for operation in ("release", "rollback"):
            with pytest.raises(RemoteError, match="growth topology"):
                run_operation(gateway, operation, tmp_path, {})
        assert not transport.calls
