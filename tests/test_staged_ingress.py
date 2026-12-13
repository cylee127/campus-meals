import json
from contextlib import contextmanager

import pytest

from deploy.p5.staged_ingress import rollout_node, sha
from deploy.remote.core import RemoteError, RemoteUncertain
from deploy.remote.operations import EDGES


class Gateway:
    def __init__(self):
        self.configs = dict.fromkeys(EDGES, "original")
        self.calls = []
        self.lose_response = False
        self.locks = 0
        self.settings_refs = {
            role: str(index + 1) * 64 for index, role in enumerate(EDGES)
        }

    @contextmanager
    def exclusive(self, name):
        assert name == "ingress"
        self.locks += 1
        yield

    def request(self, role, action, payload, *, mutate=False):
        self.calls.append((role, action, mutate))
        expected_fields = {"settings_ref"}
        if action == "release.reload":
            expected_fields |= {"expected", "desired"}
        assert set(payload) == expected_fields
        if payload["settings_ref"] != self.settings_refs[role]:
            raise RemoteError("Guest settings reference is bound to another edge.")
        if action == "release.snapshot":
            assert not mutate
            return {
                "image_id": "sha256:" + "a" * 64,
                "version": "p4-" + "b" * 16,
                "settings_ref": self.settings_refs[role],
            }
        if action == "release.config":
            return {"config": self.configs[role], "sha256": sha(self.configs[role])}
        assert action == "release.reload" and mutate
        assert self.configs[role] == payload["expected"]
        self.configs[role] = payload["desired"]
        if self.lose_response:
            raise RemoteUncertain("Lost reply")
        return {"sha256": sha(self.configs[role]), "drained": True}


def perform(tmp_path, gateway, role=EDGES[0], **kwargs):
    return rollout_node(
        gateway,
        role=role,
        candidate="candidate",
        expected_sha256=sha("original"),
        approved_candidate_sha256=sha("candidate"),
        settings_refs=kwargs.pop("settings_refs", dict(gateway.settings_refs)),
        journal=tmp_path / f"{role}.json",
        verify=kwargs.pop(
            "verify", lambda role: {"tls": True, "business": True, "sessions": True}
        ),
        **kwargs,
    )


def test_one_node_per_invocation_and_first_rechecked(tmp_path):
    gateway = Gateway()
    first = perform(tmp_path, gateway)
    assert gateway.configs[EDGES[1]] == "original"
    second = perform(tmp_path, gateway, EDGES[1], first_receipt=first)
    assert second["status"] == "committed"
    assert all(v == "candidate" for v in gateway.configs.values())


def test_first_failure_restores_without_touching_second(tmp_path):
    gateway = Gateway()

    def verify(role):
        return {
            "tls": True,
            "business": gateway.configs[role] == "original",
            "sessions": True,
        }

    with pytest.raises(RemoteError, match="update failed"):
        perform(tmp_path, gateway, verify=verify)
    assert all(v == "original" for v in gateway.configs.values())
    assert not any(call[0] == EDGES[1] and call[2] for call in gateway.calls)
    assert (
        json.loads((tmp_path / f"{EDGES[0]}.json").read_text())["status"] == "restored"
    )


def test_response_loss_prevents_retry_or_restore(tmp_path):
    gateway = Gateway()
    gateway.lose_response = True
    with pytest.raises(RemoteUncertain):
        perform(tmp_path, gateway)
    assert len([c for c in gateway.calls if c[2]]) == 1
    assert (
        json.loads((tmp_path / f"{EDGES[0]}.json").read_text())["status"] == "unknown"
    )


def test_second_node_rejects_missing_or_drifted_receipt(tmp_path):
    gateway = Gateway()
    with pytest.raises(RemoteError, match="receipt"):
        perform(tmp_path, gateway, EDGES[1])
    with pytest.raises(RemoteError, match="changed"):
        perform(
            tmp_path,
            gateway,
            EDGES[1],
            first_receipt={
                "role": EDGES[0],
                "status": "committed",
                "candidate_sha256": sha("candidate"),
            },
        )
    assert not any(c[2] for c in gateway.calls)


@pytest.mark.parametrize(
    "refs",
    [
        None,
        {},
        {EDGES[0]: "1" * 64},
        {EDGES[0]: "1" * 64, EDGES[1]: "1" * 64},
        {EDGES[0]: "wrong", EDGES[1]: "2" * 64},
        {EDGES[0]: "1" * 64, EDGES[1]: "2" * 64, "db-primary": "3" * 64},
    ],
)
def test_invalid_references_fail_before_rpc_or_lock(tmp_path, refs):
    gateway = Gateway()
    with pytest.raises(RemoteError, match="reference"):
        perform(tmp_path, gateway, settings_refs=refs)
    assert gateway.calls == [] and gateway.locks == 0
    assert not list(tmp_path.iterdir())


def test_missing_required_references_cannot_start(tmp_path):
    gateway = Gateway()
    with pytest.raises(TypeError, match="settings_refs"):
        rollout_node(
            gateway,
            role=EDGES[0],
            candidate="candidate",
            expected_sha256=sha("original"),
            approved_candidate_sha256=sha("candidate"),
            journal=tmp_path / "journal.json",
            verify=lambda role: {},
        )
    assert gateway.calls == [] and gateway.locks == 0


def test_wrong_role_references_fail_guest_validation_before_lock(tmp_path):
    gateway = Gateway()
    swapped = {
        EDGES[0]: gateway.settings_refs[EDGES[1]],
        EDGES[1]: gateway.settings_refs[EDGES[0]],
    }
    with pytest.raises(RemoteError, match="another edge"):
        perform(tmp_path, gateway, settings_refs=swapped)
    assert gateway.calls == [(EDGES[0], "release.snapshot", False)]
    assert gateway.locks == 0
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("mismatch", ["wrong_role", "unknown_reference"])
def test_real_guest_rejects_reference_before_ingress_lock(
    tmp_path, monkeypatch, mismatch
):
    from test_release_remote import snapshot_guest

    from deploy.p4.release import ReleaseError
    from deploy.p4.release_guest import dispatch
    from deploy.p4.release_settings import create_reference

    guest, _ = snapshot_guest(tmp_path / "guest", monkeypatch)
    foreign = create_reference(
        guest.root,
        EDGES[1],
        guest.context.inventory_identity,
        guest.private_snapshot()["settings_sha256"],
    )
    gateway = Gateway()
    refs = {
        EDGES[0]: foreign if mismatch == "wrong_role" else "f" * 64,
        EDGES[1]: guest.settings_ref,
    }

    def request(role, action, payload, *, mutate=False):
        gateway.calls.append((role, action, mutate))
        assert role == EDGES[0] and action == "release.snapshot" and not mutate
        return dispatch(action, payload, guest)

    monkeypatch.setattr(gateway, "request", request)
    with pytest.raises(ReleaseError, match="reference"):
        perform(tmp_path, gateway, settings_refs=refs)
    assert gateway.calls == [(EDGES[0], "release.snapshot", False)]
    assert gateway.locks == 0
    assert not (tmp_path / f"{EDGES[0]}.json").exists()


def test_original_input_cannot_change_recovery_reference(tmp_path):
    gateway = Gateway()
    supplied = dict(gateway.settings_refs)

    def verify(role):
        supplied[role] = "c" * 64
        return {
            "tls": True,
            "business": gateway.configs[role] == "original",
            "sessions": True,
        }

    with pytest.raises(RemoteError, match="update failed"):
        perform(tmp_path, gateway, settings_refs=supplied, verify=verify)
    assert gateway.configs[EDGES[0]] == "original"
    assert (
        json.loads((tmp_path / f"{EDGES[0]}.json").read_text())["status"] == "restored"
    )
