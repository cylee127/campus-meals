"""Real controllers stop after PC journal failure; all guest effects are synthetic."""

import copy
import json

import pytest
import test_benchmark_reset
from test_profile_transition import FakeBackend as ProfileModel
from test_release import NEW, OLD, SCHEMA, FakeBackend, config, manifest
from test_remote_core import LocalGuestTransport, inventory_document

from deploy.p4.release_remote import execute
from deploy.p5.staged_ingress import rollout_node, sha
from deploy.p8.remote_alignment import reset, transition
from deploy.remote import core
from deploy.remote.operations import EDGES

baseline = test_benchmark_reset.baseline


class ControllerTransport(LocalGuestTransport):
    """Reuse real identity/lock dispatch and existing in-memory business fixtures."""

    def __init__(self, root, inventory):
        super().__init__(root, inventory)
        self.release = FakeBackend(root)
        configured = config()
        for index, role in enumerate(EDGES):
            configured = configured.replace(
                f"10.42.0.{11 + index}", inventory["hosts"][role]["ip"]
            )
        self.release.configs = dict.fromkeys(EDGES, configured)
        self.profile = ProfileModel(root)
        self.restored = False
        self.settings_refs = {
            role: str(index + 1) * 64 for index, role in enumerate(EDGES)
        }

    def send(self, role, packet):
        action = packet["action"]
        if action.startswith(("release.", "e.")):
            self.calls.append((role, action))
            if action.startswith("release."):
                return self.release_action(role, action, packet["payload"])
            return self.alignment_action(role, action, packet["payload"])
        return super().send(role, packet)

    def release_action(self, role, action, payload):
        if action == "release.preflight":
            assert payload["manifest"]["format"] == 2
            assert payload["manifest"]["settings_refs"] == self.settings_refs
            return {
                "schema_sha256": SCHEMA,
                "settings_ref": self.settings_refs[role],
                "settings_verified": True,
            }
        if action == "release.snapshot":
            assert payload == {"settings_ref": self.settings_refs[role]}
            row = self.release.snapshot(role)
            row.pop("settings_sha256")
            return {**row, "settings_ref": self.settings_refs[role]}
        if action == "release.archive":
            return {"archive_verified": True, "settings_ref": self.settings_refs[role]}
        if action == "release.business_preflight":
            assert payload["settings_ref"] == self.settings_refs[role]
            return {
                "status": "PASS",
                "role": role,
                "version": payload["version"],
                "scope_validated": True,
            }
        if action == "release.business":
            assert payload["settings_ref"] == self.settings_refs[role]
            assert self.release.nodes[role]["version"] == payload["version"]
            return {
                "status": "PASS",
                "role": role,
                "version": payload["version"],
                "created_orders": 1,
                "idempotent_retries": 1,
                "cancelled_orders": 1,
                "cancellation_confirmed": True,
                "inventory_consistent": True,
            }
        if action in {"release.data_capture", "release.data_verify"}:
            return {
                "mode": "live-anchors",
                "schema_sha256": SCHEMA,
                "schema_live_sha256": "c" * 64,
                "volume_identity": "d" * 64,
                "checkpoint_ref": "e" * 64,
                "protected_orders": 7,
                "preserved": True,
                "inventory_mismatches": 0,
            }
        if action == "release.config":
            assert payload == {"settings_ref": self.settings_refs[role]}
            value = self.release.config(role)
            return {"config": value, "sha256": sha(value)}
        if action == "release.reload":
            assert set(payload) == {"expected", "desired", "settings_ref"}
            assert payload["settings_ref"] == self.settings_refs[role]
            self.release.reload(role, payload["expected"], payload["desired"])
            return {"drained": True, "sha256": sha(self.release.configs[role])}
        if action == "release.replace":
            self.release.replace(role, payload["image_id"], payload["version"])
            return {"replaced": True}
        assert action == "release.ready"
        self.release.ready(role, payload["image_id"], payload["version"])
        return {"ready": True}

    def alignment_action(self, role, action, payload):
        if action == "e.snapshot":
            return self.profile.snapshot(role)
        if action == "e.approved":
            return {
                "sha256": self.profile.approved_profile_settings(
                    role, payload["profile"]
                )
            }
        if action in {"e.work-digest", "e.benchmark-digest"}:
            return {
                "sha256": self.profile.digest
                if action == "e.work-digest"
                else "2" * 64,
                "file": "mysql-bin.000001",
                "position": 100,
            }
        if action == "e.block":
            self.profile.block()
        elif action == "e.drain":
            self.profile.drain()
        elif action == "e.switch":
            self.profile.switch(role, payload["profile"])
        elif action == "e.verify":
            self.profile.verify(role, payload["profile"])
        elif action == "e.restore":
            assert self.profile.blocked and self.profile.drained
            self.restored = True
        elif action == "e.resume":
            self.profile.resume()
        else:
            assert action in {
                "e.preflight",
                "e.backup-pause",
                "e.writer-fence",
                "e.idle",
                "e.replica",
                "e.cache-clear",
                "e.cache-verify",
                "e.writer-unfence",
                "e.backup-restore",
            }
        return {
            "ready": True,
            "blocked": True,
            "idle": True,
            "fenced": True,
            "matched": True,
            "benchmark_keys": 0,
        }


@pytest.mark.parametrize("operation", ["release", "profile", "reset", "ingress"])
@pytest.mark.parametrize("failure_mode", ["healthy", "once", "persistent"])
def test_confirmed_journal_failure_stops_real_controllers(
    tmp_path, monkeypatch, baseline, operation, failure_mode
):
    transport = ControllerTransport(tmp_path / "guest", inventory_document())
    gateway = core.Gateway(
        transport.inventory,
        transport,
        tmp_path / "gateway.json",
        "journal-controller-01",
    )
    action = {
        "release": "release.replace",
        "profile": "e.switch",
        "reset": "e.restore",
        "ingress": "release.reload",
    }[operation]
    failure = {}
    save = core.atomic_json

    def fail_pc_journal(path, value):
        if path != gateway.journal:
            return save(path, value)
        if failure and failure_mode == "persistent":
            raise OSError("Synthetic persistent PC journal write failure")
        events = value.get("events", [])
        if (
            failure_mode != "healthy"
            and not failure
            and events
            and events[-1]["action"] == action
            and events[-1]["status"] == "confirmed"
        ):
            failure["calls"] = len(transport.calls)
            failure["event"] = copy.deepcopy(events[-1])
            raise OSError("Synthetic PC journal write failure")
        return save(path, value)

    monkeypatch.setattr(core, "atomic_json", fail_pc_journal)
    journal = tmp_path / "controller.json"
    if operation == "release":
        journal = tmp_path / "release" / "release.json"
        candidate = manifest()
        candidate["format"] = 2
        candidate.pop("settings_sha256")
        candidate["settings_refs"] = dict(transport.settings_refs)

        def run():
            return execute(gateway, journal.parent, candidate)

    elif operation == "profile":

        def run():
            return transition(gateway, tmp_path, journal, "benchmark")

    elif operation == "reset":

        def run():
            return reset(gateway, tmp_path, journal, baseline)

    else:
        transport.release.configs = dict.fromkeys(EDGES, "original")

        def run():
            return rollout_node(
                gateway,
                role=EDGES[0],
                candidate="candidate",
                expected_sha256=sha("original"),
                approved_candidate_sha256=sha("candidate"),
                settings_refs=dict(transport.settings_refs),
                journal=journal,
                verify=lambda role: {"tls": True, "business": True, "sessions": True},
            )

    lock = transport.root / "var/lib/campus-meals/remote/operation.lock/owner.json"
    if failure_mode == "healthy":
        assert run()["status"] == "committed"
        assert gateway.state["status"] == "complete"
        assert not gateway.uncertain and not lock.exists()
        assert transport.calls[-1] == ("ops-01", "lock.release")
        return

    with pytest.raises(core.RemoteUncertain):
        run()
    assert failure["event"]["action"] == action
    assert transport.calls[failure["calls"] :] == []
    assert gateway.uncertain and lock.is_file()
    assert not any(item[1] == "lock.release" for item in transport.calls)
    expected_status = {
        "release": "reconciliation_required",
        "profile": "uncertain",
        "reset": "uncertain",
        "ingress": "unknown",
    }[operation]
    assert json.loads(journal.read_text())["status"] == expected_status
    if operation == "release":
        assert transport.release.nodes[EDGES[0]]["image_id"] == NEW
        assert transport.release.nodes[EDGES[1]]["image_id"] == OLD
        assert len(transport.release.replacements()) == 1
    elif operation == "profile":
        assert transport.profile.current[EDGES[0]]["profile"] == "benchmark"
        assert transport.profile.current[EDGES[1]]["profile"] == "work"
    elif operation == "reset":
        assert transport.restored and transport.profile.blocked
    else:
        assert transport.release.configs == {
            EDGES[0]: "candidate",
            EDGES[1]: "original",
        }
    # Even after storage recovers, this run must remain quarantined.
    monkeypatch.setattr(core, "atomic_json", save)
    with pytest.raises(core.RemoteUncertain):
        gateway.request(EDGES[0], "release.config", {})
    assert transport.calls[failure["calls"] :] == []
