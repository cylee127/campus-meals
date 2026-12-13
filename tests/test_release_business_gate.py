"""The next app must never advance before a real business gate succeeds."""

from pathlib import Path
from typing import Any

import pytest

from deploy.p4.release import Controller, ReleaseError, settings_identity
from deploy.remote.core import RemoteUncertain
from tests.test_release import NEW, OLD, ROLES, FakeBackend, manifest


class BusinessBackend(FakeBackend):
    failure_role: str | None = None
    uncertain_role: str | None = None
    bad_count = False
    invalid_scope_role: str | None = None

    def preflight_business(self, role: str, version: str) -> None:
        self.calls.append(("business_preflight", role, version))
        if role == self.invalid_scope_role:
            raise ReleaseError("Synthetic verification scope is absent or expired")

    def verify_business(self, role: str, image: str, version: str) -> dict[str, Any]:
        self.calls.append(("business", role, image))
        assert all(" down;" in value for value in self.configs.values())
        if role == self.uncertain_role:
            raise RemoteUncertain("Unknown outcome of synthetic order")
        if role == self.failure_role:
            raise ReleaseError("Business verifier failed safely after cancellation")
        return {
            "status": "PASS",
            "role": role,
            "version": version,
            "created_orders": True if self.bad_count else 1,
            "idempotent_retries": 1,
            "cancelled_orders": 1,
            "cancellation_confirmed": True,
            "inventory_consistent": True,
        }


def test_business_verified_before_next_node_and_reverse_rollback(
    tmp_path: Path,
) -> None:
    backend = BusinessBackend(tmp_path)
    release = Controller(backend, tmp_path / "release.json").rollout(manifest())
    events = release["events"]
    first = next(i for i, e in enumerate(events) if e["action"] == "business_verified")
    second = next(
        i
        for i, e in enumerate(events)
        if e["action"] == "replace_start" and e["role"] == ROLES[1]
    )
    assert first < second
    rolled = Controller(backend, tmp_path / "rollback.json").rollback(release)
    assert rolled["status"] == "rolled_back"
    calls = [x for x in backend.calls if x[0] == "business"]
    assert [(x[1], x[2]) for x in calls] == [
        (ROLES[0], NEW),
        (ROLES[1], NEW),
        (ROLES[1], OLD),
        (ROLES[0], OLD),
    ]
    scopes = [x for x in backend.calls if x[0] == "business_preflight"]
    assert [x[2] for x in scopes] == [manifest()["version"]] * 2 + [
        release["before"][role]["version"] for role in ROLES
    ]
    assert all(
        event["receipt"]["inventory_restored"] is True
        for event in events
        if event["action"] == "business_verified"
    )


def test_missing_scope_stops_before_archive_or_ingress_mutation(tmp_path: Path) -> None:
    backend = BusinessBackend(tmp_path)
    backend.invalid_scope_role = ROLES[1]
    with pytest.raises(ReleaseError, match="scope"):
        Controller(backend, tmp_path / "release.json").rollout(manifest())
    assert not backend.mutations()
    assert not any(call[0] == "archive" for call in backend.calls)


def test_first_business_failure_prevents_second_node(tmp_path: Path) -> None:
    backend = BusinessBackend(tmp_path)
    backend.failure_role = ROLES[0]
    with pytest.raises(ReleaseError):
        Controller(backend, tmp_path / "release.json").rollout(manifest())
    assert not any(c[1] == ROLES[1] for c in backend.replacements())
    assert all(node["image_id"] == OLD for node in backend.nodes.values())


def test_recovery_does_not_create_additional_orders(tmp_path: Path) -> None:
    backend = BusinessBackend(tmp_path)
    backend.failure_role = ROLES[1]
    with pytest.raises(ReleaseError):
        Controller(backend, tmp_path / "release.json").rollout(manifest())
    assert len([x for x in backend.calls if x[0] == "business"]) == 2
    assert all(node["image_id"] == OLD for node in backend.nodes.values())


def test_uncertain_business_write_stops_without_recovery(tmp_path: Path) -> None:
    backend = BusinessBackend(tmp_path)
    backend.uncertain_role = ROLES[0]
    controller = Controller(backend, tmp_path / "release.json")
    with pytest.raises(RemoteUncertain):
        controller.rollout(manifest())
    assert controller.state["status"] == "reconciliation_required"
    assert len(backend.replacements()) == 1
    assert all(" down;" in value for value in backend.configs.values())


def test_boolean_is_not_a_verified_order_count(tmp_path: Path) -> None:
    backend = BusinessBackend(tmp_path)
    backend.bad_count = True
    with pytest.raises(ReleaseError):
        Controller(backend, tmp_path / "release.json").rollout(manifest())


def test_settings_reference_contract_is_not_a_digest_contract() -> None:
    assert settings_identity({"settings_ref": "a" * 64}) != settings_identity(
        {"settings_sha256": "a" * 64}
    )
    with pytest.raises(ReleaseError):
        settings_identity({"settings_ref": "a" * 64, "settings_sha256": "b" * 64})
