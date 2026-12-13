"""Controller state transitions; real Docker swaps are covered by check-release.sh."""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from deploy.p4.release import Controller, ReleaseError, release_lock

ROLES = ("edge-app-01", "edge-app-02")
INGRESSES = ("ingress-01", "ingress-02")
OLD = "sha256:" + "a" * 64
NEW = "sha256:" + "b" * 64
OLD_VERSION = "p4-" + "a" * 16
NEW_VERSION = "p4-" + "b" * 16
SCHEMA = "c" * 64
SETTINGS = "d" * 64


def manifest() -> dict[str, Any]:
    return dict(
        format=1,
        version=NEW_VERSION,
        source_sha256="b" * 64,
        image_id=NEW,
        repo_digests=[],
        schema_sha256=SCHEMA,
        settings_sha256={"edge.yaml": SETTINGS},
    )


def config() -> str:
    return (
        "http {\n    upstream meals_apps {\n"
        "        zone app_pool 64k;\n"
        "        server 10.42.0.11:15050 max_fails=2 fail_timeout=5s;\n"
        "        server 10.42.0.12:15050 max_fails=2 fail_timeout=5s;\n"
        "        keepalive 8;\n    }\n}\n"
    )


class FakeBackend:
    def __init__(self, folder: Path) -> None:
        self.apps: dict[str, dict[str, Any]] = {
            role: {"ip": f"10.42.0.{11 + i}"} for i, role in enumerate(ROLES)
        }
        self.ingresses: dict[str, dict[str, Any]] = {role: {} for role in INGRESSES}
        self.lock_path = folder / "release.lock"
        self.nodes = {
            role: dict(image_id=OLD, version=OLD_VERSION, settings_sha256=SETTINGS)
            for role in ROLES
        }
        self.configs = {role: config() for role in INGRESSES}
        self.calls: list[tuple[Any, ...]] = []
        self.ready_errors: set[tuple[str, str]] = set()
        self.ready_error_on_call: dict[tuple[str, str], int] = {}
        self.ready_calls: dict[tuple[str, str], int] = {}
        self.replace_errors: set[tuple[str, str]] = set()
        self.reload_errors: dict[tuple[str, bool], int] = {}
        self.identity_valid = True
        self.available_images = {OLD, NEW}
        self.data_value: dict[str, Any] = {"orders": 7, "ledger_sha256": "e" * 64}
        self.mutate_data_on_new = False
        self.concurrent_config_on_new: str | None = None

    def preflight(self, value: dict[str, Any]) -> None:
        self.calls.append(("preflight",))
        if not self.identity_valid:
            raise ReleaseError("Identity mismatch")
        if value["schema_sha256"] != SCHEMA:
            raise ReleaseError("Schema mismatch")
        if value["settings_sha256"] != {"edge.yaml": SETTINGS}:
            raise ReleaseError("Settings mismatch")
        if value["image_id"] not in self.available_images:
            raise ReleaseError("Image unavailable")

    def snapshot(self, role: str) -> dict[str, Any]:
        self.calls.append(("snapshot", role))
        return copy.deepcopy(self.nodes[role])

    def archive_settings(self, destination: Path) -> None:
        self.calls.append(("archive",))
        destination.mkdir()
        (destination / "edge.yaml").write_text("synthetic-settings", encoding="utf-8")

    def config(self, role: str) -> str:
        self.calls.append(("config", role))
        return self.configs[role]

    def reload(self, role: str, expected: str, desired: str) -> None:
        self.calls.append(("reload", role, " down;" in desired))
        if self.configs[role] != expected:
            raise ReleaseError("Concurrent configuration change")
        key = (role, " down;" in desired)
        if self.reload_errors.get(key, 0):
            self.reload_errors[key] -= 1
            # Backend contract: a failed reload has restored its prior config.
            raise ReleaseError("Synthetic reload failure")
        self.configs[role] = desired

    def replace(self, role: str, image: str, version: str) -> None:
        self.calls.append(("replace", role, image, version))
        if (role, image) in self.replace_errors:
            raise ReleaseError("Synthetic replacement failure")
        self.nodes[role].update(image_id=image, version=version)
        if image == NEW and self.mutate_data_on_new:
            self.data_value["orders"] += 1

    def ready(self, role: str, image: str, version: str) -> None:
        self.calls.append(("ready", role, image, version))
        key = (role, image)
        self.ready_calls[key] = self.ready_calls.get(key, 0) + 1
        if (
            key in self.ready_errors
            or self.ready_error_on_call.get(key) == self.ready_calls[key]
        ):
            raise ReleaseError("Synthetic direct readiness failure")
        node = self.nodes[role]
        if (node["image_id"], node["version"]) != (image, version):
            raise ReleaseError("Wrong actual image or version")
        if image == NEW and self.concurrent_config_on_new is not None:
            peer = self.concurrent_config_on_new
            self.configs[peer] += "# concurrent owner edit\n"
            self.concurrent_config_on_new = None

    def data(self) -> dict[str, Any]:
        self.calls.append(("data",))
        return copy.deepcopy(self.data_value)

    def mutations(self) -> list[tuple[Any, ...]]:
        return [call for call in self.calls if call[0] in {"replace", "reload"}]

    def replacements(self) -> list[tuple[Any, ...]]:
        return [call for call in self.calls if call[0] == "replace"]


@pytest.fixture
def backend(tmp_path: Path) -> FakeBackend:
    return FakeBackend(tmp_path)


def recorded(path: Path) -> dict[str, Any]:
    value: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return value


def test_two_apps_are_released_sequentially_after_both_ingresses_drain(
    backend: FakeBackend, tmp_path: Path
) -> None:
    before = backend.data()
    result = Controller(backend, tmp_path / "release.json").rollout(manifest())
    assert result["status"] == "committed"
    assert backend.replacements() == [
        ("replace", role, NEW, NEW_VERSION) for role in ROLES
    ]
    assert all(node["image_id"] == NEW for node in backend.nodes.values())
    assert backend.data() == before
    assert set(backend.configs.values()) == {config()}
    events = result["events"]
    for role in ROLES:
        actions = [event["action"] for event in events if event["role"] == role]
        assert actions.count("drained") == 2
        assert actions.index("replace_start") > max(
            i for i, action in enumerate(actions) if action == "drained"
        )
        assert actions.index("direct_ready") < actions.index("node_committed")
    assert not backend.lock_path.exists()
    assert recorded(tmp_path / "release.json")["status"] == "committed"


def test_explicit_rollback_restores_both_actual_image_ids_and_data(
    backend: FakeBackend, tmp_path: Path
) -> None:
    released = Controller(backend, tmp_path / "release.json").rollout(manifest())
    before = backend.data()
    backend.calls.clear()
    result = Controller(backend, tmp_path / "rollback.json").rollback(released)
    assert result["status"] == "rolled_back"
    assert backend.replacements() == [
        ("replace", role, OLD, OLD_VERSION) for role in reversed(ROLES)
    ]
    assert backend.data() == before
    assert set(backend.configs.values()) == {config()}
    assert not backend.lock_path.exists()


def test_first_app_failure_restores_it_and_never_replaces_second_app(
    backend: FakeBackend, tmp_path: Path
) -> None:
    backend.ready_errors.add((ROLES[0], NEW))
    journal = tmp_path / "failed.json"
    with pytest.raises(ReleaseError):
        Controller(backend, journal).rollout(manifest())
    assert backend.replacements() == [
        ("replace", ROLES[0], NEW, NEW_VERSION),
        ("replace", ROLES[0], OLD, OLD_VERSION),
    ]
    assert recorded(journal)["status"] == "failed"
    assert all(node["image_id"] == OLD for node in backend.nodes.values())
    assert set(backend.configs.values()) == {config()}


def test_second_app_failure_restores_it_then_reverts_the_already_updated_first_app(
    backend: FakeBackend, tmp_path: Path
) -> None:
    backend.ready_errors.add((ROLES[1], NEW))
    journal = tmp_path / "second-failed.json"
    with pytest.raises(ReleaseError):
        Controller(backend, journal).rollout(manifest())
    assert backend.replacements() == [
        ("replace", ROLES[0], NEW, NEW_VERSION),
        ("replace", ROLES[1], NEW, NEW_VERSION),
        ("replace", ROLES[1], OLD, OLD_VERSION),
        ("replace", ROLES[0], OLD, OLD_VERSION),
    ]
    assert recorded(journal)["status"] == "failed"
    assert all(node["image_id"] == OLD for node in backend.nodes.values())
    assert set(backend.configs.values()) == {config()}


def test_second_ingress_drain_failure_rejoins_first_without_replacing_any_app(
    backend: FakeBackend, tmp_path: Path
) -> None:
    backend.reload_errors[(INGRESSES[1], True)] = 1
    with pytest.raises(ReleaseError):
        Controller(backend, tmp_path / "drain-failed.json").rollout(manifest())
    assert backend.replacements() == []
    assert set(backend.configs.values()) == {config()}


def test_rejoin_failure_after_new_readiness_restores_the_app_and_both_configs(
    backend: FakeBackend, tmp_path: Path
) -> None:
    backend.reload_errors[(INGRESSES[0], False)] = 1
    journal = tmp_path / "rejoin-failed.json"
    with pytest.raises(ReleaseError):
        Controller(backend, journal).rollout(manifest())
    assert all(node["image_id"] == OLD for node in backend.nodes.values())
    assert set(backend.configs.values()) == {config()}
    assert not any(call[1] == ROLES[1] for call in backend.replacements())
    assert recorded(journal)["status"] == "failed"


def test_peer_not_ready_prevents_any_drain_or_replacement(
    backend: FakeBackend, tmp_path: Path
) -> None:
    backend.ready_errors.add((ROLES[1], OLD))
    with pytest.raises(ReleaseError):
        Controller(backend, tmp_path / "peer-failed.json").rollout(manifest())
    assert backend.mutations() == []
    assert not backend.lock_path.exists()


def test_peer_readiness_is_rechecked_after_preflight_before_any_drain(
    backend: FakeBackend, tmp_path: Path
) -> None:
    # The peer was healthy at begin(), then failed before the first app's drain.
    backend.ready_error_on_call[(ROLES[1], OLD)] = 2
    journal = tmp_path / "peer-failed-later.json"
    with pytest.raises(ReleaseError):
        Controller(backend, journal).rollout(manifest())
    assert backend.mutations() == []
    assert recorded(journal)["events"][0]["action"] == "preflight_passed"


@pytest.mark.parametrize("fault", ["identity", "schema", "image", "settings"])
def test_backend_preflight_failures_refuse_mutation(
    backend: FakeBackend, tmp_path: Path, fault: str
) -> None:
    value = manifest()
    if fault == "identity":
        backend.identity_valid = False
    elif fault == "schema":
        value["schema_sha256"] = "f" * 64
    elif fault == "settings":
        value["settings_sha256"]["edge.yaml"] = "f" * 64
    else:
        backend.available_images.remove(NEW)
    journal = tmp_path / "preflight.json"
    with pytest.raises(ReleaseError):
        Controller(backend, journal).rollout(value)
    assert backend.mutations() == []
    assert not journal.exists()
    assert not backend.lock_path.exists()


@pytest.mark.parametrize(
    "field,value",
    [
        ("image_id", "app:latest"),
        ("version", "p4-wrong"),
        ("password", "must-not-be-accepted"),
    ],
)
def test_invalid_manifest_is_rejected_before_backend_access(
    backend: FakeBackend, tmp_path: Path, field: str, value: str
) -> None:
    candidate = manifest()
    candidate[field] = value
    with pytest.raises(ValueError):
        Controller(backend, tmp_path / "invalid.json").rollout(candidate)
    assert backend.calls == []


def test_concurrent_release_lock_is_preserved_and_refuses_backend_access(
    backend: FakeBackend, tmp_path: Path
) -> None:
    backend.lock_path.write_text("another-owner", encoding="ascii")
    with pytest.raises(ReleaseError, match="Another release"):
        Controller(backend, tmp_path / "locked.json").rollout(manifest())
    assert backend.lock_path.read_text() == "another-owner"
    assert backend.calls == []


def test_lock_is_removed_when_body_raises(tmp_path: Path) -> None:
    lock = tmp_path / "test.lock"
    with pytest.raises(RuntimeError):
        with release_lock(lock):
            raise RuntimeError("synthetic")
    assert not lock.exists()


def test_existing_journal_is_never_overwritten(
    backend: FakeBackend, tmp_path: Path
) -> None:
    journal = tmp_path / "existing.json"
    journal.write_text("existing evidence", encoding="utf-8")
    with pytest.raises(ReleaseError, match="new journal"):
        Controller(backend, journal).rollout(manifest())
    assert journal.read_text() == "existing evidence"
    assert backend.calls == []
    assert not backend.lock_path.exists()


def test_failed_previous_image_recovery_is_recorded_and_app_remains_excluded(
    backend: FakeBackend, tmp_path: Path
) -> None:
    backend.ready_errors.add((ROLES[0], NEW))
    backend.replace_errors.add((ROLES[0], OLD))
    journal = tmp_path / "rollback-failed.json"
    with pytest.raises(ReleaseError):
        Controller(backend, journal).rollout(manifest())
    state = recorded(journal)
    assert state["status"] == "rollback_failed"
    assert any(event["action"] == "node_recovery_failed" for event in state["events"])
    assert all(
        "10.42.0.11:15050 max_fails=2 fail_timeout=5s down;" in value
        for value in backend.configs.values()
    )
    assert not any(call[1] == ROLES[1] for call in backend.replacements())


def test_concurrent_ingress_change_is_not_overwritten_during_recovery(
    backend: FakeBackend, tmp_path: Path
) -> None:
    backend.concurrent_config_on_new = INGRESSES[1]
    journal = tmp_path / "concurrent-config.json"
    with pytest.raises(ReleaseError):
        Controller(backend, journal).rollout(manifest())
    assert backend.configs[INGRESSES[1]].endswith("# concurrent owner edit\n")
    assert recorded(journal)["status"] == "rollback_failed"
    assert not any(call[1] == ROLES[1] for call in backend.replacements())


def test_data_change_is_never_reported_as_a_verified_restore(
    backend: FakeBackend, tmp_path: Path
) -> None:
    backend.mutate_data_on_new = True
    journal = tmp_path / "data-changed.json"
    with pytest.raises(ReleaseError):
        Controller(backend, journal).rollout(manifest())
    state = recorded(journal)
    assert state["status"] == "rollback_failed"
    assert not any(
        event["action"] == "release_aborted_and_restored" for event in state["events"]
    )


def test_rollback_checks_every_nodes_settings_before_the_first_replacement(
    backend: FakeBackend, tmp_path: Path
) -> None:
    released = Controller(backend, tmp_path / "release.json").rollout(manifest())
    backend.nodes[ROLES[0]]["settings_sha256"] = "f" * 64
    backend.calls.clear()
    with pytest.raises(ReleaseError):
        Controller(backend, tmp_path / "settings-changed.json").rollback(released)
    assert backend.mutations() == []
    assert all(node["image_id"] == NEW for node in backend.nodes.values())


@pytest.mark.parametrize("fault", ["uncommitted", "roles", "current-image"])
def test_invalid_rollback_source_cannot_change_apps(
    backend: FakeBackend, tmp_path: Path, fault: str
) -> None:
    released = Controller(backend, tmp_path / "release.json").rollout(manifest())
    if fault == "uncommitted":
        released["status"] = "failed"
    elif fault == "roles":
        released["before"].pop(ROLES[1])
    else:
        backend.nodes[ROLES[0]]["image_id"] = OLD
    backend.calls.clear()
    with pytest.raises(ReleaseError):
        Controller(backend, tmp_path / "bad-rollback.json").rollback(released)
    assert backend.mutations() == []
