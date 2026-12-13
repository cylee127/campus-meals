"""Live release preservation and fixed guest action safety, without SSH."""

import copy
import json
import time
from types import SimpleNamespace

import pytest
from test_release import NEW, OLD, ROLES, FakeBackend, config, manifest

from deploy.p4.release import Controller, ReleaseError
from deploy.p4.release_guest import Guest, handle
from deploy.p4.release_preservation import verify_anchors
from deploy.p4.release_remote import execute, validate_rollback
from deploy.p4.release_remote_fixture import DockerFixtureTransport
from deploy.remote.core import RemoteRejected, RemoteUncertain
from deploy.remote.guest import GuestContext


def data():
    return {
        "schema_sha256": "a" * 64,
        "schema_live_sha256": "b" * 64,
        "volume_identity": "c" * 64,
        "inventory_mismatches": 0,
        "anchors": {
            "orders": {"9": "immutable-order"},
            "idempotency_requests": {"accepted": "mapping"},
            "order_events": {"9-PLACED": "event"},
        },
        "statuses": {"9": "PLACED"},
    }


def test_live_orders_including_earlier_allocated_id_are_allowed():
    before = data()
    after = copy.deepcopy(before)
    after["anchors"]["orders"].update({"8": "late-commit", "10": "new-order"})
    after["statuses"].update({"8": "PLACED", "9": "PREPARING", "10": "PLACED"})
    after["anchors"]["order_events"]["9-PREPARING"] = "new-event"
    result = verify_anchors(before, after)
    assert result["preserved"] and result["protected_orders"] == 1
    assert result["observed_orders"] == 3


@pytest.mark.parametrize(
    "change",
    [
        "schema_sha256",
        "schema_live_sha256",
        "volume_identity",
        "inventory_mismatches",
        "order_removed",
        "order_repriced",
        "request_remapped",
        "event_removed",
        "status_missing",
    ],
)
def test_live_corruption_is_rejected(change):
    before = data()
    after = copy.deepcopy(before)
    if change in ("schema_sha256", "schema_live_sha256", "volume_identity"):
        after[change] = "unexpected"
    elif change == "inventory_mismatches":
        after[change] = 1
    elif change == "order_removed":
        after["anchors"]["orders"].clear()
    elif change == "order_repriced":
        after["anchors"]["orders"]["9"] = "different-price"
    elif change == "request_remapped":
        after["anchors"]["idempotency_requests"]["accepted"] = "different-order"
    elif change == "event_removed":
        after["anchors"]["order_events"].clear()
    else:
        after["statuses"].clear()
    with pytest.raises(ReleaseError):
        verify_anchors(before, after)


@pytest.mark.parametrize(
    "previous,current",
    [
        ("PREPARING", "CANCELLED"),
        ("READY", "PLACED"),
        ("CANCELLED", "PLACED"),
        ("PICKED_UP", "READY"),
    ],
)
def test_invalid_business_state_reversal_rejected(previous, current):
    before = data()
    before["statuses"]["9"] = previous
    after = copy.deepcopy(before)
    after["statuses"]["9"] = current
    with pytest.raises(ReleaseError):
        verify_anchors(before, after)


def test_controller_uses_explicit_live_verifier_but_keeps_legacy_strict(tmp_path):
    backend = FakeBackend(tmp_path)
    backend.mutate_data_on_new = True
    validated = []

    def verify(before, after):
        assert before["ledger_sha256"] == after["ledger_sha256"]
        assert after["orders"] >= before["orders"]
        validated.append(after["orders"])

    backend.verify_data = verify
    result = Controller(backend, tmp_path / "journal.json").rollout(manifest())
    assert result["status"] == "committed" and validated[-1] == 9


def test_uncertain_replace_never_rolls_back_or_changes_next_app(tmp_path):
    backend = FakeBackend(tmp_path)
    normal = backend.replace

    def uncertain(role, image, version):
        normal(role, image, version)
        raise RemoteUncertain("simulated lost acknowledgement")

    backend.replace = uncertain
    with pytest.raises(RemoteUncertain):
        Controller(backend, tmp_path / "journal.json").rollout(manifest())
    result = json.loads((tmp_path / "journal.json").read_text())
    assert result["status"] == "reconciliation_required"
    calls = [row for row in backend.calls if row[0] == "replace"]
    assert len(calls) == 1 and calls[0][1:3] == (ROLES[0], NEW)
    assert backend.nodes[ROLES[1]]["image_id"] == OLD


def context(tmp_path, role="edge-app-01"):
    return GuestContext(
        role=role,
        root=tmp_path,
        inventory_identity={"ip": "10.42.0.11"},
        run_id="remote-c-test-0001",
        token="a" * 64,
    )


@pytest.mark.parametrize(
    "action,payload,role",
    [
        ("release.arbitrary", {}, "edge-app-01"),
        (
            "release.replace",
            {"image_id": NEW, "version": "p4-" + "b" * 16, "command": "sh"},
            "edge-app-01",
        ),
        ("release.data_capture", {}, "edge-app-01"),
        ("release.snapshot", {}, "db-primary"),
        ("release.ready", {"image_id": NEW, "version": "p4-" + "b" * 16}, "ops-01"),
    ],
)
def test_guest_rejects_unreviewed_fields_and_roles_without_processes(
    tmp_path, monkeypatch, action, payload, role
):
    def forbidden(*args, **kwargs):
        pytest.fail("No process may run after invalid input")

    monkeypatch.setattr(Guest, "run", forbidden)
    with pytest.raises(ReleaseError):
        handle(action, payload, context(tmp_path, role))


def test_guest_replace_only_invokes_pinned_web_without_dependencies(
    tmp_path, monkeypatch
):
    guest = Guest(context(tmp_path))
    snapshots = iter(
        [
            {"image_id": OLD, "version": "p4-" + "a" * 16, "settings_ref": "same"},
            {"image_id": NEW, "version": "p4-" + "b" * 16, "settings_ref": "same"},
        ]
    )
    monkeypatch.setattr(guest, "snapshot", lambda: next(snapshots))
    monkeypatch.setattr(guest, "container", lambda name: {"Id": "unchanged-redis"})
    calls = []
    monkeypatch.setattr(
        guest, "docker", lambda *args, **kwargs: calls.append((args, kwargs)) or "[]"
    )
    result = guest.replace(NEW, "p4-" + "b" * 16)
    assert result["image_id"] == NEW
    mutations = [args for args, kw in calls if kw.get("mutate")]
    assert len(mutations) == 1
    assert mutations[0][-7:] == (
        "up",
        "-d",
        "--no-deps",
        "--force-recreate",
        "--pull",
        "never",
        "web",
    )
    assert "--volumes" not in mutations[0] and "seed" not in mutations[0]
    override = json.loads(
        (tmp_path / "opt/campus-meals/remote/release-override.json").read_text()
    )
    assert override["services"] == {
        "web": {"image": NEW, "environment": {"APP_VERSION": "p4-" + "b" * 16}}
    }


def test_guest_reload_concurrent_edit_stops_before_write(tmp_path, monkeypatch):
    guest = Guest(context(tmp_path))
    monkeypatch.setattr(guest, "config", lambda: "edited")
    monkeypatch.setattr(guest, "atomic", lambda *args: pytest.fail("No write"))
    with pytest.raises(ReleaseError):
        guest.reload("before", "after")


def test_guest_reload_syntax_rejection_never_activates_candidate(tmp_path, monkeypatch):
    guest = Guest(context(tmp_path))
    writes = []
    monkeypatch.setattr(guest, "config", lambda: "before")
    monkeypatch.setattr(guest, "atomic", lambda path, value: writes.append(path.name))

    def rejected(*args, **kwargs):
        assert not kwargs.get("mutate", False)
        raise ReleaseError("Syntax failure")

    monkeypatch.setattr(guest, "docker", rejected)
    with pytest.raises(RemoteRejected):
        guest.reload("before", "invalid-candidate")
    assert writes == ["release-candidate.conf"]


def test_guest_db_sql_is_fixed_and_does_not_export_credentials(tmp_path, monkeypatch):
    guest = Guest(context(tmp_path, "db-primary"))
    recorded = []
    monkeypatch.setattr(
        guest, "run", lambda args, **kwargs: recorded.append((args, kwargs)) or ""
    )
    guest.sql("SHOW TABLES;")
    args, kwargs = recorded[0]
    assert args[:4] == ["docker", "exec", "-i", "campus-meals-primary"]
    assert args[-1].endswith("--raw campus_meals")
    assert kwargs["data"] == "SHOW TABLES;" and not kwargs.get("mutate", False)
    assert "/run/secrets/primary-root" in args[-1]


def snapshot_guest(tmp_path, monkeypatch):
    guest = Guest(context(tmp_path))
    path = guest.path("/etc/campus-meals/p4/network.env")
    path.parent.mkdir(parents=True)
    path.write_text("PRIMARY_IP=10.81.0.20\n", encoding="ascii")
    row = {
        "Image": OLD,
        "Config": {
            "Env": [
                "DB_NAME=campus_meals",
                "DB_HOST=10.81.0.20",
                "DB_USER=meals_runtime",
                "DB_PASSWORD_FILE=/run/secrets/runtime-db",
                "APP_NODE=edge-app-01",
                "REDIS_URL=redis://127.0.0.1:6379/0",
                "TRUST_EDGE_PROXY=1",
                "SESSION_COOKIE_SECURE=1",
                "APP_VERSION=p4-" + "a" * 16,
            ],
            "Cmd": ["gunicorn"],
            "User": "65534:65534",
        },
        "HostConfig": {"ReadonlyRootfs": True, "NetworkMode": "host"},
        "Mounts": [
            {
                "Destination": "/run/secrets/runtime-db",
                "Source": "/etc/campus-meals/p4/runtime-db",
                "RW": False,
            }
        ],
    }
    monkeypatch.setattr(guest, "container", lambda name: row)
    monkeypatch.setattr(guest, "settings", lambda: {"compose": "approved"})
    guest.settings_ref = guest.prepare_settings_reference()
    return guest, row


@pytest.mark.parametrize("change", ["database", "redis", "secret", "override"])
def test_guest_snapshot_rejects_runtime_profile_or_override_drift(
    tmp_path, monkeypatch, change
):
    guest, row = snapshot_guest(tmp_path, monkeypatch)
    guest.snapshot()
    if change == "database":
        row["Config"]["Env"] = [
            "DB_HOST=10.81.0.99" if value.startswith("DB_HOST=") else value
            for value in row["Config"]["Env"]
        ]
    elif change == "redis":
        row["Config"]["Env"] = [
            "REDIS_URL=redis://10.81.0.99:6379/0"
            if value.startswith("REDIS_URL=")
            else value
            for value in row["Config"]["Env"]
        ]
    elif change == "secret":
        row["Mounts"][0]["RW"] = True
    else:
        override = guest.path("/opt/campus-meals/remote/release-override.json")
        override.parent.mkdir(parents=True)
        override.write_text(json.dumps({"services": {"web": {"privileged": True}}}))
    with pytest.raises(ReleaseError):
        guest.snapshot()


def test_guest_snapshot_protects_effective_command_but_allows_version_change(
    tmp_path, monkeypatch
):
    guest, row = snapshot_guest(tmp_path, monkeypatch)
    before = guest.snapshot()["settings_ref"]
    row["Config"]["Env"][-1] = "APP_VERSION=p4-" + "b" * 16
    assert guest.snapshot()["settings_ref"] == before
    row["Config"]["Cmd"] = ["unexpected-worker"]
    with pytest.raises(ReleaseError):
        guest.snapshot()


@pytest.mark.parametrize("case", ["manifest", "journal", "path"])
def test_remote_library_invalid_inputs_make_zero_transport_calls(tmp_path, case):
    class NoConnection:
        inventory = {"hosts": {}}
        calls = 0

        def exclusive(self, operation):
            self.calls += 1
            pytest.fail("Invalid local inputs must not acquire a remote lock")

    gateway = NoConnection()
    directory = tmp_path / "new-release"
    if case == "path":
        directory.mkdir()
    with pytest.raises((ReleaseError, ValueError)):
        execute(
            gateway,
            directory,
            {},
            previous={"format": 1, "status": "failed"} if case == "journal" else None,
        )
    assert gateway.calls == 0


@pytest.mark.parametrize(
    "case", ["format", "role", "image", "version", "settings", "config", "extra"]
)
def test_remote_rollback_malformed_fields_stop_before_remote_lock(tmp_path, case):
    backend = FakeBackend(tmp_path)
    inventory = {"hosts": backend.apps}
    previous = {
        "format": 1,
        "status": "committed",
        "manifest": manifest(),
        "before": copy.deepcopy(backend.nodes),
        "configs": {role: config() for role in ROLES},
    }
    previous["manifest"]["format"] = 2
    previous["manifest"].pop("settings_sha256")
    previous["manifest"]["settings_refs"] = {ROLES[0]: "1" * 64, ROLES[1]: "2" * 64}
    for role in ROLES:
        previous["before"][role].pop("settings_sha256")
        previous["before"][role]["settings_ref"] = previous["manifest"][
            "settings_refs"
        ][role]
    validate_rollback(previous, inventory)
    row = previous["before"][ROLES[0]]
    if case == "format":
        previous["format"] = True
    elif case == "role":
        del previous["before"][ROLES[1]]
    elif case == "image":
        row["image_id"] = "mutable:tag"
    elif case == "version":
        row["version"] = "wrong"
    elif case == "settings":
        row["settings_ref"] = "wrong"
    elif case == "config":
        previous["configs"][ROLES[0]] = "unreviewed upstream"
    else:
        row["unexpected"] = "value"

    class NoConnection:
        calls = 0

        def __init__(self):
            self.inventory = inventory

        def exclusive(self, operation):
            self.calls += 1
            pytest.fail("Malformed rollback must not acquire a remote lock")

    gateway = NoConnection()
    with pytest.raises((ReleaseError, ValueError)):
        execute(gateway, tmp_path / "new-release", {}, previous=previous)
    assert gateway.calls == 0


def test_fixture_remote_manifest_exports_refs_without_private_hashes():
    transport = object.__new__(DockerFixtureTransport)
    transport.fixture = SimpleNamespace(manifests={"v2": manifest()})
    transport.settings_refs = {ROLES[0]: "1" * 64, ROLES[1]: "2" * 64}
    result = transport.manifest("v2")
    assert result["format"] == 2
    assert result["settings_refs"] == transport.settings_refs
    assert "settings_sha256" not in result
    assert transport.fixture.manifests["v2"]["format"] == 1


def test_fixture_wrong_settings_ref_blocks_replace_before_docker(tmp_path, monkeypatch):
    guest, _ = snapshot_guest(tmp_path, monkeypatch)
    transport = object.__new__(DockerFixtureTransport)
    transport.rpc_calls = 0
    transport.backend = SimpleNamespace(
        apps={ROLES[0]: {}},
        replace=lambda *args: pytest.fail("No mutation after bad reference"),
    )
    monkeypatch.setattr(transport, "guest", lambda *args: guest)
    with pytest.raises(ReleaseError):
        transport.send(
            ROLES[0],
            {
                "run_id": "remote-fixture-0001",
                "action": "release.replace",
                "payload": {
                    "settings_ref": "f" * 64,
                    "image_id": NEW,
                    "version": "p4-" + "b" * 16,
                },
            },
        )


def test_fixture_existing_business_authorization_cannot_refresh_or_rebind(monkeypatch):
    from datetime import UTC, datetime, timedelta, timezone

    transport = object.__new__(DockerFixtureTransport)
    now = time.time()
    date = (
        datetime.fromtimestamp(now, UTC)
        .astimezone(timezone(timedelta(hours=9)))
        .date()
        .isoformat()
    )
    transport.business_scopes = {}
    calls = []

    def selected(action):
        calls.append(action)
        return {
            "student": {"id": 1, "username": "student", "synthetic": True},
            "inventory": {"inventory_id": 2, "menu_id": 3, "service_date": date},
        }

    transport.fixture = SimpleNamespace(
        client=selected, secret_values=["", "", "synthetic-test"]
    )
    transport.document = {"hosts": {ROLES[0]: {"vm_id": "fixture-vm"}}}
    version = "p4-" + "b" * 16
    transport.business_scope(ROLES[0], "remote-fixture-0001", version)
    with pytest.raises(ReleaseError):
        transport.business_scope(ROLES[0], "remote-fixture-0001", "p4-" + "c" * 16)
    document = transport.business_scopes[(ROLES[0], "remote-fixture-0001")]
    document["authorizations"]["remote-fixture-0001"]["expires_epoch"] = now - 1
    with pytest.raises(ReleaseError):
        transport.business_scope(ROLES[0], "remote-fixture-0001", version)
    assert calls == ["business-scope"]
