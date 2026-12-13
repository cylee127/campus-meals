"""Reference refresh uses only synthetic guest files and never opens a transport."""

import hashlib
import json
import os
from contextlib import contextmanager

import pytest

from deploy.maintenance import settings_refresh as refresh
from deploy.p4.release_settings import create_reference, verify_reference


def private_write(root, absolute, value):
    path = root / absolute.lstrip("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    path.chmod(0o600)
    return path


def identity():
    return {
        "role": "edge-app-01",
        "account_id": "11111111-1111-4111-8111-111111111111",
        "zone_id": "22222222-2222-4222-8222-222222222222",
        "network_id": "33333333-3333-4333-8333-333333333333",
        "vm_id": "44444444-4444-4444-8444-444444444444",
        "instance_id": "fixture-instance",
        "hostname": "campus-meals-edge-app-01",
        "ip": "10.42.0.11",
        "bundle_sha256": "b" * 64,
    }


class FakeGuest:
    def __init__(self, root, actual):
        self.root = root
        self.identity = actual
        self.settings_ref = None
        self.current = {
            "image_id": "sha256:" + "c" * 64,
            "version": "p4-" + "d" * 16,
            "settings_sha256": "e" * 64,
        }
        self.calls = []

    def private_snapshot(self):
        self.calls.append("snapshot")
        return dict(self.current)

    def prepare_settings_reference(self):
        self.calls.append("create")
        return create_reference(
            self.root,
            self.identity["role"],
            self.identity,
            self.current["settings_sha256"],
        )

    def snapshot(self):
        self.calls.append("verify")
        verify_reference(
            self.root,
            self.settings_ref,
            self.identity["role"],
            self.identity,
            self.current["settings_sha256"],
        )
        return {
            "image_id": self.current["image_id"],
            "version": self.current["version"],
            "settings_ref": self.settings_ref,
        }


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    actual = identity()
    guest = FakeGuest(tmp_path, actual)
    document = {
        "format": 1,
        "synthetic_student": {
            "id": 11,
            "username": "student",
            "password": "synthetic-only-secret",
            "synthetic": True,
        },
        "authorizations": {},
    }
    credential = private_write(tmp_path, refresh.CREDENTIALS, document)
    private_write(tmp_path, refresh.IDENTITY, actual)
    old_identity = {**actual, "bundle_sha256": "a" * 64}
    old_ref = create_reference(
        tmp_path, actual["role"], old_identity, guest.current["settings_sha256"]
    )
    request = {
        "format": 1,
        "action": "prepare",
        "run_id": "helper-refresh-fixture-01",
        "expected_identity": actual,
        "expected_image_id": guest.current["image_id"],
        "expected_version": guest.current["version"],
        "previous_bundle_sha256": "a" * 64,
        "previous_settings_ref": old_ref,
    }
    held = {"active": False, "checks": 0}

    @contextmanager
    def exclusive(root):
        assert root == tmp_path and held["active"] is False
        held["active"] = True
        try:
            yield
        finally:
            held["active"] = False

    def require(root, run_id, expected, old_sha, new_sha):
        assert root == tmp_path and run_id == request["run_id"]
        assert expected == actual and old_sha == "a" * 64 and new_sha == "b" * 64
        held["checks"] += 1

    monkeypatch.setattr(refresh.helper_gate, "exclusive", exclusive)
    monkeypatch.setattr(refresh.helper_gate, "require_hold", require)
    return tmp_path, request, actual, guest, credential, held


def run(fixture, action="prepare"):
    root, request, actual, guest, _, _ = fixture
    return refresh.run_refresh({**request, "action": action}, root, actual, guest)


def all_files(root):
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in root.rglob("*")
        if p.is_file()
    }


def test_inspect_is_read_only_and_requires_hold(fixture):
    root, _, _, guest, _, held = fixture
    before = all_files(root)
    result = run(fixture, "inspect")
    assert all_files(root) == before
    assert result["mutated"] is False and result["settings_ref"] is None
    assert guest.calls == ["snapshot"] and held["checks"] == 2


def test_prepare_and_verify_preserve_old_state_and_hide_fingerprints(fixture):
    root, request, _, guest, credential, held = fixture
    before = all_files(root)
    result = run(fixture)
    reference = result["settings_ref"]
    assert reference != request["previous_settings_ref"]
    assert result["active_authorizations"] == 0
    assert result["created"] is True
    assert result["credentials_unchanged"] is True
    assert result["previous_references_unchanged"] is True
    assert result["login_or_business_execution"] is False
    for name, data in before.items():
        assert (root / name).read_bytes() == data
    public = json.dumps(result)
    assert "synthetic-only-secret" not in public
    assert guest.current["settings_sha256"] not in public
    assert hashlib.sha256(credential.read_bytes()).hexdigest() not in public
    prepared = all_files(root)
    second = run(fixture, "verify")
    assert second["settings_ref"] == reference and second["created"] is False
    assert all_files(root) == prepared
    assert guest.calls.count("create") == 1 and held["checks"] == 4


@pytest.mark.parametrize(
    "key,value",
    [
        ("format", True),
        ("action", "delete"),
        ("run_id", "../escape"),
        ("expected_image_id", "latest"),
        ("expected_version", "v2"),
        ("previous_bundle_sha256", "b" * 64),
        ("previous_settings_ref", "../secret"),
        ("password", "must-not-be-an-input"),
    ],
)
def test_bad_requests_stop_before_guest_or_files(fixture, key, value):
    root, request, actual, guest, _, held = fixture
    before = all_files(root)
    changed = {**request, key: value}
    with pytest.raises(refresh.RefreshRejected):
        refresh.run_refresh(changed, root, actual, guest)
    assert guest.calls == [] and held["checks"] == 0
    assert all_files(root) == before


@pytest.mark.parametrize(
    "key,value",
    [
        ("role", "db-primary"),
        ("role", "db-replica"),
        ("role", "ops-01"),
        ("hostname", "different-host"),
        ("bundle_sha256", "wrong"),
        ("vm_id", "not-a-uuid"),
        ("ip", "8.8.8.8"),
        ("instance_id", "../bad"),
    ],
)
def test_unreviewed_identity_stops_before_private_files(fixture, key, value):
    root, request, actual, guest, _, _ = fixture
    changed = {**request, "expected_identity": {**actual, key: value}}
    with pytest.raises(refresh.RefreshRejected):
        refresh.run_refresh(changed, root, actual, guest)
    assert guest.calls == []


@pytest.mark.parametrize("field", ["vm_id", "bundle_sha256"])
def test_live_identity_drift_blocks_refresh(fixture, field):
    root, request, actual, guest, _, _ = fixture
    observed = dict(actual)
    observed[field] = (
        "55555555-5555-4555-8555-555555555555" if field == "vm_id" else "f" * 64
    )
    with pytest.raises(refresh.RefreshRejected):
        refresh.run_refresh(request, root, observed, guest)
    assert guest.calls == []


@pytest.mark.parametrize(
    "change", ["active", "format", "not_synthetic", "missing_password"]
)
def test_credentials_must_already_be_valid_and_inactive(fixture, change):
    root, _, _, guest, credential, _ = fixture
    value = json.loads(credential.read_text())
    if change == "active":
        value["authorizations"] = {"other-run": {}}
    elif change == "format":
        value["format"] = True
    elif change == "not_synthetic":
        value["synthetic_student"]["synthetic"] = False
    else:
        del value["synthetic_student"]["password"]
    credential.write_text(json.dumps(value))
    before = all_files(root)
    with pytest.raises(refresh.RefreshRejected):
        run(fixture)
    assert all_files(root) == before and "create" not in guest.calls


@pytest.mark.parametrize("field", ["image_id", "version", "settings_sha256"])
def test_runtime_or_private_settings_drift_cannot_be_enrolled(fixture, field):
    root, _, _, guest, _, _ = fixture
    guest.current[field] = {
        "image_id": "sha256:" + "f" * 64,
        "version": "p4-" + "f" * 16,
        "settings_sha256": "f" * 64,
    }[field]
    before = all_files(root)
    with pytest.raises(refresh.RefreshRejected):
        run(fixture)
    assert all_files(root) == before and "create" not in guest.calls


@pytest.mark.parametrize(
    "field", ["identity", "role", "reference", "settings_fingerprint"]
)
def test_old_reference_cannot_be_changed_or_rebound(fixture, field):
    root, request, _, guest, _, _ = fixture
    path = (
        root
        / refresh.REFERENCES.lstrip("/")
        / (request["previous_settings_ref"] + ".json")
    )
    value = json.loads(path.read_text())
    value[field] = "changed"
    path.write_text(json.dumps(value))
    before = all_files(root)
    with pytest.raises(refresh.RefreshRejected):
        run(fixture)
    assert all_files(root) == before and "create" not in guest.calls


def test_missing_credential_does_not_create_one(fixture):
    root, _, _, guest, credential, _ = fixture
    credential.unlink()
    with pytest.raises(FileNotFoundError):
        run(fixture)
    assert not credential.exists() and "create" not in guest.calls
    assert not (root / refresh.STATE.lstrip("/")).exists()


def test_same_run_cannot_prepare_twice(fixture):
    run(fixture)
    before = all_files(fixture[0])
    with pytest.raises(refresh.RefreshRejected, match="Preserve"):
        run(fixture)
    assert all_files(fixture[0]) == before
    assert fixture[3].calls.count("create") == 1


@pytest.mark.parametrize(
    "failed_name,created",
    [("intent.json", 0), ("reference.json", 1), ("receipt.json", 1)],
)
@pytest.mark.parametrize("persistent", [False, True])
def test_write_failure_is_uncertain_and_never_creates_another_reference(
    fixture, monkeypatch, failed_name, created, persistent
):
    root, request, _, guest, _, _ = fixture
    saved = refresh.write_exclusive
    failed = []

    def fault(path, value):
        if path.name == failed_name or failed and persistent:
            failed.append(path.name)
            raise OSError("synthetic sensitive details must not escape")
        saved(path, value)

    monkeypatch.setattr(refresh, "write_exclusive", fault)
    with pytest.raises(refresh.RefreshUncertain, match="reconciliation"):
        run(fixture)
    assert guest.calls.count("create") == created
    assert (root / refresh.STATE.lstrip("/") / request["run_id"]).is_dir()
    after = all_files(root)
    monkeypatch.setattr(refresh, "write_exclusive", saved)
    with pytest.raises(refresh.RefreshRejected):
        run(fixture)
    assert all_files(root) == after and guest.calls.count("create") == created


@pytest.mark.parametrize(
    "change", ["credential", "old_reference", "extra_reference", "runtime", "identity"]
)
def test_mid_creation_drift_quarantines_without_removing_evidence(
    fixture, monkeypatch, change
):
    root, request, actual, guest, credential, _ = fixture
    original = guest.prepare_settings_reference

    def create_and_change():
        reference = original()
        if change == "credential":
            credential.write_bytes(credential.read_bytes() + b" ")
        elif change == "old_reference":
            path = (
                root
                / refresh.REFERENCES.lstrip("/")
                / (request["previous_settings_ref"] + ".json")
            )
            path.write_bytes(path.read_bytes() + b" ")
        elif change == "extra_reference":
            original()
        elif change == "runtime":
            guest.current["settings_sha256"] = "f" * 64
        else:
            private_write(root, refresh.IDENTITY, {**actual, "bundle_sha256": "f" * 64})
        return reference

    monkeypatch.setattr(guest, "prepare_settings_reference", create_and_change)
    with pytest.raises(refresh.RefreshUncertain):
        run(fixture)
    assert not (
        root / refresh.STATE.lstrip("/") / request["run_id"] / "receipt.json"
    ).exists()


def test_ref_creation_lost_ack_keeps_reference_and_blocks_retry(fixture, monkeypatch):
    root, _, _, guest, _, _ = fixture
    original = guest.prepare_settings_reference

    def failed_after_create():
        original()
        raise OSError("synthetic lost acknowledgement")

    monkeypatch.setattr(guest, "prepare_settings_reference", failed_after_create)
    with pytest.raises(refresh.RefreshUncertain):
        run(fixture)
    assert len(refresh.reference_hashes(root)) == 2
    with pytest.raises(refresh.RefreshRejected):
        run(fixture)
    assert guest.calls.count("create") == 1


def test_reference_directory_sync_failure_blocks_receipt_and_retry(
    fixture, monkeypatch
):
    root, request, _, guest, _, _ = fixture
    saved = refresh.fsync_directory

    def fault(path):
        if path == root / refresh.REFERENCES.lstrip("/"):
            raise OSError("synthetic directory sync failure")
        saved(path)

    monkeypatch.setattr(refresh, "fsync_directory", fault)
    with pytest.raises(refresh.RefreshUncertain, match="reconciliation"):
        run(fixture)
    assert len(refresh.reference_hashes(root)) == 2
    work = root / refresh.STATE.lstrip("/") / request["run_id"]
    assert not (work / "reference.json").exists()
    assert not (work / "receipt.json").exists()
    before = all_files(root)
    monkeypatch.setattr(refresh, "fsync_directory", saved)
    with pytest.raises(refresh.RefreshRejected, match="Preserve"):
        run(fixture)
    assert all_files(root) == before and guest.calls.count("create") == 1


def test_verify_missing_completion_never_creates_reference(fixture):
    before = all_files(fixture[0])
    with pytest.raises(FileNotFoundError):
        run(fixture, "verify")
    assert all_files(fixture[0]) == before and "create" not in fixture[3].calls


@pytest.mark.parametrize(
    "change", ["credential", "new_reference", "receipt_binding", "receipt_reference"]
)
def test_verify_rejects_post_completion_drift_without_writes(fixture, change):
    result = run(fixture)
    root, request, _, guest, credential, _ = fixture
    if change == "credential":
        credential.write_bytes(credential.read_bytes() + b" ")
    elif change == "new_reference":
        path = (
            root / refresh.REFERENCES.lstrip("/") / (result["settings_ref"] + ".json")
        )
        value = json.loads(path.read_text())
        value["settings_fingerprint"] = "f" * 64
        path.write_text(json.dumps(value))
    else:
        path = root / refresh.STATE.lstrip("/") / request["run_id"] / "receipt.json"
        value = json.loads(path.read_text())
        if change == "receipt_binding":
            value["binding"]["expected_version"] = "p4-" + "f" * 16
        else:
            value["settings_ref"] = request["previous_settings_ref"]
        path.write_text(json.dumps(value))
    before = all_files(root)
    with pytest.raises((refresh.RefreshRejected, ValueError)):
        run(fixture, "verify")
    assert all_files(root) == before and guest.calls.count("create") == 1


def test_rejected_hold_prevents_runtime_and_private_file_reads(fixture, monkeypatch):
    def denied(*args):
        raise refresh.RefreshRejected("Hold differs")

    monkeypatch.setattr(refresh.helper_gate, "require_hold", denied)
    before = all_files(fixture[0])
    with pytest.raises(refresh.RefreshRejected, match="Hold"):
        run(fixture)
    assert fixture[3].calls == [] and all_files(fixture[0]) == before


def test_loader_runs_inside_exclusive_hold_before_runtime_reads(fixture):
    root, request, actual, guest, _, held = fixture
    observations = []

    def loader():
        observations.append((held["active"], held["checks"], list(guest.calls)))
        return actual, guest

    result = refresh.run_with_loader({**request, "action": "inspect"}, root, loader)
    assert result["status"] == "PASS"
    assert observations == [(True, 2, [])]


def test_denied_hold_prevents_runtime_loading(fixture, monkeypatch):
    root, request, _, _, _, _ = fixture
    calls = []

    def loader():
        calls.append(True)
        raise AssertionError("Must not load runtime before the maintenance hold")

    def denied(*args):
        raise refresh.RefreshRejected("Hold differs")

    monkeypatch.setattr(refresh.helper_gate, "require_hold", denied)
    with pytest.raises(refresh.RefreshRejected, match="Hold"):
        refresh.run_with_loader(request, root, loader)
    assert calls == []


def test_missing_real_hold_rejects_before_provisioning_lock_files(fixture, monkeypatch):
    monkeypatch.undo()
    root, request, actual, guest, _, _ = fixture
    before = all_files(root)
    with pytest.raises(refresh.helper_gate.MaintenanceError):
        refresh.run_refresh({**request, "action": "inspect"}, root, actual, guest)
    assert all_files(root) == before and guest.calls == []
    assert not (root / refresh.helper_gate.LOCK.lstrip("/")).exists()
    assert not (root / refresh.helper_gate.BUSINESS_LOCK.lstrip("/")).exists()


@pytest.mark.parametrize(
    "file_name,field,value",
    [
        ("receipt.json", "status", "partial"),
        ("receipt.json", "extra", "unexpected"),
        ("reference.json", "settings_ref", "f" * 64),
        ("reference.json", "extra", "unexpected"),
        ("intent.json", "references", {}),
        ("intent.json", "references", []),
        ("intent.json", "snapshot", {}),
        ("intent.json", "credential_file_sha256", "not-a-hash"),
        ("intent.json", "extra", "unexpected"),
    ],
)
def test_inconsistent_completion_journal_stops_without_writes(
    fixture, file_name, field, value
):
    run(fixture)
    root, request, _, guest, _, _ = fixture
    path = root / refresh.STATE.lstrip("/") / request["run_id"] / file_name
    document = json.loads(path.read_text())
    document[field] = value
    path.write_text(json.dumps(document))
    before = all_files(root)
    with pytest.raises(refresh.RefreshRejected, match="incomplete or inconsistent"):
        run(fixture, "verify")
    assert all_files(root) == before and guest.calls.count("create") == 1


def test_linked_reference_is_rejected(fixture, monkeypatch):
    root, request, _, guest, _, _ = fixture
    target = (
        root
        / refresh.REFERENCES.lstrip("/")
        / (request["previous_settings_ref"] + ".json")
    )
    original = type(target).is_symlink
    monkeypatch.setattr(
        type(target), "is_symlink", lambda path: path == target or original(path)
    )
    with pytest.raises(refresh.RefreshRejected, match="links"):
        run(fixture)
    assert "create" not in guest.calls


@pytest.mark.skipif(os.name == "nt", reason="POSIX owner and mode semantics")
@pytest.mark.parametrize("target", ["credentials", "reference", "identity"])
def test_world_readable_private_files_are_rejected_on_linux(fixture, target):
    root, request, _, guest, credential, _ = fixture
    path = {
        "credentials": credential,
        "reference": root
        / refresh.REFERENCES.lstrip("/")
        / (request["previous_settings_ref"] + ".json"),
        "identity": root / refresh.IDENTITY.lstrip("/"),
    }[target]
    path.chmod(0o644)
    with pytest.raises(refresh.RefreshRejected, match="private"):
        run(fixture)
    assert "create" not in guest.calls


def test_app_only_fresh_enrollment_and_reference_rotation_are_e_scoped(tmp_path):
    gate = refresh.helper_gate
    (tmp_path / gate.STATE.lstrip("/")).mkdir(parents=True, mode=0o700)
    previous = None
    for revision, old, new in (("first", "a", "b"), ("next", "b", "c")):
        actual = {
            **identity(),
            "role": "app-03",
            "hostname": "campus-meals-app-03",
            "ip": "10.42.0.13",
            "bundle_sha256": new * 64,
        }
        private_write(tmp_path, refresh.IDENTITY, actual)
        guest = FakeGuest(tmp_path, actual)
        request = {
            "format": 1,
            "action": "prepare",
            "run_id": "helper-update-app03-" + revision,
            "expected_identity": actual,
            "expected_image_id": guest.current["image_id"],
            "expected_version": guest.current["version"],
            "previous_bundle_sha256": old * 64,
            "previous_settings_ref": previous,
        }
        arguments = (tmp_path, request["run_id"], actual, old * 64, new * 64)
        with gate.exclusive(tmp_path):
            gate.begin_hold(*arguments)
        if previous:
            with pytest.raises(refresh.RefreshRejected):
                refresh.run_refresh(
                    {**request, "previous_settings_ref": None}, tmp_path, actual, guest
                )
        outcome = refresh.run_refresh(request, tmp_path, actual, guest)
        assert outcome["created"] and outcome["settings_ref"] != previous
        assert "e" * 64 not in repr(outcome)
        previous = outcome["settings_ref"]
        assert (
            refresh.run_refresh(
                {**request, "action": "verify"}, tmp_path, actual, guest
            )["settings_ref"]
            == previous
        )
        assert not (tmp_path / refresh.CREDENTIALS.lstrip("/")).exists()
        assert "create" not in guest.calls and "verify" not in guest.calls
        with pytest.raises(ValueError):
            verify_reference(
                tmp_path, previous, "app-03", actual, guest.current["settings_sha256"]
            )
        with gate.exclusive(tmp_path):
            gate.release_hold(*arguments)
    assert len(refresh.reference_hashes(tmp_path)) == 2
