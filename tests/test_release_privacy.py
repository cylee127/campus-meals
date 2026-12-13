"""Opaque settings and database receipts must retain drift protection on the guest."""

import copy
import hashlib
import json
import os

import pytest
from test_release import manifest
from test_release_remote import context, data, snapshot_guest

from deploy.p4.release import ReleaseError
from deploy.p4.release_guest import Guest, dispatch
from deploy.p4.release_manifest import validate_release_manifest
from deploy.p4.release_remote import RemoteReleaseBackend
from deploy.p4.release_settings import create_reference, verify_reference


def remote_manifest():
    value = manifest()
    value["format"] = 2
    value.pop("settings_sha256")
    value["settings_refs"] = {"edge-app-01": "1" * 64, "edge-app-02": "2" * 64}
    return value


def test_remote_refs_do_not_change_local_manifest_contract():
    assert validate_release_manifest(manifest())["format"] == 1
    assert validate_release_manifest(remote_manifest())["format"] == 2


@pytest.mark.parametrize(
    "case", ["missing", "extra", "duplicate", "hashfield", "invalid", "format"]
)
def test_remote_ref_manifest_rejects_unbound_settings(case):
    value = remote_manifest()
    if case == "missing":
        value["settings_refs"].pop("edge-app-02")
    elif case == "extra":
        value["settings_refs"]["db-primary"] = "3" * 64
    elif case == "duplicate":
        value["settings_refs"]["edge-app-02"] = "1" * 64
    elif case == "hashfield":
        value["settings_sha256"] = {"secret": "a" * 64}
    elif case == "invalid":
        value["settings_refs"]["edge-app-01"] = "../escape"
    else:
        value["format"] = True
    with pytest.raises(ValueError):
        validate_release_manifest(value)


def test_references_are_random_and_server_held(tmp_path):
    identity = {"vm_id": "fixture-vm", "ip": "10.42.0.11"}
    secret_hash = hashlib.sha256(b"private credential").hexdigest()
    first = create_reference(tmp_path, "edge-app-01", identity, secret_hash)
    second = create_reference(tmp_path, "edge-app-01", identity, secret_hash)
    assert first != second and first != secret_hash and second != secret_hash
    verify_reference(tmp_path, first, "edge-app-01", identity, secret_hash)


@pytest.mark.parametrize(
    "change", ["role", "vm", "ip", "credential", "missing", "tampered"]
)
def test_reference_rejects_drift_and_cross_target_reuse(tmp_path, change):
    identity = {"vm_id": "fixture-vm", "ip": "10.42.0.11"}
    fingerprint = "c" * 64
    reference = create_reference(tmp_path, "edge-app-01", identity, fingerprint)
    role = "edge-app-01"
    actual = dict(identity)
    path = (
        tmp_path
        / "var/lib/campus-meals/remote/settings-references"
        / (reference + ".json")
    )
    if change == "role":
        role = "edge-app-02"
    elif change == "vm":
        actual["vm_id"] = "another-vm"
    elif change == "ip":
        actual["ip"] = "10.42.0.12"
    elif change == "credential":
        fingerprint = "d" * 64
    elif change == "missing":
        path.unlink()
    else:
        value = json.loads(path.read_text())
        value["unexpected"] = True
        path.write_text(json.dumps(value))
    with pytest.raises((ValueError, OSError)):
        verify_reference(tmp_path, reference, role, actual, fingerprint)


@pytest.mark.skipif(os.name == "nt", reason="POSIX owner/mode semantics")
def test_world_readable_reference_rejected(tmp_path):
    identity = {"vm_id": "fixture-vm"}
    reference = create_reference(tmp_path, "edge-app-01", identity, "c" * 64)
    path = (
        tmp_path
        / "var/lib/campus-meals/remote/settings-references"
        / (reference + ".json")
    )
    path.chmod(0o644)
    with pytest.raises(ValueError):
        verify_reference(tmp_path, reference, "edge-app-01", identity, "c" * 64)


def test_public_snapshot_contains_no_sensitive_fingerprint(tmp_path, monkeypatch):
    guest, _ = snapshot_guest(tmp_path, monkeypatch)
    private = guest.private_snapshot()["settings_sha256"]
    public = guest.snapshot()
    assert set(public) == {"image_id", "version", "settings_ref"}
    assert private not in json.dumps(public)


def test_missing_reference_is_read_only_and_does_not_enroll_current_settings(
    tmp_path, monkeypatch
):
    guest, _ = snapshot_guest(tmp_path, monkeypatch)
    folder = tmp_path / "var/lib/campus-meals/remote/settings-references"
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    guest.settings_ref = "f" * 64
    with pytest.raises(ReleaseError):
        guest.snapshot()
    assert before == {p.name: p.read_bytes() for p in folder.iterdir()}


def test_archive_returns_no_credential_hashes(tmp_path, monkeypatch):
    guest, _ = snapshot_guest(tmp_path, monkeypatch)
    sensitive = b"private synthetic secret"
    for value in (
        "/opt/campus-meals/p4/edge.yaml",
        "/etc/campus-meals/p4/runtime-db",
        "/etc/campus-meals/ingress/nginx.conf",
    ):
        path = guest.path(value)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(sensitive)
    result = guest.archive()
    assert result["archive_verified"] is True and result["files_verified_on_guest"] == 4
    encoded = json.dumps(result)
    assert (
        sensitive.decode() not in encoded
        and hashlib.sha256(sensitive).hexdigest() not in encoded
    )
    assert "sha256" not in encoded


def test_database_receipt_uses_random_checkpoint_not_anchor_hash(tmp_path, monkeypatch):
    guest = Guest(context(tmp_path, "db-primary"))
    value = data()
    monkeypatch.setattr(guest, "database", lambda: copy.deepcopy(value))
    before = guest.data(True)
    after = guest.data(False)
    assert before == after
    assert "anchor_sha256" not in before and len(before["checkpoint_ref"]) == 64
    value["anchors"]["orders"]["9"] = "changed"
    with pytest.raises(ReleaseError):
        guest.data(False)


def test_rpc_missing_reference_stops_before_process_or_write(tmp_path, monkeypatch):
    guest = Guest(context(tmp_path))
    monkeypatch.setattr(guest, "run", lambda *a, **k: pytest.fail("No process allowed"))
    with pytest.raises(ReleaseError):
        dispatch("release.archive", {}, guest)


@pytest.mark.parametrize("reference", [None, "", "not-a-reference", 0])
def test_remote_data_receipt_requires_opaque_reference(reference):
    backend = object.__new__(RemoteReleaseBackend)
    value = {
        "mode": "live-anchors",
        "checkpoint_ref": reference,
        "preserved": True,
        "inventory_mismatches": 0,
    }
    with pytest.raises(ReleaseError, match="checkpoint reference"):
        backend.verify_data(value, value)
