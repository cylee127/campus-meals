import copy
import json
import sys
from datetime import datetime, timedelta, timezone

import pytest

from deploy.remote import execute
from deploy.remote.core import RemoteError
from tests.test_remote_core import inventory_document

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)


@pytest.fixture
def reviewed():
    inventory = inventory_document()
    inventory["bundle_sha256"] = "a" * 64
    payload = {"profile": "benchmark"}
    review = {
        "format": 1,
        "operation": "profile",
        "run_id": "reviewed-run-1",
        "inventory_sha256": execute.digest(inventory),
        "payload_sha256": execute.digest(payload),
        "bundle_sha256": inventory["bundle_sha256"],
        "expires_at": (NOW + timedelta(minutes=30)).isoformat(),
        "reviewed_at": NOW.isoformat(),
        "targets": sorted(h["vm_id"] for h in inventory["hosts"].values()),
        "operator_reviewed": True,
    }
    return inventory, payload, review


def validate(reviewed):
    inventory, payload, review = reviewed
    execute.validate_review(
        review, inventory, "profile", payload, "reviewed-run-1", now=NOW
    )


def test_exact_fresh_review_is_accepted_without_execution(reviewed):
    validate(reviewed)


@pytest.mark.parametrize(
    "key,value",
    [
        ("format", True),
        ("operation", "reset"),
        ("run_id", "different-run"),
        ("operator_reviewed", False),
        ("inventory_sha256", "b" * 64),
        ("payload_sha256", "c" * 64),
        ("bundle_sha256", "d" * 64),
        ("targets", []),
    ],
)
def test_changed_review_fields_are_rejected(reviewed, key, value):
    reviewed[2][key] = value
    with pytest.raises(RemoteError):
        validate(reviewed)


@pytest.mark.parametrize("seconds", [-1, 0, 3601])
def test_expired_or_overlong_review_is_rejected(reviewed, seconds):
    reviewed[2]["expires_at"] = (NOW + timedelta(seconds=seconds)).isoformat()
    with pytest.raises(RemoteError, match="fresh review"):
        validate(reviewed)


def test_payload_change_requires_new_review(reviewed):
    reviewed[1]["profile"] = "work"
    with pytest.raises(RemoteError, match="inputs changed"):
        validate(reviewed)


@pytest.mark.parametrize("offset", [-86400, 1])
def test_old_or_future_review_timestamp_cannot_be_reused(reviewed, offset):
    reviewed[2]["reviewed_at"] = (NOW + timedelta(seconds=offset)).isoformat()
    with pytest.raises(RemoteError, match="fresh review"):
        validate(reviewed)


def test_missing_bundle_identity_cannot_execute(reviewed):
    del reviewed[0]["bundle_sha256"]
    with pytest.raises(RemoteError, match="bundle"):
        validate(reviewed)


def test_preview_main_never_constructs_a_transport(
    tmp_path, monkeypatch, reviewed, capsys
):
    source = tmp_path / "deploy/remote/execute.py"
    monkeypatch.setattr(execute, "__file__", str(source))
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps(reviewed[0]))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "review",
            "--inventory",
            str(inventory),
            "--operation",
            "profile",
            "--output",
            str(tmp_path / ".local/review"),
        ],
    )

    def forbidden(*args, **kwargs):
        pytest.fail("Offline review constructed a live transport")

    monkeypatch.setattr(execute, "SshTransport", forbidden)
    execute.main()
    assert json.loads(capsys.readouterr().out)["ssh_calls"] == 0
    report = json.loads((tmp_path / ".local/review/review.json").read_text())
    assert report["executable"] is False


def test_execute_flag_without_review_cannot_construct_transport(
    tmp_path, monkeypatch, reviewed
):
    monkeypatch.setattr(execute, "__file__", str(tmp_path / "deploy/remote/execute.py"))
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps(reviewed[0]))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "review",
            "--inventory",
            str(inventory),
            "--operation",
            "profile",
            "--execute",
            "--output",
            str(tmp_path / ".local/run"),
        ],
    )

    def forbidden(*args, **kwargs):
        pytest.fail("Missing operator review launched a transport")

    monkeypatch.setattr(execute, "SshTransport", forbidden)
    with pytest.raises(SystemExit):
        execute.main()
    assert not (tmp_path / ".local/run").exists()


def test_review_validation_does_not_mutate_inputs(reviewed):
    before = copy.deepcopy(reviewed)
    validate(reviewed)
    assert before == reviewed


@pytest.mark.parametrize("value", [None, [], "invalid", 1])
def test_review_must_be_an_object(reviewed, value):
    inventory, payload, _ = reviewed
    with pytest.raises(RemoteError, match="exact reviewed"):
        execute.validate_review(
            value, inventory, "profile", payload, "reviewed-run-1", now=NOW
        )


@pytest.mark.parametrize("key", ["reviewed_at", "expires_at"])
@pytest.mark.parametrize("value", [None, [], 1, "invalid"])
def test_malformed_timestamps_use_the_normal_rejection_path(reviewed, key, value):
    reviewed[2][key] = value
    with pytest.raises(RemoteError, match="timestamps"):
        validate(reviewed)
