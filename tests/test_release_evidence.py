"""C evidence failures use synthetic guests; never open SSH or Docker."""

import json
import sys
from datetime import UTC, datetime, timedelta

import pytest
from test_release import NEW, OLD, manifest
from test_remote_core import inventory_document
from test_remote_journal_controllers import ControllerTransport

from deploy.p4 import release_remote
from deploy.remote import core, execute


def environment(tmp_path):
    inventory = inventory_document()
    inventory["bundle_sha256"] = "a" * 64
    transport = ControllerTransport(tmp_path / "guest", inventory)
    candidate = manifest()
    candidate["format"] = 2
    candidate.pop("settings_sha256")
    candidate["settings_refs"] = dict(transport.settings_refs)
    return inventory, transport, candidate


def gateway_for(tmp_path, inventory, transport, suffix):
    return core.Gateway(
        inventory,
        transport,
        tmp_path / f"transport-{suffix}.json",
        f"evidence-{suffix}",
    )


@pytest.mark.parametrize("operation", ["release", "rollback"])
@pytest.mark.parametrize("boundary", ["archive-1", "archive-2", "result"])
@pytest.mark.parametrize("persistent", [False, True])
def test_evidence_failure_quarantines_before_any_following_remote_call(
    tmp_path, monkeypatch, operation, boundary, persistent
):
    inventory, transport, candidate = environment(tmp_path)
    previous = None
    if operation == "rollback":
        previous = release_remote.execute(
            gateway_for(tmp_path, inventory, transport, "source"),
            tmp_path / "source",
            candidate,
        )
    gateway = gateway_for(tmp_path, inventory, transport, "failure")
    failure = {}
    saved = release_remote.write_json

    def fail(path, value):
        target = {
            "archive-1": "edge-app-01.json",
            "archive-2": "edge-app-02.json",
            "result": "result.json",
        }[boundary]
        if (not failure and path.name == target) or (failure and persistent):
            failure.setdefault("call_count", len(transport.calls))
            raise OSError("Synthetic evidence write failure")
        saved(path, value)

    monkeypatch.setattr(release_remote, "write_json", fail)
    with pytest.raises(core.RemoteUncertain):
        release_remote.execute(
            gateway, tmp_path / "attempt", candidate, previous=previous
        )
    assert transport.calls[failure["call_count"] :] == []
    assert gateway.uncertain
    assert json.loads(gateway.journal.read_text())["status"] == "uncertain"
    assert (
        transport.root / "var/lib/campus-meals/remote/operation.lock/owner.json"
    ).is_file()
    monkeypatch.setattr(release_remote, "write_json", saved)
    with pytest.raises(core.RemoteUncertain):
        gateway.request("edge-app-01", "release.config", {})
    assert transport.calls[failure["call_count"] :] == []
    expected_image = (
        (OLD if operation == "rollback" else NEW)
        if boundary == "result"
        else (NEW if operation == "rollback" else OLD)
    )
    assert all(
        row["image_id"] == expected_image for row in transport.release.nodes.values()
    )
    assert not (tmp_path / "attempt/result.json").exists()


@pytest.mark.parametrize("operation", ["release", "rollback"])
def test_result_is_durable_before_unlock_and_matches_controller(
    tmp_path, monkeypatch, operation
):
    inventory, transport, candidate = environment(tmp_path)
    previous = None
    if operation == "rollback":
        previous = release_remote.execute(
            gateway_for(tmp_path, inventory, transport, "source"),
            tmp_path / "source",
            candidate,
        )
    result_path = tmp_path / "result.json"
    send = transport.send
    observed = []

    def assert_saved(role, packet):
        if packet["action"] == "lock.release":
            observed.append(json.loads(result_path.read_text()))
        return send(role, packet)

    monkeypatch.setattr(transport, "send", assert_saved)
    gateway = gateway_for(tmp_path, inventory, transport, "success")
    result = release_remote.execute(
        gateway,
        tmp_path / "attempt",
        candidate,
        previous=previous,
        result_path=result_path,
    )
    assert observed == [result]
    assert gateway.state["status"] == "complete"
    assert not gateway.uncertain


def test_unlock_failure_does_not_make_saved_controller_result_a_completed_run(
    tmp_path, monkeypatch
):
    inventory, transport, candidate = environment(tmp_path)
    gateway = gateway_for(tmp_path, inventory, transport, "unlock")
    send = transport.send

    def fail_unlock(role, packet):
        if packet["action"] == "lock.release":
            raise core.RemoteUncertain("Synthetic lost unlock acknowledgement")
        return send(role, packet)

    monkeypatch.setattr(transport, "send", fail_unlock)
    with pytest.raises(core.RemoteUncertain):
        release_remote.execute(gateway, tmp_path / "attempt", candidate)
    assert (
        json.loads((tmp_path / "attempt/result.json").read_text())["status"]
        == "committed"
    )
    assert json.loads(gateway.journal.read_text())["status"] == "uncertain"
    assert gateway.uncertain
    with pytest.raises(core.RemoteUncertain):
        gateway.request("edge-app-01", "release.config", {})


@pytest.mark.parametrize("case", ["existing", "outside"])
def test_invalid_result_path_rejected_before_transport(tmp_path, case):
    inventory, transport, candidate = environment(tmp_path)
    result_path = tmp_path / "result.json"
    if case == "existing":
        result_path.write_text("preserve")
    else:
        result_path = tmp_path / "elsewhere/result.json"
    gateway = gateway_for(tmp_path, inventory, transport, "reject")
    with pytest.raises(release_remote.ReleaseError):
        release_remote.execute(
            gateway, tmp_path / "attempt", candidate, result_path=result_path
        )
    assert transport.calls == []


def prepare_cli(tmp_path, monkeypatch, operation):
    inventory, transport, candidate = environment(tmp_path)
    payload = candidate
    if operation == "rollback":
        payload = release_remote.execute(
            gateway_for(tmp_path, inventory, transport, "source"),
            tmp_path / "source",
            candidate,
        )
    now = datetime.now(UTC)
    review = {
        "format": 1,
        "operation": operation,
        "run_id": "evidence-cli-run",
        "inventory_sha256": execute.digest(inventory),
        "payload_sha256": execute.digest(payload),
        "bundle_sha256": inventory["bundle_sha256"],
        "expires_at": (now + timedelta(minutes=30)).isoformat(),
        "reviewed_at": now.isoformat(),
        "targets": sorted(host["vm_id"] for host in inventory["hosts"].values()),
        "operator_reviewed": True,
    }
    for name, value in (
        ("inventory", inventory),
        ("input", payload),
        ("review", review),
    ):
        (tmp_path / f"{name}.json").write_text(json.dumps(value))
    output = tmp_path / ".local/run"
    monkeypatch.setattr(execute, "__file__", str(tmp_path / "deploy/remote/execute.py"))
    monkeypatch.setattr(execute, "SshTransport", lambda *args, **kwargs: transport)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "execute",
            "--inventory",
            str(tmp_path / "inventory.json"),
            "--operation",
            operation,
            "--output",
            str(output),
            "--execute",
            "--input",
            str(tmp_path / "input.json"),
            "--review",
            str(tmp_path / "review.json"),
            "--ssh-config",
            str(tmp_path / "never-read"),
            "--run-id",
            "evidence-cli-run",
        ],
    )
    return output, transport


@pytest.mark.parametrize("operation", ["release", "rollback"])
@pytest.mark.parametrize("failure", [False, True])
def test_cli_result_boundary_and_uncertain_exit(
    tmp_path, monkeypatch, capsys, operation, failure
):
    output, transport = prepare_cli(tmp_path, monkeypatch, operation)
    save = release_remote.write_json
    calls = []

    def write(path, value):
        if path == output / "result.json":
            calls.append(len(transport.calls))
            if failure:
                raise OSError("Synthetic result failure")
        save(path, value)

    monkeypatch.setattr(release_remote, "write_json", write)
    monkeypatch.setattr(
        execute,
        "atomic_json",
        lambda *args: pytest.fail("C result must not be rewritten after unlock"),
    )
    if failure:
        with pytest.raises(SystemExit) as error:
            execute.main()
        assert error.value.code == 3
        assert json.loads(capsys.readouterr().out)["status"] == "uncertain"
        assert transport.calls[calls[-1] :] == []
    else:
        execute.main()
        assert json.loads(capsys.readouterr().out)["status"] == (
            "committed" if operation == "release" else "rolled_back"
        )
        assert transport.calls[-1] == ("ops-01", "lock.release")
    assert len(calls) == 1


def test_cli_stdout_failure_never_retries_completed_release(tmp_path, monkeypatch):
    output, transport = prepare_cli(tmp_path, monkeypatch, "release")

    def broken_output(*args, **kwargs):
        raise BrokenPipeError("Synthetic terminal failure")

    monkeypatch.setattr("builtins.print", broken_output)
    with pytest.raises(SystemExit) as error:
        execute.main()
    assert error.value.code == 3
    assert json.loads((output / "result.json").read_text())["status"] == "committed"
    assert json.loads((output / "transport.json").read_text())["status"] == "complete"
    assert transport.calls[-1] == ("ops-01", "lock.release")
    assert len(transport.release.replacements()) == 2
