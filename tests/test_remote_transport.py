import json
import os
import subprocess

import pytest

import deploy.remote.transport as transport_module
from deploy.remote.core import RemoteError, RemoteUncertain
from deploy.remote.transport import GUEST_COMMAND, SshTransport, prepare_connection
from tests.test_remote_core import inventory_document


@pytest.fixture
def remote_inventory():
    return inventory_document()


def test_connection_pins_keys_and_does_not_read_private_key(tmp_path, remote_inventory):
    absent_key = tmp_path / "not-present-key"
    config = prepare_connection(
        remote_inventory,
        tmp_path / "settings",
        user="ubuntu",
        bastion_host="172.20.1.9",
        identity_file=absent_key,
    )
    text = config.read_text()
    assert "StrictHostKeyChecking yes" in text
    assert "PasswordAuthentication no" in text
    assert "ProxyJump ops-01" in text
    assert "PermitLocalCommand no" in text
    assert "Port 2201" in text
    assert len((config.parent / "known_hosts").read_text().splitlines()) == 5
    assert not absent_key.exists()
    with pytest.raises(RemoteError):
        prepare_connection(
            remote_inventory,
            config.parent,
            user="ubuntu",
            bastion_host="172.20.1.9",
            identity_file=absent_key,
        )


@pytest.mark.parametrize("account", ["root;touch x", "-F", "ubuntu\nProxyCommand cat"])
def test_connection_rejects_ssh_configuration_injection(
    tmp_path, remote_inventory, account
):
    with pytest.raises(RemoteError):
        prepare_connection(
            remote_inventory,
            tmp_path / "settings",
            user=account,
            bastion_host="172.20.1.9",
            identity_file=tmp_path / "key",
        )
    assert not (tmp_path / "settings").exists()


def test_disabled_transport_never_starts_process(tmp_path):
    calls = []
    transport = SshTransport(
        tmp_path / "absent", runner=lambda *a, **k: calls.append(a)
    )
    with pytest.raises(RemoteError):
        transport.send("ops-01", {"role": "ops-01"})
    assert calls == []


@pytest.mark.parametrize("directory", ["settings", "검토 # 공백 포함"])
def test_enabled_transport_uses_fixed_command_and_stdin_only(
    tmp_path, remote_inventory, directory
):
    config = prepare_connection(
        remote_inventory,
        tmp_path / directory,
        user="ubuntu",
        bastion_host="172.20.1.9",
        identity_file=tmp_path / "key",
    )
    calls = []
    request = {
        "role": "ops-01",
        "request_id": "synthetic-id",
        "payload": {"operation": "release"},
    }

    def fake_run(command, **options):
        calls.append((command, options))
        return subprocess.CompletedProcess(
            command,
            0,
            json.dumps(
                {"request_id": "synthetic-id", "ok": True, "result": {"owned": True}}
            ),
            "",
        )

    transport = SshTransport(
        config, inventory=remote_inventory, enabled=True, runner=fake_run
    )
    assert transport.send("ops-01", request) == {"owned": True}
    command, options = calls[0]
    assert command[1:] == ["-F", "ssh.conf", "-T", "ops-01", GUEST_COMMAND]
    assert options["cwd"] == config.parent
    assert isinstance(options["env"], dict)
    assert json.loads(options["input"]) == request
    assert "shell" not in options
    assert options["timeout"] == 30


def git_runtime_fixture(tmp_path):
    root = tmp_path / "Git 설치 # 공백"
    binaries = root / "usr" / "bin"
    binaries.mkdir(parents=True)
    for name in ("bash.exe", "ssh.exe", "msys-2.0.dll"):
        (binaries / name).write_bytes(b"synthetic runtime")
    git = root / "cmd" / "git.exe"
    git.parent.mkdir()
    git.write_bytes(b"synthetic git")
    return binaries, git


def test_windows_runtime_uses_git_pair_without_mutating_environment(
    tmp_path, monkeypatch
):
    binaries, git = git_runtime_fixture(tmp_path)
    monkeypatch.setattr(transport_module.sys, "platform", "win32")
    monkeypatch.setenv("SHELL", "powershell.exe")
    monkeypatch.setenv("PATH", "synthetic-original-path")
    monkeypatch.setattr(
        transport_module.shutil,
        "which",
        lambda name: str(git) if name == "git" else str(binaries / "bash.exe"),
    )
    before = dict(os.environ)
    executable, environment = transport_module.ssh_runtime()
    assert executable == (binaries / "ssh.exe").as_posix()
    assert environment["SHELL"] == "/usr/bin/bash"
    assert environment["PATH"].split(os.pathsep)[0] == binaries.as_posix()
    assert dict(os.environ) == before
    assert environment is not os.environ


@pytest.mark.parametrize("missing", ["bash.exe", "ssh.exe", "msys-2.0.dll"])
def test_windows_incomplete_git_runtime_is_rejected(tmp_path, monkeypatch, missing):
    binaries, git = git_runtime_fixture(tmp_path)
    (binaries / missing).unlink()
    monkeypatch.setattr(transport_module.sys, "platform", "win32")
    monkeypatch.setattr(
        transport_module.shutil,
        "which",
        lambda name: str(git) if name == "git" else str(binaries / "bash.exe"),
    )
    with pytest.raises(RemoteError, match="Git Bash"):
        transport_module.ssh_runtime()


def test_windows_does_not_use_wsl_or_system_openssh(tmp_path, monkeypatch):
    system = tmp_path / "Windows" / "System32"
    system.mkdir(parents=True)
    (system / "bash.exe").write_bytes(b"synthetic wsl launcher")
    (system / "ssh.exe").write_bytes(b"synthetic system openssh")
    monkeypatch.setattr(transport_module.sys, "platform", "win32")
    monkeypatch.setattr(
        transport_module.shutil,
        "which",
        lambda name: str(system / (name + ".exe")) if name != "git" else None,
    )
    with pytest.raises(RemoteError, match="Git Bash"):
        transport_module.ssh_runtime()


def test_windows_can_find_git_when_wsl_bash_precedes_it(tmp_path, monkeypatch):
    binaries, git = git_runtime_fixture(tmp_path)
    monkeypatch.setattr(transport_module.sys, "platform", "win32")
    monkeypatch.setattr(
        transport_module.shutil,
        "which",
        lambda name: str(git) if name == "git" else "C:/Windows/System32/bash.exe",
    )
    executable, _ = transport_module.ssh_runtime()
    assert executable == (binaries / "ssh.exe").as_posix()


def test_missing_runtime_stops_before_transport_process(
    tmp_path, remote_inventory, monkeypatch
):
    config = prepare_connection(
        remote_inventory,
        tmp_path / "settings",
        user="ubuntu",
        bastion_host="172.20.1.9",
        identity_file=tmp_path / "key",
    )
    calls = []

    def unavailable():
        raise RemoteError("Use an installed Git Bash runtime.")

    monkeypatch.setattr(transport_module, "ssh_runtime", unavailable)
    transport = SshTransport(
        config,
        inventory=remote_inventory,
        enabled=True,
        runner=lambda *a, **k: calls.append(a),
    )
    with pytest.raises(RemoteError, match="Git Bash"):
        transport.send("ops-01", {"role": "ops-01", "request_id": "expected"})
    assert calls == []


def test_posix_runtime_preserves_existing_environment(monkeypatch):
    monkeypatch.setattr(transport_module.sys, "platform", "linux")
    before = dict(os.environ)
    executable, environment = transport_module.ssh_runtime()
    assert executable == "ssh"
    assert environment == before
    assert environment is not os.environ


@pytest.mark.parametrize(
    "failure", ["timeout", "lost", "different-id", "uncertain", "nonzero"]
)
def test_ambiguous_ssh_outcome_is_never_replayed(tmp_path, failure, remote_inventory):
    config = prepare_connection(
        remote_inventory,
        tmp_path / "settings",
        user="ubuntu",
        bastion_host="172.20.1.9",
        identity_file=tmp_path / "key",
    )
    calls = []

    def fake_run(command, **options):
        calls.append(command)
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, 30, stderr="private remote output")
        if failure == "lost":
            return subprocess.CompletedProcess(
                command, 255, "", "private remote output"
            )
        value = {
            "request_id": "different" if failure == "different-id" else "expected",
            "ok": True,
            "result": {},
        }
        if failure == "uncertain":
            value["uncertain"] = True
        return subprocess.CompletedProcess(
            command,
            255 if failure == "nonzero" else 0,
            json.dumps(value),
            "private remote output",
        )

    transport = SshTransport(
        config, inventory=remote_inventory, enabled=True, runner=fake_run
    )
    with pytest.raises(RemoteUncertain) as caught:
        transport.send("ops-01", {"role": "ops-01", "request_id": "expected"})
    assert len(calls) == 1
    assert "private remote output" not in str(caught.value)


@pytest.mark.parametrize(
    "filename", ["ssh.conf", "known_hosts", "connection-manifest.json"]
)
def test_changed_connection_is_rejected_before_any_process(
    tmp_path, remote_inventory, filename
):
    config = prepare_connection(
        remote_inventory,
        tmp_path / "settings",
        user="ubuntu",
        bastion_host="172.20.1.9",
        identity_file=tmp_path / "key",
    )
    calls = []
    transport = SshTransport(
        config,
        inventory=remote_inventory,
        enabled=True,
        runner=lambda *a, **k: calls.append(a),
    )
    target = config.parent / filename
    target.write_text(target.read_text() + "\n# changed\n")
    with pytest.raises(RemoteError):
        transport.send("ops-01", {"role": "ops-01", "request_id": "expected"})
    assert calls == []


def test_forged_config_hash_cannot_authorize_proxycommand(tmp_path, remote_inventory):
    import hashlib

    config = prepare_connection(
        remote_inventory,
        tmp_path / "settings",
        user="ubuntu",
        bastion_host="172.20.1.9",
        identity_file=tmp_path / "key",
    )
    config.write_text(config.read_text() + "    ProxyCommand arbitrary-command\n")
    path = config.parent / "connection-manifest.json"
    value = json.loads(path.read_text())
    value["config_sha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
    path.write_text(json.dumps(value))
    with pytest.raises(RemoteError):
        SshTransport(config, inventory=remote_inventory, enabled=True)
