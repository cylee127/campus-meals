"""Local gates for the bounded installation transport; no SSH or packages run."""

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

spec = importlib.util.spec_from_file_location(
    "w3_guest", Path(__file__).with_name("guest.py")
)
assert spec and spec.loader
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)

SIM = "\n".join(f"Inst {k} ({v} test [amd64])" for k, v in guest.EXPECTED.items())
PACKAGES = "\n".join(f"{k}\t{v}\tii " for k, v in guest.EXPECTED.items())


@pytest.mark.parametrize(
    "suffix",
    [
        "Remv nginx [1]",
        "Purg nginx",
        "Inst nginx (1 test [amd64])",
        "Inst keepalived [old] (new test [amd64])",
        "Inst malformed",
    ],
)
def test_reject_package_scope(suffix):
    with pytest.raises(ValueError):
        guest.package_set(SIM + "\n" + suffix)


def test_exact_packages_and_offline_install():
    assert guest.package_set(SIM) == guest.EXPECTED
    assert guest.package_delta("", PACKAGES) == guest.EXPECTED
    assert "--no-download" in guest.apt_command(False)
    assert "--no-upgrade" in guest.apt_command(False)


@pytest.mark.parametrize(
    "after",
    [
        PACKAGES + "\nnginx\t1\tii ",
        PACKAGES.replace("ii ", "iF "),
        PACKAGES.replace("2.2.8", "2.2.9"),
    ],
)
def test_reject_actual_package_drift(after):
    with pytest.raises(AssertionError):
        guest.package_delta("", after)


def test_reject_checksum_before_package_write(tmp_path, monkeypatch):
    monkeypatch.setattr(guest, "STAGE", tmp_path)
    monkeypatch.setattr(guest, "baseline", lambda m: ({}, {}))
    metadata = {
        k: {"Size": "1", "SHA256": hashlib.sha256(b"x").hexdigest()}
        for k in guest.EXPECTED
    }
    (tmp_path / "preflight.json").write_text(
        json.dumps({"role": "edge-app-02", "package_metadata": metadata})
    )
    request = {
        "role": "edge-app-02",
        "packages": {k: base64.b64encode(b"y").decode() for k in guest.EXPECTED},
    }
    with pytest.raises(AssertionError):
        guest.receive(request, {"backup": SimpleNamespace(trusted=lambda p: None)})
    assert not (tmp_path / "packages").exists()


@pytest.mark.parametrize("failure", [False, True])
def test_runtime_mask_before_install_and_retained_until_configuration(
    tmp_path, monkeypatch, failure
):
    monkeypatch.setattr(guest, "STAGE", tmp_path)
    before = {
        "boot_id": "same",
        "containers": ["same"],
        "units": {"docker.service": "active", "keepalived.service": "absent"},
        "packages": "",
    }
    after = {**before, "packages": PACKAGES}
    monkeypatch.setattr(guest, "baseline", lambda m: ({}, before))
    archive = {}
    (tmp_path / "packages").mkdir()
    for name in guest.EXPECTED:
        p = tmp_path / "packages" / (name + ".deb")
        p.write_bytes(b"archive")
        archive[name] = {
            "path": str(p),
            "sha256": hashlib.sha256(b"archive").hexdigest(),
        }
    (tmp_path / "downloaded.json").write_text(json.dumps(archive))
    (tmp_path / "preflight.json").write_text(
        json.dumps(
            {"downloads": [{"file": k + "_version.deb"} for k in guest.EXPECTED]}
        )
    )
    events = []
    masked = False

    def fake_path(value):
        if value == "/run/systemd/system/keepalived.service":
            return SimpleNamespace(exists=lambda: False, is_symlink=lambda: masked)
        if value.startswith("/etc/rc"):
            return SimpleNamespace(glob=lambda pattern: iter(()))
        if value == "/etc/systemd/system/multi-user.target.wants/keepalived.service":
            return SimpleNamespace(is_symlink=lambda: False)
        return Path(value)

    def run(args):
        nonlocal masked
        events.append(args)
        if args[0] == "apt-get":
            return SIM
        if args[1] == "mask":
            masked = True
        return ""

    def apt(args, **kwargs):
        assert masked and "--no-download" in args
        events.append(["INSTALL"])
        return SimpleNamespace(returncode=100 if failure else 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(guest, "Path", fake_path)
    monkeypatch.setattr(guest.os, "readlink", lambda p: "/dev/null")
    monkeypatch.setattr(guest, "run", run)
    monkeypatch.setattr(guest.subprocess, "run", apt)
    monkeypatch.setattr(
        guest,
        "unit",
        lambda: {
            "ActiveState": "inactive",
            "UnitFileState": "masked-runtime",
            "ExecMainStartTimestampMonotonic": "0",
        },
    )
    b = SimpleNamespace(trusted=lambda p: None, system_state=lambda: after)
    result = guest.install({"role": "edge-app-02"}, {"backup": b})
    assert result["status"] == ("STOPPED" if failure else "PASS")
    assert events.index(
        ["systemctl", "mask", "--runtime", "keepalived.service"]
    ) < events.index(["INSTALL"])
    assert masked and not any(
        "unmask" in event or "start" in event or "restart" in event for event in events
    )
    assert (tmp_path / "installed.json").exists() is (not failure)


@pytest.mark.parametrize("field", ["boot_id", "containers"])
def test_protected_state_change_stops(field):
    state = {
        "boot_id": "same",
        "containers": ["same"],
        "units": {"docker.service": "active"},
    }
    with pytest.raises(AssertionError):
        guest.protected_unchanged(state, {**state, field: "changed"})


def test_atomic_existing_temporary_not_overwritten(tmp_path):
    target = tmp_path / "config"
    target.write_bytes(b"original")
    target.with_name("config.w3-new").write_bytes(b"unrelated")
    with pytest.raises(FileExistsError):
        guest.atomic(target, b"changed", 0o644)
    assert target.read_bytes() == b"original"


def test_receive_rejects_foreign_role(tmp_path, monkeypatch):
    monkeypatch.setattr(guest, "STAGE", tmp_path)
    monkeypatch.setattr(guest, "baseline", lambda m: ({}, {}))
    (tmp_path / "preflight.json").write_text(json.dumps({"role": "edge-app-01"}))
    run = Mock()
    monkeypatch.setattr(guest, "run", run)
    with pytest.raises(AssertionError):
        guest.receive(
            {"role": "edge-app-02", "packages": {}},
            {"backup": SimpleNamespace(trusted=lambda p: None)},
        )
    run.assert_not_called()
