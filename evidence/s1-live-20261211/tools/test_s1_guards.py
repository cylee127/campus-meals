"""Local regression for S1 target/deadline/filesystem and no-fault-before-guard."""

import datetime as dt
import hashlib
import importlib.util
import json
import os
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

spec = importlib.util.spec_from_file_location(
    "s1_guest", Path(__file__).with_name("guest.py")
)
assert spec and spec.loader
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)


def request():
    return {
        "scope": "user-approved-w3-s1-step4",
        "role": "edge-app-01",
        "base_run": "s1-20261211-test",
        "expires_epoch": time.time() + 600,
        "service_date": "2026-12-11",
    }


@pytest.mark.parametrize(
    "change",
    [
        {"role": "other-vm"},
        {"scope": "unapproved"},
        {"expires_epoch": 0},
        {"service_date": "2026-12-10"},
        {"base_run": "../escape"},
        {"base_run": "s1-20261212-test"},
    ],
)
def test_request_rejects_wrong_scope_or_expiry(change):
    with pytest.raises(AssertionError):
        guest.validate_request(request() | change)


def test_current_scope_is_valid():
    assert (
        dt.datetime.now(dt.timezone(dt.timedelta(hours=9))).date().isoformat()
        == "2026-12-11"
    )
    guest.validate_request(request())


def test_pair_allows_only_intended_w3_properties():
    base = "virtual_router_id 51\n172.23.97.200/24 dev ens3\n"
    guest.check_config_pair(base + "track_script", base)
    for improved, basic in (
        (base, base),
        (base + "track_script unicast", base),
        (base.replace(".200", ".201") + "track_script", base),
        (base + "track_script", base + "track_script"),
    ):
        with pytest.raises(AssertionError):
            guest.check_config_pair(improved, basic)


def test_atomic_replaces_one_regular_file(tmp_path):
    os.chmod(tmp_path, 0o700)
    target = tmp_path / "config"
    target.write_bytes(b"old")
    guest.atomic(target, b"new", 0o644)
    assert target.read_bytes() == b"new" and target.stat().st_mode & 0o777 == 0o644


def test_atomic_rejects_symlink(tmp_path):
    target = tmp_path / "target"
    target.write_bytes(b"original")
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(AssertionError):
        guest.atomic(link, b"changed")
    assert target.read_bytes() == b"original"


@pytest.mark.parametrize(
    "changes,profile,vip",
    [
        ({"role": "db-primary"}, "benchmark", True),
        ({"role": "edge-app-02"}, "benchmark", True),
        ({"token": None}, "benchmark", True),
        ({"container": "campus-meals-primary"}, "benchmark", True),
        ({}, "work", True),
        ({}, "benchmark", False),
        ({"window_end_epoch": 0}, "benchmark", True),
        ({"address_observed_epoch": 0}, "benchmark", True),
        ({"fault_at_epoch": 0}, "benchmark", True),
        ({"fault_at_epoch": 9999999999}, "benchmark", True),
    ],
)
def test_fault_rejected_before_docker_stop(
    tmp_path, monkeypatch, changes, profile, vip
):
    real_path = Path
    monkeypatch.setattr(
        guest, "Path", lambda value: real_path(tmp_path, str(value).lstrip("/"))
    )
    monkeypatch.setattr(guest, "identity", lambda r: None)
    monkeypatch.setattr(guest, "trusted", lambda p: None)
    monkeypatch.setattr(
        guest,
        "adapter",
        lambda r: SimpleNamespace(snapshot=lambda: {"profile": profile}),
    )
    monkeypatch.setattr(guest, "vip_status", lambda: {"vip_present": vip})
    before = {
        "boot": hashlib.sha256(b"boot").hexdigest(),
        "containers": {"/campus-meals-ingress": {"image": "fixed"}},
    }
    base = tmp_path / "var/lib/campus-meals/s1/s1-20261211-test"
    base.mkdir(parents=True)
    (base / "before.json").write_text(json.dumps(before))
    boot = tmp_path / "proc/sys/kernel/random/boot_id"
    boot.parent.mkdir(parents=True)
    boot.write_bytes(b"boot")
    monkeypatch.setattr(
        guest,
        "containers",
        lambda role: {"/campus-meals-ingress": {"image": "fixed", "running": True}},
    )
    command = Mock(side_effect=AssertionError("No command should be reached"))
    monkeypatch.setattr(guest, "run", command)
    now = time.time()
    r = (
        request()
        | {
            "action": "fault",
            "token": "token",
            "window_start_epoch": now,
            "window_end_epoch": now + 300,
            "address_observed_epoch": now,
            "container": "campus-meals-ingress",
        }
        | changes
    )
    if r.get("token") is None:
        r.pop("token")
    with pytest.raises(AssertionError):
        guest.main(r)
    command.assert_not_called()
