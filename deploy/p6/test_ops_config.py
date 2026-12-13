"""Exercise configuration transactions without Docker, systemd, SSH or host paths."""

import json
import re
import time
from pathlib import Path
from typing import Any

import pytest

from deploy.p6 import ops_config
from deploy.p6.dashboard_contract import load_dashboard


@pytest.fixture
def source(tmp_path: Path) -> Path:
    result = tmp_path / "source"
    result.mkdir()
    repo_files = Path(__file__).parent
    for original in ops_config.FILES:
        content = (
            (repo_files / original).read_bytes()
            if original != "prometheus.yml"
            else b'global: {scrape_interval: 10s}\nrule_files: ["/etc/prometheus/alerts.yml"]\n'
        )
        (result / original).write_bytes(content)
    (result / "admin-password").write_text("fixture-secret-never-export")
    return result


def test_prepare_only_public_files(source: Path, tmp_path: Path) -> None:
    candidate = tmp_path / "candidate"
    ops_config.prepare(source, candidate)
    files = {
        path.relative_to(candidate).as_posix()
        for path in candidate.rglob("*")
        if path.is_file()
    }
    assert files == set(ops_config.FILES.values())
    assert not (candidate / "admin-password").exists()


def test_invalid_dashboard_rejected_before_candidate(
    source: Path, tmp_path: Path
) -> None:
    (source / "dashboard.json").write_text('{"uid":"unreviewed","panels":[]}')
    candidate = tmp_path / "candidate"
    with pytest.raises(ValueError, match="provisioned dashboard"):
        ops_config.prepare(source, candidate)
    assert not candidate.exists()


def test_activation_and_restore_preserve_secret_data_and_old_layout(
    source: Path, tmp_path: Path
) -> None:
    active, candidate, backup = (
        tmp_path / name for name in ("active", "candidate", "backup")
    )
    active.mkdir()
    originals = {
        "compose.yml": b"previous-compose",
        "admin-password": b"fixture-password",
        "prometheus.yml": b"previous-flat-config",
        "unrelated-data": b"retained-data",
    }
    for name, content in originals.items():
        (active / name).write_bytes(content)
    ops_config.prepare(source, candidate)
    ops_config.activate(candidate, active, backup)
    assert (active / "compose.yml").read_bytes() == (
        source / "compose.yml"
    ).read_bytes()
    assert (active / ops_config.FILES["alerts.yml"]).is_file()
    assert not (backup / "admin-password").exists()
    assert not (backup / "unrelated-data").exists()
    ops_config.restore(backup, active)
    assert {
        path.name: path.read_bytes() for path in active.iterdir() if path.is_file()
    } == originals
    assert not (active / ops_config.FILES["alerts.yml"]).exists()


def test_mid_install_failure_restores_every_original(
    source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    active, candidate, backup = (
        tmp_path / name for name in ("active", "candidate", "backup")
    )
    ops_config.prepare(source, active)
    ops_config.prepare(source, candidate)
    originals = {
        relative: (active / relative).read_bytes()
        for relative in ops_config.FILES.values()
    }
    (candidate / "compose.yml").write_text("new-compose")
    calls = 0
    real_replace = ops_config.replace

    def fail_once(path: Path, content: bytes, mode: int) -> None:
        nonlocal calls
        calls += 1
        if calls == 3:
            raise OSError("injected candidate write failure")
        real_replace(path, content, mode)

    monkeypatch.setattr(ops_config, "replace", fail_once)
    with pytest.raises(OSError, match="injected"):
        ops_config.activate(candidate, active, backup)
    assert {
        relative: (active / relative).read_bytes() for relative in originals
    } == originals
    assert not list(active.rglob(".campus-config-*"))


def test_restore_rejects_outside_manifest_path(tmp_path: Path) -> None:
    backup = tmp_path / "backup"
    backup.mkdir()
    (backup / "manifest.json").write_text(json.dumps({"../outside": None}))
    with pytest.raises(ValueError, match="Unrecognized"):
        ops_config.restore(backup, tmp_path / "active")


def test_verify_reloaded_rules_and_dashboard_without_printing_password(
    source: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    active = tmp_path / "active"
    ops_config.prepare(source, active)
    (active / "admin-password").write_text("fixture-password")
    expected = load_dashboard(source / "dashboard.json")
    names = re.findall(
        r"^\s+- (?:record|alert):\s+(\S+)",
        (source / "alerts.yml").read_text(),
        re.MULTILINE,
    )
    calls: list[str] = []

    def fake_api(url: str, password: str = "", *, method: str = "GET") -> Any:
        calls.append(url)
        if "runtimeinfo" in url:
            return {"data": {"reloadConfigSuccess": True, "lastConfigTime": "after"}}
        if url.endswith("/rules"):
            return {"data": {"groups": [{"rules": [{"name": name} for name in names]}]}}
        assert password == "fixture-password"
        if "provisioning" in url:
            assert method == "POST"
            return {"message": "reloaded"}
        return {"dashboard": expected}

    monkeypatch.setattr(ops_config, "api", fake_api)
    ops_config.verify(active, reload_grafana=True, previous_reload="before")
    assert sum("provisioning" in url for url in calls) == 2
    assert "fixture-password" not in capsys.readouterr().out


def test_reload_requires_new_success_timestamp(
    source: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    active = tmp_path / "active"
    ops_config.prepare(source, active)
    (active / "admin-password").write_text("fixture-password")
    clock = iter([0.0, 1.0, 46.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(time, "sleep", lambda _: None)
    names = re.findall(
        r"^\s+- (?:record|alert):\s+(\S+)",
        (source / "alerts.yml").read_text(),
        re.MULTILINE,
    )

    def fake_api(url: str, password: str = "", *, method: str = "GET") -> Any:
        if "runtimeinfo" in url:
            return {
                "data": {"reloadConfigSuccess": True, "lastConfigTime": "unchanged"}
            }
        return {"data": {"groups": [{"rules": [{"name": name} for name in names]}]}}

    monkeypatch.setattr(ops_config, "api", fake_api)
    with pytest.raises(RuntimeError, match="verification timed out"):
        ops_config.verify(active, reload_grafana=False, previous_reload="unchanged")
