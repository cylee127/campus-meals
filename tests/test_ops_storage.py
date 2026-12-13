"""Ops storage guards reject redirection/collisions without changing real resources."""

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from deploy.p6 import storage


@pytest.mark.parametrize("free,total", [(4, 20), (6, 40), (20, 20)])
def test_capacity_accepts_both_boundaries(free, total):
    storage.capacity(free * 1024**3, total * 1024**3)


@pytest.mark.parametrize("free,total", [(3, 10), (6, 100), (21, 20), (0, 0), (-1, 20)])
def test_capacity_rejects_absolute_or_relative_exhaustion(free, total):
    with pytest.raises(ValueError, match="4 GiB and 15%"):
        storage.capacity(free * 1024**3, total * 1024**3)


def volume_observation(name, root):
    return {
        "Name": name,
        "Driver": "local",
        "Scope": "local",
        "Options": None,
        "Labels": {
            "com.docker.compose.project": storage.PROJECT,
            "com.docker.compose.volume": storage.VOLUMES[name][0],
        },
        "Mountpoint": str(root / "volumes" / name / "_data"),
    }


@pytest.mark.parametrize("name", storage.VOLUMES)
def test_volume_ownership_and_path_are_exact(name, tmp_path):
    observation = volume_observation(name, tmp_path)
    original = copy.deepcopy(observation)
    assert storage.validate_volume(observation, name, tmp_path) == Path(
        observation["Mountpoint"]
    )
    assert observation == original


@pytest.mark.parametrize(
    "key,value",
    [
        ("Name", "unrelated-prometheus"),
        ("Driver", "nfs"),
        ("Scope", "global"),
        ("Options", {"type": "none", "device": "/unrelated", "o": "bind"}),
        ("Mountpoint", "/unrelated"),
        ("Labels", {"com.docker.compose.project": "other-project"}),
        ("Labels", {}),
        ("Labels", "invalid"),
    ],
)
def test_volume_collision_or_redirect_is_rejected(tmp_path, key, value):
    name = next(iter(storage.VOLUMES))
    observation = volume_observation(name, tmp_path)
    observation[key] = value
    with pytest.raises(ValueError, match="identity"):
        storage.validate_volume(observation, name, tmp_path)


def test_symlink_path_is_rejected_before_following(monkeypatch, tmp_path):
    path = tmp_path / "redirect"
    real = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda p: p == path or real(p))
    with pytest.raises(ValueError, match="symlinks"):
        storage.plain_path(path / "backups")


def test_root_check_rejects_separate_mount(monkeypatch, tmp_path):
    monkeypatch.setattr(
        storage,
        "command",
        lambda args: json.dumps({"filesystems": [{"target": str(tmp_path)}]}),
    )
    with pytest.raises(ValueError, match="root filesystem"):
        storage.root_backed(tmp_path)


def test_root_mode_needs_no_docker_and_checks_all_archive_paths(monkeypatch, tmp_path):
    data = tmp_path / "not-created"
    monkeypatch.setattr(storage, "DATA", data)
    monkeypatch.setattr(storage.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(storage.socket, "gethostname", lambda: storage.HOSTNAME)
    monkeypatch.setattr(storage.os, "ST_RDONLY", 1, raising=False)
    monkeypatch.setattr(
        storage.os,
        "statvfs",
        lambda _: SimpleNamespace(
            f_bavail=8 * 1024**3, f_frsize=1, f_blocks=20 * 1024**3, f_flag=0
        ),
        raising=False,
    )
    checked = []
    monkeypatch.setattr(storage, "root_backed", lambda p: checked.append(p))
    monkeypatch.setattr(
        storage, "command", lambda _: pytest.fail("Docker not permitted")
    )
    storage.root_storage()
    assert data / "backups/work" in checked
    assert data / "backups/benchmark" in checked
    assert data / "ingress" in checked
    assert not data.exists()


@pytest.mark.parametrize("uid,host", [(1000, storage.HOSTNAME), (0, "unrelated-ops")])
def test_wrong_user_or_host_is_rejected_before_paths(monkeypatch, uid, host):
    monkeypatch.setattr(storage.os, "geteuid", lambda: uid, raising=False)
    monkeypatch.setattr(storage.socket, "gethostname", lambda: host)
    monkeypatch.setattr(
        storage, "root_backed", lambda _: pytest.fail("unexpected path check")
    )
    with pytest.raises(ValueError):
        storage.root_storage()


def test_initialize_refuses_existing_foreign_volume_before_any_creation(
    monkeypatch, tmp_path
):
    name = next(iter(storage.VOLUMES))
    monkeypatch.setattr(storage, "root_storage", lambda: None)
    monkeypatch.setattr(storage, "docker_root_path", lambda: tmp_path)
    commands = []

    def command(args):
        commands.append(args)
        assert args == ["docker", "volume", "ls", "--format", "{{.Name}}"]
        return name

    def reject(*args, **kwargs):
        raise ValueError("foreign collision")

    monkeypatch.setattr(storage, "command", command)
    monkeypatch.setattr(storage, "inspect_volume", reject)
    with pytest.raises(ValueError, match="foreign collision"):
        storage.initialize_storage()
    assert len(commands) == 1


def test_initialize_preserves_existing_volume_contents_and_never_reowns(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(storage, "DATA", tmp_path / "archives")
    monkeypatch.setattr(storage, "root_storage", lambda: None)
    monkeypatch.setattr(storage, "docker_root_path", lambda: tmp_path)
    monkeypatch.setattr(storage, "ready_storage", lambda: None)
    monkeypatch.setattr(storage, "volume_permissions", lambda path, name: True)
    contents = {}
    for name in storage.VOLUMES:
        path = tmp_path / name
        path.mkdir()
        (path / "retained").write_bytes(b"business-independent-monitoring-data")
        contents[name] = path

    def command(args):
        assert args == ["docker", "volume", "ls", "--format", "{{.Name}}"]
        return "\n".join(storage.VOLUMES)

    monkeypatch.setattr(storage, "command", command)
    monkeypatch.setattr(
        storage, "inspect_volume", lambda name, root, *, permissions: contents[name]
    )
    monkeypatch.setattr(
        storage.os,
        "chown",
        lambda *args: pytest.fail("existing owner changed"),
        raising=False,
    )
    storage.initialize_storage()
    assert all(
        (path / "retained").read_bytes() == b"business-independent-monitoring-data"
        for path in contents.values()
    )


def test_nonempty_legacy_data_is_not_silently_abandoned(monkeypatch, tmp_path):
    data = tmp_path / "archives"
    old = data / "prometheus"
    old.mkdir(parents=True)
    (old / "old-samples").write_bytes(b"retained")
    monkeypatch.setattr(storage, "DATA", data)
    monkeypatch.setattr(storage.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(storage.socket, "gethostname", lambda: storage.HOSTNAME)
    monkeypatch.setattr(storage, "root_backed", lambda p: p)
    real_stat = Path.stat

    def permissions(path, *args, **kwargs):
        if path == data:
            return SimpleNamespace(st_uid=0, st_mode=0o40700)
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", permissions)
    with pytest.raises(ValueError, match="separately reviewed migration"):
        storage.root_storage()
    assert (old / "old-samples").read_bytes() == b"retained"


def test_docker_calls_cannot_use_an_inherited_remote_endpoint(monkeypatch):
    keys = (
        "DOCKER_CONTEXT",
        "DOCKER_HOST",
        "DOCKER_TLS",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
    )
    for key in keys:
        monkeypatch.setenv(key, "unrelated-endpoint")
    seen = []

    def run(args, **kwargs):
        seen.append((args, kwargs))
        return SimpleNamespace(stdout="checked\n")

    monkeypatch.setattr(storage.subprocess, "run", run)
    original = ["docker", "volume", "ls"]
    assert storage.command(original) == "checked"
    args, options = seen[0]
    assert args == ["docker", "--host=unix:///var/run/docker.sock", "volume", "ls"]
    assert all(key not in options["env"] for key in keys)
    assert original == ["docker", "volume", "ls"]


def test_readonly_root_rejected_even_with_enough_space(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, "DATA", tmp_path / "not-created")
    monkeypatch.setattr(storage.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(storage.os, "ST_RDONLY", 1, raising=False)
    monkeypatch.setattr(storage.socket, "gethostname", lambda: storage.HOSTNAME)
    monkeypatch.setattr(storage, "root_backed", lambda p: p)
    monkeypatch.setattr(
        storage.os,
        "statvfs",
        lambda _: SimpleNamespace(
            f_bavail=8 * 1024**3, f_frsize=1, f_blocks=20 * 1024**3, f_flag=1
        ),
        raising=False,
    )
    with pytest.raises(ValueError, match="read-only"):
        storage.root_storage()


def test_interrupted_empty_unused_volume_can_finish_initialization(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(storage, "DATA", tmp_path / "archives")
    monkeypatch.setattr(storage, "root_storage", lambda: None)
    monkeypatch.setattr(storage, "docker_root_path", lambda: tmp_path)
    monkeypatch.setattr(storage, "ready_storage", lambda: None)
    monkeypatch.setattr(storage, "volume_permissions", lambda path, name: False)
    paths = {}
    for name in storage.VOLUMES:
        paths[name] = tmp_path / name
        paths[name].mkdir()
    monkeypatch.setattr(
        storage, "inspect_volume", lambda name, root, *, permissions: paths[name]
    )
    owned = []
    monkeypatch.setattr(
        storage.os, "chown", lambda *args: owned.append(args), raising=False
    )

    def command(args):
        if args[:3] == ["docker", "volume", "ls"]:
            return "\n".join(storage.VOLUMES)
        assert args[:3] == ["docker", "ps", "--all"]
        return ""

    monkeypatch.setattr(storage, "command", command)
    storage.initialize_storage()
    assert owned == [
        (paths[name], uid, gid) for name, (_, uid, gid) in storage.VOLUMES.items()
    ]


def test_interrupted_but_attached_volume_is_never_reowned(monkeypatch, tmp_path):
    name = next(iter(storage.VOLUMES))
    path = tmp_path / name
    path.mkdir()
    monkeypatch.setattr(storage, "root_storage", lambda: None)
    monkeypatch.setattr(storage, "docker_root_path", lambda: tmp_path)
    monkeypatch.setattr(storage, "inspect_volume", lambda *args, **kwargs: path)
    monkeypatch.setattr(storage, "volume_permissions", lambda path, name: False)
    monkeypatch.setattr(
        storage.os,
        "chown",
        lambda *args: pytest.fail("attached volume was changed"),
        raising=False,
    )
    monkeypatch.setattr(
        storage,
        "command",
        lambda args: name if args[1] == "volume" else "existing-container",
    )
    with pytest.raises(ValueError, match="unused, empty"):
        storage.initialize_storage()
