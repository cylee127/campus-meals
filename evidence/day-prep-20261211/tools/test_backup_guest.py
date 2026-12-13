"""Linux-only checks use fake files inside the disposable container's /run."""

import os
import shutil
import tempfile
from pathlib import Path

import pytest
from backup_guest import copy_restore, tree


@pytest.fixture
def space():
    root = Path(tempfile.mkdtemp(prefix="vip-backup-test-", dir="/run"))
    try:
        yield root
    finally:
        shutil.rmtree(root)


def fixture_source(space):
    source = space / "source"
    source.mkdir(mode=0o700)
    file = source / "fake-key"
    file.write_text("synthetic fixture only")
    file.chmod(0o600)
    return source


def test_copy_restore_preserves_source_and_absence(space):
    source = fixture_source(space)
    before = tree(source)
    destination = space / "backup"
    result = copy_restore((source, space / "absent"), destination)
    assert result[str(source)] == before == tree(source)
    assert result[str(space / "absent")] == {"exists": False}
    assert (
        tree(destination / "saved/0") == tree(destination / "restore-check/0") == before
    )
    assert destination.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize(
    "kind", ["symlink", "writable", "wrong-owner", "fifo", "large"]
)
def test_untrusted_source_refused_before_destination(space, kind):
    source = fixture_source(space)
    file = source / "fake-key"
    if kind == "symlink":
        (source / "link").symlink_to(file)
    elif kind == "writable":
        file.chmod(0o666)
    elif kind == "wrong-owner":
        os.chown(file, 1000, 1000)
    elif kind == "fifo":
        os.mkfifo(source / "pipe")
    else:
        file.write_bytes(b"x" * 2_000_001)
    with pytest.raises(ValueError):
        copy_restore((source,), space / "backup")
    assert not (space / "backup").exists()


@pytest.mark.parametrize(
    "kind", ["exists", "symlink", "inside-source", "source-inside", "writable-parent"]
)
def test_unsafe_destination_refused(space, kind):
    source = fixture_source(space)
    destination = space / "backup"
    if kind == "exists":
        destination.mkdir()
    elif kind == "symlink":
        destination.symlink_to(source)
    elif kind == "inside-source":
        destination = source / "backup"
    elif kind == "source-inside":
        destination = source
    else:
        space.chmod(0o777)
    with pytest.raises(ValueError):
        copy_restore((source,), destination)


def test_source_changed_during_copy_rejected(space, monkeypatch):
    import backup_guest

    source = fixture_source(space)
    original = backup_guest.run

    def changed(args):
        output = original(args)
        (source / "fake-key").write_text("changed during copy")
        return output

    monkeypatch.setattr(backup_guest, "run", changed)
    with pytest.raises(ValueError):
        copy_restore((source,), space / "backup")
