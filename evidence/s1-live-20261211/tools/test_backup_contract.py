"""Real Linux ownership checks in an isolated tmpfs, without remote access."""

import os
from pathlib import Path

import pytest
from test_s1_guards import guest


@pytest.mark.parametrize(
    "name",
    ["/etc/campus-meals/p4/runtime-db", "/etc/campus-meals/benchmark/db-password"],
)
def test_existing_container_secret_owner_is_narrowly_allowed(name):
    target = Path(name)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    target.write_text("synthetic-test-only")
    target.chmod(0o400)
    os.chown(target, 65534, 65534)
    guest.trusted_backup_source(target)
    target.chmod(0o600)
    with pytest.raises(AssertionError):
        guest.trusted_backup_source(target)
    target.chmod(0o400)
    os.chown(target, 0, 0)
    with pytest.raises(AssertionError):
        guest.trusted_backup_source(target)
    target.unlink()
    target.symlink_to("/etc/passwd")
    with pytest.raises(AssertionError):
        guest.trusted_backup_source(target)
    target.unlink()
