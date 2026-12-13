import hashlib
import json
import tarfile
from pathlib import Path

import pytest

from deploy.remote.bundle import DIRECTORIES, REQUIRED, build


@pytest.fixture
def source(tmp_path):
    for directory in DIRECTORIES:
        (tmp_path / directory).mkdir(parents=True, exist_ok=True)
    for name in REQUIRED:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("# reviewed public source\n")
    return tmp_path


def test_bundle_contains_exact_public_helpers_and_verifiable_manifest(source):
    folder = source / "deploy/remote"
    for name in (
        ".env",
        "private.key",
        "production.tfvars",
        "state.tfstate",
        "database.cms",
    ):
        (folder / name).write_text("not-for-distribution")
    result = build(source, source / ".local/first")
    assert result["installed"] is False and result["ssh_calls"] == 0
    manifest = json.loads((source / ".local/first/bundle-manifest.json").read_text())
    assert set(manifest["files"]) == REQUIRED
    with tarfile.open(
        source / ".local/first/campus-meals-remote-helpers.tar.gz"
    ) as archive:
        assert set(archive.getnames()) == REQUIRED | {"bundle-manifest.json"}
        for name, digest in manifest["files"].items():
            assert (
                hashlib.sha256(archive.extractfile(name).read()).hexdigest() == digest
            )


def test_bundle_preserves_existing_output_and_rejects_outside_path(source):
    build(source, source / ".local/first")
    with pytest.raises(ValueError, match="new project"):
        build(source, source / ".local/first")
    with pytest.raises(ValueError, match="remain"):
        build(source, source.parent / "outside")
    with pytest.raises(ValueError, match="new project"):
        build(source, source / "public-output")


def test_missing_guest_handler_cannot_be_packaged(source):
    (source / next(iter(REQUIRED))).unlink()
    with pytest.raises(ValueError, match="Complete both"):
        build(source, source / ".local/first")
    assert not (source / ".local").exists()


def test_linked_input_is_rejected(source):
    target = source / "deploy/remote/outside.py"
    try:
        target.symlink_to(Path(__file__))
    except OSError:
        pytest.skip("This Windows account cannot create links")
    with pytest.raises(ValueError, match="links"):
        build(source, source / ".local/first")


def test_nested_private_tree_is_never_read_into_bundle(source):
    path = source / "deploy/remote/.local/private.sh"
    path.parent.mkdir()
    path.write_text("not-for-distribution")
    build(source, source / ".local/first")
    manifest = json.loads((source / ".local/first/bundle-manifest.json").read_text())
    assert not any(".local" in name for name in manifest["files"])


@pytest.mark.parametrize("name", ["secrets.yaml", "private.yml", "database.sql"])
def test_unreviewed_sensitive_source_rejects_bundle(source, name):
    (source / "deploy/remote" / name).write_text("not-for-distribution")
    with pytest.raises(ValueError):
        build(source, source / ".local/first")
