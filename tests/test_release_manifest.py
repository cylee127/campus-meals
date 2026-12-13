import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from deploy.p4.release_manifest import (
    source_manifest,
    source_version,
    validate_image_id,
    validate_release_manifest,
    validate_source_manifest,
    verify_source_manifest,
)


@pytest.fixture
def source_tree(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app/__init__.py").write_text("VERSION = 1\n", encoding="utf-8")
    (tmp_path / "app/schema.sql").write_text("SELECT 1;\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.13\nCOPY app/ /app/\n", encoding="utf-8"
    )
    (tmp_path / "requirements.txt").write_text("Flask==3.1.2\n", encoding="utf-8")
    (tmp_path / ".dockerignore").write_text(
        "**/__pycache__/\n**/*.pyc\n", encoding="utf-8"
    )
    return tmp_path


def release(source_tree: Path) -> dict[str, Any]:
    source = source_manifest(source_tree)
    return {
        "format": 1,
        "version": source["version"],
        "source_sha256": source["source_sha256"],
        "image_id": "sha256:" + "a" * 64,
        "repo_digests": ["example.test:5000/course/app@sha256:" + "b" * 64],
        "schema_sha256": hashlib.sha256(
            (source_tree / "app/schema.sql").read_bytes()
        ).hexdigest(),
        "settings_sha256": {"deploy/p4/edge.yaml": "c" * 64},
    }


def test_new_untracked_app_files_change_release_identity(source_tree: Path) -> None:
    before = source_manifest(source_tree)
    # This directory intentionally has no Git repository or index.
    (source_tree / "app/new_runtime_module.py").write_text(
        "VALUE = 7\n", encoding="utf-8"
    )
    after = source_manifest(source_tree)
    assert after["source_sha256"] != before["source_sha256"]
    assert after["version"] != before["version"]
    assert "app/new_runtime_module.py" in {row["path"] for row in after["files"]}
    with pytest.raises(ValueError, match="changed"):
        verify_source_manifest(source_tree, before)


def test_manifest_is_deterministic_and_records_content_hashes(
    source_tree: Path,
) -> None:
    first = source_manifest(source_tree)
    assert first == source_manifest(source_tree)
    assert source_version(source_tree) == first["version"]
    assert validate_source_manifest(first) == first
    verify_source_manifest(source_tree, first)
    for row in first["files"]:
        payload = (source_tree / row["path"]).read_bytes()
        assert row["sha256"] == hashlib.sha256(payload).hexdigest()
        assert row["size"] == len(payload)
        assert set(row) == {"path", "size", "sha256"}


def test_empty_runtime_directory_has_no_valid_release(source_tree: Path) -> None:
    for path in (source_tree / "app").iterdir():
        path.unlink()
    with pytest.raises(ValueError, match="complete"):
        source_manifest(source_tree)


def test_bytecode_and_files_outside_runtime_context_do_not_change_version(
    source_tree: Path,
) -> None:
    before = source_version(source_tree)
    (source_tree / "app/__pycache__").mkdir()
    (source_tree / "app/__pycache__/module.pyc").write_bytes(b"bytecode")
    (source_tree / "app/module.pyc").write_bytes(b"other-bytecode")
    (source_tree / ".local").mkdir()
    (source_tree / ".local/runtime-db").write_text(
        "private-fixture-value", encoding="utf-8"
    )
    (source_tree / "notes.md").write_text("not a runtime build input", encoding="utf-8")
    result = source_manifest(source_tree)
    assert result["version"] == before
    assert "private-fixture-value" not in json.dumps(result)


@pytest.mark.parametrize(
    "name", ["Dockerfile", "requirements.txt", ".dockerignore", "app/schema.sql"]
)
def test_build_definition_and_schema_changes_are_bound_to_identity(
    source_tree: Path, name: str
) -> None:
    before = source_version(source_tree)
    with (source_tree / name).open("a", encoding="utf-8") as output:
        output.write("\nchanged input\n")
    assert source_version(source_tree) != before


def test_runtime_symlink_is_rejected_before_reading_target(
    source_tree: Path, tmp_path: Path
) -> None:
    outside = tmp_path.parent / f"outside-{tmp_path.name}.txt"
    outside.write_text("not part of this project", encoding="utf-8")
    link = source_tree / "app/linked.txt"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip(
            "Creating symlinks requires OS support; Linux checks cover this path."
        )
    with pytest.raises(ValueError, match="Links"):
        source_manifest(source_tree)


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside",
        "/absolute",
        "app/../outside",
        "app\\file.py",
        "app//file.py",
        "app/file\n.py",
        "C:/outside",
    ],
)
def test_invalid_source_paths_are_rejected(source_tree: Path, bad_path: str) -> None:
    manifest = source_manifest(source_tree)
    manifest["files"][0]["path"] = bad_path
    with pytest.raises(ValueError):
        validate_source_manifest(manifest)


def test_duplicate_and_tampered_source_records_are_rejected(source_tree: Path) -> None:
    manifest = source_manifest(source_tree)
    duplicate = copy.deepcopy(manifest)
    duplicate["files"].append(duplicate["files"][0])
    with pytest.raises(ValueError):
        validate_source_manifest(duplicate)
    manifest["files"][0]["sha256"] = "0" * 64
    with pytest.raises(ValueError, match="identity"):
        validate_source_manifest(manifest)


@pytest.mark.parametrize(
    "image",
    [
        "campus-meals-app:latest",
        "sha256:1234",
        "sha256:" + "A" * 64,
        "sha256:" + "0" * 64 + "\n",
        None,
        42,
    ],
)
def test_mutable_or_malformed_image_identifiers_are_rejected(image: Any) -> None:
    with pytest.raises(ValueError):
        validate_image_id(image)


def test_release_manifest_accepts_immutable_image_and_config_hashes(
    source_tree: Path,
) -> None:
    manifest = release(source_tree)
    assert validate_release_manifest(manifest) == manifest
    manifest["repo_digests"] = []  # Locally built images may have no registry digest.
    assert validate_release_manifest(manifest)["image_id"] == "sha256:" + "a" * 64


@pytest.mark.parametrize(
    "field,value",
    [
        ("format", True),
        ("format", 2),
        ("version", "p4-0123456789abcdef"),
        ("source_sha256", "bad"),
        ("schema_sha256", "bad"),
        ("image_id", "app:latest"),
        ("repo_digests", ["app:latest"]),
        ("repo_digests", "not a list"),
        ("settings_sha256", {}),
        ("settings_sha256", {"../outside": "f" * 64}),
        ("settings_sha256", {"edge.yaml": "bad"}),
    ],
)
def test_malformed_release_metadata_is_rejected(
    source_tree: Path, field: str, value: Any
) -> None:
    manifest = release(source_tree)
    manifest[field] = value
    with pytest.raises(ValueError):
        validate_release_manifest(manifest)


def test_manifest_does_not_accept_embedded_secret_or_commands(
    source_tree: Path,
) -> None:
    manifest = release(source_tree)
    manifest["DB_PASSWORD"] = "forbidden"
    with pytest.raises(ValueError, match="fields"):
        validate_release_manifest(manifest)


def test_cli_source_version_works_without_a_git_checkout(source_tree: Path) -> None:
    script = Path(__file__).resolve().parents[1] / "deploy/p4/release_manifest.py"
    result = subprocess.run(
        [sys.executable, str(script), "source-version", "--root", str(source_tree)],
        text=True,
        capture_output=True,
        timeout=5,
        check=True,
    )
    assert result.stdout.strip() == source_version(source_tree)


@pytest.mark.parametrize(
    "version",
    ["p4-1234", "p4-0123456789abcdef\nEXTRA=yes", "latest", "p4-0123456789ABCDEf"],
)
def test_invalid_prepare_version_is_rejected_before_reading_or_writing_inventory(
    tmp_path: Path, version: str
) -> None:
    script = Path(__file__).resolve().parents[1] / "deploy/p4/prepare.py"
    result = subprocess.run(
        [sys.executable, str(script), version],
        input="not even valid JSON",
        cwd=tmp_path,
        text=True,
        capture_output=True,
        timeout=5,
    )
    assert result.returncode != 0
    assert "validated p4 release version" in result.stderr
    assert not (tmp_path / ".local").exists()
