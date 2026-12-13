"""Fingerprint the real runtime build inputs without depending on Git tracking."""

import argparse
import hashlib
import json
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any

HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
VERSION = re.compile(r"p4-[0-9a-f]{16}\Z")
REPO_DIGEST = re.compile(r"[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\Z")
RUNTIME_FILES = (".dockerignore", "Dockerfile", "requirements.txt")


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode()


def _safe_relative(value: Any) -> str:
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        raise ValueError("Expected a safe relative manifest path.")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or value != path.as_posix()
        or any(part in {".", "..", ""} for part in value.split("/"))
    ):
        raise ValueError("Expected a normalized relative manifest path.")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError("Control characters are forbidden in manifest paths.")
    return value


def _check_path(root: Path, path: Path) -> None:
    if path.is_symlink() or path.is_junction():
        raise ValueError("Links are not allowed in release build inputs.")
    try:
        path.resolve(strict=True).relative_to(root)
    except (ValueError, OSError) as error:
        raise ValueError(
            "A release input must stay inside the project root."
        ) from error


def _file_record(root: Path, path: Path) -> dict[str, Any]:
    _check_path(root, path)
    before = path.stat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("Release inputs must be regular files.")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    after = path.stat()
    if (before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise ValueError("A release input changed while being hashed.")
    return {
        "path": _safe_relative(path.relative_to(root).as_posix()),
        "sha256": digest,
        "size": after.st_size,
    }


def source_manifest(root: Path) -> dict[str, Any]:
    """Hash tracked and untracked files actually allowed into the runtime image.

    The release build must use this manifest before and after building. The
    current Dockerfile runtime copies requirements.txt and app/. Dockerfile and
    .dockerignore are also bound into the identity because they control the build.
    """
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("The project root must be a directory.")
    records = [_file_record(root, root / name) for name in RUNTIME_FILES]
    app = root / "app"
    _check_path(root, app)
    if not app.is_dir():
        raise ValueError("The runtime app directory is missing.")

    def walk(directory: Path) -> None:
        for path in sorted(directory.iterdir(), key=lambda entry: entry.name):
            _check_path(root, path)
            if path.is_dir():
                if path.name != "__pycache__":
                    walk(path)
            elif path.name.endswith(".pyc"):
                continue
            else:
                records.append(_file_record(root, path))

    walk(app)
    records.sort(key=lambda record: record["path"])
    source_hash = hashlib.sha256(_canonical(records)).hexdigest()
    return validate_source_manifest(
        {
            "format": 1,
            "files": records,
            "source_sha256": source_hash,
            "version": f"p4-{source_hash[:16]}",
        }
    )


def source_version(root: Path) -> str:
    return str(source_manifest(root)["version"])


def validate_source_manifest(value: Any) -> dict[str, Any]:
    if (
        not isinstance(value, dict)
        or set(value) != {"format", "files", "source_sha256", "version"}
        or type(value.get("format")) is not int
        or value["format"] != 1
    ):
        raise ValueError("Invalid source manifest structure.")
    records = value["files"]
    if not isinstance(records, list) or not records:
        raise ValueError("Source manifest files must be a nonempty list.")
    names: list[str] = []
    for row in records:
        if not isinstance(row, dict) or set(row) != {"path", "sha256", "size"}:
            raise ValueError("Invalid source file record.")
        name = _safe_relative(row["path"])
        if name not in RUNTIME_FILES and not name.startswith("app/"):
            raise ValueError("Unexpected runtime build input.")
        if "__pycache__" in PurePosixPath(name).parts or name.endswith(".pyc"):
            raise ValueError("Ignored bytecode cannot appear in a release manifest.")
        if not isinstance(row["sha256"], str) or not HEX_SHA256.fullmatch(
            row["sha256"]
        ):
            raise ValueError("Invalid source file digest.")
        if type(row["size"]) is not int or row["size"] < 0:
            raise ValueError("Invalid source file size.")
        names.append(name)
    if (
        names != sorted(set(names))
        or not set(RUNTIME_FILES) <= set(names)
        or not any(name.startswith("app/") for name in names)
    ):
        raise ValueError("Source records must be complete, sorted, and unique.")
    digest = hashlib.sha256(_canonical(records)).hexdigest()
    if value["source_sha256"] != digest or value["version"] != f"p4-{digest[:16]}":
        raise ValueError("Source manifest identity does not match its records.")
    return dict(value)


def verify_source_manifest(root: Path, value: Any) -> None:
    manifest = validate_source_manifest(value)
    if source_manifest(root) != manifest:
        raise ValueError("Runtime build inputs changed; prepare a new release.")


def validate_image_id(value: Any) -> str:
    if not isinstance(value, str) or not IMAGE_ID.fullmatch(value):
        raise ValueError("Use an immutable sha256 image ID, not a mutable tag.")
    return value


def validate_release_manifest(value: Any) -> dict[str, Any]:
    """Validate only metadata; secret contents and arbitrary commands are excluded."""
    expected = {
        "format",
        "version",
        "source_sha256",
        "image_id",
        "repo_digests",
        "schema_sha256",
    }
    if isinstance(value, dict) and value.get("format") == 2:
        expected.add("settings_refs")
    else:
        expected.add("settings_sha256")
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError("Invalid release manifest fields.")
    if type(value["format"]) is not int or value["format"] not in (1, 2):
        raise ValueError("Unsupported release manifest format.")
    for field in ("source_sha256", "schema_sha256"):
        if not isinstance(value[field], str) or not HEX_SHA256.fullmatch(value[field]):
            raise ValueError(f"Invalid {field} digest.")
    if value["version"] != f"p4-{value['source_sha256'][:16]}":
        raise ValueError("The release tag must match its source manifest identity.")
    validate_image_id(value["image_id"])
    digests = value["repo_digests"]
    if not isinstance(digests, list) or any(
        not isinstance(digest, str) or not REPO_DIGEST.fullmatch(digest)
        for digest in digests
    ):
        raise ValueError("Invalid registry image digests.")
    if len(digests) != len(set(digests)):
        raise ValueError("Registry digests must be unique.")
    if value["format"] == 2:
        refs = value["settings_refs"]
        if not isinstance(refs, dict) or set(refs) != {"edge-app-01", "edge-app-02"}:
            raise ValueError("Remote releases require both edge settings references.")
        if any(
            not isinstance(v, str) or not HEX_SHA256.fullmatch(v) for v in refs.values()
        ):
            raise ValueError("Invalid opaque settings reference.")
        if len(set(refs.values())) != 2:
            raise ValueError("Each edge needs its own settings reference.")
        return dict(value)
    settings = value["settings_sha256"]
    if not isinstance(settings, dict) or not settings:
        raise ValueError("The release must identify its configuration files.")
    for path, digest in settings.items():
        _safe_relative(path)
        if not isinstance(digest, str) or not HEX_SHA256.fullmatch(digest):
            raise ValueError("Invalid configuration file digest.")
    return dict(value)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation",
        choices=("version", "source-version", "source", "inspect", "verify"),
    )
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    try:
        if args.operation in {"version", "source-version"}:
            print(source_version(args.root))
        elif args.operation in {"source", "inspect"}:
            print(json.dumps(source_manifest(args.root), indent=2, ensure_ascii=False))
        else:
            if args.manifest is None:
                parser.error("verify requires --manifest")
            verify_source_manifest(
                args.root, json.loads(args.manifest.read_text(encoding="utf-8"))
            )
            print("source_manifest=PASS")
    except (OSError, ValueError) as error:
        parser.exit(2, f"Release manifest validation failed: {error}\n")


if __name__ == "__main__":
    main()
