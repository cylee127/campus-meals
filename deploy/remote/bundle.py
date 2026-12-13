"""Create a credential-free helper bundle locally; never install it remotely."""

import argparse
import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

DIRECTORIES = (
    "deploy/remote",
    "deploy/p4",
    "deploy/p5",
    "deploy/p7",
    "deploy/p8",
    "recovery",
)
SUFFIXES = {".py", ".sh", ".sql", ".yaml", ".yml", ".in"}
PRIVATE_PARTS = {
    ".local",
    ".git",
    ".state",
    ".terraform",
    ".venv",
    ".ssh",
    "secrets",
    "credentials",
    "__pycache__",
}
SQL_SOURCES = {
    "recovery/counts.sql",
    "recovery/fixture.sql",
    "recovery/verify-ledger.sql",
}
REQUIRED = {
    "deploy/remote/guest.py",
    "deploy/remote/core.py",
    "deploy/p4/release_guest.py",
    "deploy/p8/alignment_guest.py",
    "deploy/maintenance/helper_gate.py",
}
EXTRA_SOURCES = {"deploy/maintenance/helper_gate.py"}


def safe_path(path: Path, root: Path) -> Path:
    for item in (path, *path.parents):
        if item.is_symlink() or item.is_junction():
            raise ValueError("Bundle paths cannot traverse links.")
    resolved = path.resolve()
    if not resolved.is_relative_to(root):
        raise ValueError("Bundle paths must remain in the reviewed project.")
    return resolved


def build(root: Path, destination: Path) -> dict[str, Any]:
    root = root.resolve(strict=True)
    destination = safe_path(destination, root)
    if not destination.is_relative_to(root / ".local") or destination.exists():
        raise ValueError("Use a new project .local bundle directory.")
    files: dict[str, bytes] = {}
    for directory in DIRECTORIES:
        folder = safe_path(root / directory, root)
        if not folder.is_dir():
            raise ValueError("A required public helper directory is missing.")
        for path in sorted(folder.rglob("*")):
            relative = path.relative_to(root)
            if any(part.casefold() in PRIVATE_PARTS for part in relative.parts):
                continue
            safe_path(path, root)
            if path.is_file() and path.suffix in SUFFIXES:
                name = relative.as_posix()
                if path.stem.casefold() in {
                    "secret",
                    "secrets",
                    "credential",
                    "credentials",
                    "private",
                    "passwords",
                    "dump",
                }:
                    raise ValueError(
                        "Private-looking input cannot enter a helper bundle."
                    )
                if path.suffix == ".sql" and name not in SQL_SOURCES:
                    raise ValueError(
                        "Review any additional SQL source before bundling."
                    )
                files[name] = path.read_bytes()
    for name in sorted(EXTRA_SOURCES):
        path = safe_path(root / name, root)
        if not path.is_file():
            raise ValueError(
                "Complete both C and E guest implementations before bundling."
            )
        files[name] = path.read_bytes()
    if not REQUIRED <= files.keys():
        raise ValueError("Complete both C and E guest implementations before bundling.")
    manifest = {
        "format": 1,
        "files": {
            name: hashlib.sha256(data).hexdigest()
            for name, data in sorted(files.items())
        },
    }
    encoded = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    destination.mkdir(parents=True, exist_ok=False)
    archive = destination / "campus-meals-remote-helpers.tar.gz"
    with tarfile.open(archive, "x:gz") as stream:
        for name, data in sorted({**files, "bundle-manifest.json": encoded}.items()):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = 0o444
            entry.uid = entry.gid = 0
            entry.mtime = 0
            stream.addfile(entry, io.BytesIO(data))
    (destination / "bundle-manifest.json").write_bytes(encoded)
    for name, data in files.items():
        if (root / name).read_bytes() != data:
            raise ValueError("A source file changed while preparing the bundle.")
    receipt = {
        "format": 1,
        "files": len(files),
        "bundle_sha256": hashlib.sha256(encoded).hexdigest(),
        "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "installed": False,
        "ssh_calls": 0,
        "required_installation": "/opt/campus-meals/remote",
        "identity_location": "/etc/campus-meals/remote/identity.json",
    }
    (destination / "preparation.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
    )
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(json.dumps(build(Path(__file__).resolve().parents[2], args.output), indent=2))


if __name__ == "__main__":
    main()
