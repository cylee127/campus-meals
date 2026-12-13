"""Build a public, immutable maintenance packet locally. Never deploy it."""

import argparse
import hashlib
import io
import json
import stat
import tarfile
from pathlib import Path
from typing import Any

from deploy.maintenance.helper_entry import SOURCES
from deploy.remote.bundle import safe_path


def build(root: Path, destination: Path) -> dict[str, Any]:
    root = root.resolve(strict=True)
    destination = safe_path(destination, root)
    if destination.exists() or not destination.is_relative_to(root / ".local"):
        raise ValueError("Use a new project-private maintenance packet directory.")
    files = {}
    for name in sorted(SOURCES):
        source = safe_path(root / name, root)
        meta = source.stat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            raise ValueError("Use regular, unlinked public maintenance sources.")
        files[name] = source.read_bytes()
    manifest = {
        "format": 1,
        "files": {n: hashlib.sha256(v).hexdigest() for n, v in files.items()},
    }
    encoded = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    manifest_sha = hashlib.sha256(encoded).hexdigest()
    destination.mkdir(parents=True, exist_ok=False)
    archive = destination / "campus-meals-maintenance-tools.tar.gz"
    with tarfile.open(archive, "x:gz") as output:
        for name, data in sorted({**files, "tool-manifest.json": encoded}.items()):
            member = tarfile.TarInfo(name)
            member.mode = 0o444
            member.uid = member.gid = member.mtime = 0
            member.size = len(data)
            output.addfile(member, io.BytesIO(data))
    if any((root / name).read_bytes() != data for name, data in files.items()):
        raise ValueError("Maintenance source changed during packaging.")
    (destination / "tool-manifest.json").write_bytes(encoded)
    result = {
        "status": "LOCAL_PACKET_ONLY",
        "source_files": len(files),
        "tool_manifest_sha256": manifest_sha,
        "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "archive_bytes": archive.stat().st_size,
        "required_installation_path": "/opt/campus-meals/helper-tools/" + manifest_sha,
        "ssh_calls": 0,
        "installed": False,
    }
    (destination / "preparation.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(json.dumps(build(Path(__file__).resolve().parents[2], args.output), indent=2))


if __name__ == "__main__":
    main()
