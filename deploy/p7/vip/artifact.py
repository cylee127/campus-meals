"""Build a deterministic, non-executable local VIP staging artifact."""

import io
import tarfile
from pathlib import Path
from typing import Any

from deploy.p7.vip import stage


def build(root: Path) -> tuple[bytes, dict[str, Any]]:
    names = sorted(
        p.relative_to(root).as_posix() for p in (root / "deploy").rglob("*.py")
    )
    names.append("deploy/p7/vip/keepalived.conf.in")
    files = {}
    for name in sorted(names):
        path = root / name
        if not stage.filename(name) or any(
            p.is_symlink() or p.is_junction() for p in (path, *path.parents)
        ):
            raise stage.Rejected(
                "Artifact sources must be regular local project files."
            )
        files[name] = path.read_bytes()
    bundle = stage.digest({n: d.hex() for n, d in files.items()})
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o600, 0
            tar.addfile(info, io.BytesIO(data))
    archive = buffer.getvalue()
    fingerprint = stage.sha(archive)
    stage.unpack(archive, fingerprint, bundle)
    return archive, {
        "format": 1,
        "bundle_sha256": bundle,
        "archive_sha256": fingerprint,
        "bootstrap_sha256": stage.sha(files["deploy/p7/vip/stage.py"]),
        "files": {n: stage.sha(d) for n, d in files.items()},
        "bytes": len(archive),
        "execution_authorized": False,
    }
