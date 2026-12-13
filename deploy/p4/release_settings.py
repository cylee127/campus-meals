"""Guest-only settings baselines; random references reveal no credential digest.

Creation is a separate, explicitly authorized installation/preparation action.
No read-only RPC implicitly creates or refreshes a baseline.
"""

import json
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Any

REFERENCE = re.compile(r"[a-f0-9]{64}")


def validate_reference(value: Any) -> str:
    if not isinstance(value, str) or not REFERENCE.fullmatch(value):
        raise ValueError("Use an existing opaque settings reference.")
    return value


def checked_path(root: Path, path: Path, *, file: bool = False) -> Path:
    if not path.is_relative_to(root):
        raise ValueError("Settings reference escaped its guest root.")
    for candidate in (path, *path.parents):
        if candidate.is_symlink() or candidate.is_junction():
            raise ValueError("Settings references cannot traverse links.")
        if candidate.exists() and candidate.is_relative_to(root):
            meta = candidate.stat()
            if os.name != "nt" and (meta.st_uid != 0 or meta.st_mode & 0o022):
                raise ValueError(
                    "Settings references require a root-owned private tree."
                )
    if file:
        meta = path.stat()
        if not stat.S_ISREG(meta.st_mode) or (
            os.name != "nt" and stat.S_IMODE(meta.st_mode) != 0o600
        ):
            raise ValueError("Settings references require a private regular file.")
    return path


def folder(root: Path) -> Path:
    return checked_path(root, root / "var/lib/campus-meals/remote/settings-references")


def create_reference(
    root: Path, role: str, identity: dict[str, Any], settings_fingerprint: str
) -> str:
    """Privileged preparation only; callers must separately obtain authorization."""
    if role not in {"edge-app-01", "edge-app-02"} or not identity:
        raise ValueError("Settings references require an exact edge identity.")
    validate_reference(settings_fingerprint)
    directory = folder(root)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    checked_path(root, directory)
    reference = secrets.token_hex(32)
    value = {
        "format": 1,
        "reference": reference,
        "role": role,
        "identity": identity,
        "settings_fingerprint": settings_fingerprint,
    }
    path = directory / (reference + ".json")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    return reference


def verify_reference(
    root: Path,
    reference: str,
    role: str,
    identity: dict[str, Any],
    settings_fingerprint: str,
) -> None:
    """Compare sensitive fingerprints entirely on the originating guest."""
    reference = validate_reference(reference)
    path = checked_path(root, folder(root) / (reference + ".json"), file=True)
    value = json.loads(path.read_text(encoding="utf-8"))
    expected = {
        "format": 1,
        "reference": reference,
        "role": role,
        "identity": identity,
        "settings_fingerprint": settings_fingerprint,
    }
    if value != expected:
        raise ValueError("Guest settings differ from their reviewed reference.")
