"""Fixed primary files for a reviewed day refresh; no SQL, SSH or automatic retry.

The caller owns the global ops operation lock and quiesces traffic/backups.
Keys and their rollback copies stay in /run. A multi-file publish is deliberately
journaled, not described as atomic. An interrupted publish needs reconciliation.
"""

import hashlib
import json
import os
import re
import stat
import subprocess
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from deploy.p8.conditions import current_day
from deploy.p8.prepare import KEY_PATH, refresh_primary_contract

ACTIVE = {
    "database.cms": "/etc/campus-meals/remote/benchmark-baseline/database.cms",
    "recipient.crt": "/etc/campus-meals/remote/benchmark-baseline/recipient.crt",
    "recipient.key": KEY_PATH,
    "e-approved.json": "/etc/campus-meals/remote/e-approved.json",
}
STATE = "/var/lib/campus-meals/e-refresh"
RAM = "/run/campus-meals/e-refresh"
Verifier = Callable[[Mapping[str, Path]], None]


def checksum(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checked(root: Path, absolute: str) -> Path:
    path = root / absolute.lstrip("/")
    for part in (path, *path.parents):
        if not part.is_relative_to(root):
            break
        if part.is_symlink() or part.is_junction():
            raise ValueError("Redirected refresh path")
        if root == Path("/") and part.exists():
            info = part.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("Refresh paths must be root controlled")
    return path


def private(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Require a private regular file")
    if os.name != "nt" and stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("Require mode 0600")


def write(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    if os.name != "nt":
        os.chmod(path, 0o600)


def save(path: Path, value: dict[str, Any]) -> None:
    pending = path.with_suffix(".pending")
    write(pending, json.dumps(value, sort_keys=True).encode())
    os.replace(pending, path)
    if os.name != "nt":
        fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class Refresh:
    def __init__(self, root: Path, run_id: str) -> None:
        self.root = root.absolute()
        if not re.fullmatch(r"e-refresh-[0-9]{8}t[0-9]{6}z", run_id):
            raise ValueError("Invalid refresh identity")
        self.run_id = run_id
        self.base = checked(self.root, STATE + "/" + run_id)
        self.ram = checked(self.root, RAM + "/" + run_id)
        self.journal = self.base / "journal.json"
        self.active = {key: checked(self.root, value) for key, value in ACTIVE.items()}

    def folder(self, name: str) -> Path:
        return self.ram if name == "recipient.key" else self.base

    def paths(self, suffix: str) -> dict[str, Path]:
        return {name: self.folder(name) / (name + suffix) for name in ACTIVE}

    def load(self) -> dict[str, Any]:
        private(self.journal)
        value: dict[str, Any] = json.loads(self.journal.read_text())
        if value["run_id"] != self.run_id:
            raise ValueError("Mismatched refresh journal")
        return value

    def window(self, state: dict[str, Any]) -> None:
        if current_day().isoformat() != state["service_date"]:
            raise ValueError("Business day changed")
        if time.time() >= state["expires_epoch"]:
            raise ValueError("Execution review expired")

    def fingerprints(self, paths: Mapping[str, Path]) -> dict[str, str]:
        result = {}
        for name, path in paths.items():
            checked(self.root, "/" + path.relative_to(self.root).as_posix())
            private(path)
            result[name] = checksum(path)
        return result

    def begin(self, service_date: str, expires_epoch: float) -> None:
        state = dict(
            run_id=self.run_id,
            service_date=service_date,
            expires_epoch=expires_epoch,
            phase="prepared",
        )
        self.window(state)
        if not 0 < expires_epoch - time.time() <= 3600:
            raise ValueError("Use a bounded execution window")
        if self.base.exists() or self.ram.exists():
            raise ValueError("Inspect the existing refresh; never replay begin")
        original = self.fingerprints(self.active)
        for folder in (self.base, self.ram):
            folder.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            folder.mkdir(mode=0o700)
        if self.root == Path("/"):
            fs = subprocess.run(
                ["findmnt", "-n", "-o", "FSTYPE", "-T", str(self.ram)],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            if fs != "tmpfs":
                raise ValueError("Rollback keys must stay in RAM")
        for name, path in self.paths(".before").items():
            write(path, self.active[name].read_bytes())
        if self.fingerprints(self.paths(".before")) != original:
            raise ValueError("Rollback copy mismatch")
        state["original"] = original
        save(self.journal, state)

    def stage(self, payload: Mapping[str, bytes], restored: dict[str, Any]) -> None:
        state = self.load()
        self.window(state)
        if state["phase"] != "prepared" or set(payload) != set(ACTIVE):
            raise ValueError("Candidate staging is single use")
        if self.fingerprints(self.active) != state["original"]:
            raise ValueError("The active baseline changed")
        for name, data in payload.items():
            limit = 64 * 1024**2 if name == "database.cms" else 16384
            if not 0 < len(data) <= limit:
                raise ValueError("Candidate exceeds its fixed limit")
        previous = json.loads(self.active["e-approved.json"].read_bytes())
        contract = json.loads(payload["e-approved.json"])
        expected = refresh_primary_contract(previous, contract["baseline"], restored)
        if (
            contract != expected
            or contract["baseline"]["service_date"] != state["service_date"]
        ):
            raise ValueError("Unreviewed candidate settings")
        if (
            hashlib.sha256(payload["database.cms"]).hexdigest()
            != contract["baseline"]["snapshot_sha256"]
        ):
            raise ValueError("Ciphertext does not match the restore proof")
        for name, path in self.paths(".candidate").items():
            write(path, payload[name])
        state.update(
            candidate=self.fingerprints(self.paths(".candidate")), phase="staged"
        )
        save(self.journal, state)

    def replace(self, target: Path, source: Path) -> None:
        pending = target.with_name(target.name + "." + self.run_id)
        write(pending, source.read_bytes())
        os.replace(pending, target)

    def publish(self, verify: Verifier) -> None:
        state = self.load()
        self.window(state)
        if state["phase"] != "staged":
            raise ValueError("Interrupted publish requires reconciliation")
        if self.fingerprints(self.active) != state["original"]:
            raise ValueError("The active baseline changed")
        candidate = self.paths(".candidate")
        if self.fingerprints(candidate) != state["candidate"]:
            raise ValueError("Candidate changed after staging")
        verify(candidate)
        self.window(state)
        state["phase"] = "publishing"
        save(self.journal, state)
        for name, target in self.active.items():
            self.window(state)
            if checksum(target) != state["original"][name]:
                raise ValueError("Concurrent active file change")
            self.replace(target, candidate[name])
        if self.fingerprints(self.active) != state["candidate"]:
            raise ValueError("Published files do not match")
        verify(self.active)
        state["phase"] = "verified"
        save(self.journal, state)

    def rollback(self, verify: Verifier) -> None:
        """Explicit reconciliation only; never called by publish on failure."""
        state = self.load()
        if state["phase"] not in {"publishing", "verified"}:
            raise ValueError("No bounded publication to roll back")
        current = self.fingerprints(self.active)
        if any(
            current[n] not in (state["original"][n], state["candidate"][n])
            for n in ACTIVE
        ):
            raise ValueError("External change prevents rollback")
        before = self.paths(".before")
        if self.fingerprints(before) != state["original"]:
            raise ValueError("Rollback copy changed")
        state["phase"] = "rolling-back"
        save(self.journal, state)
        for name, target in self.active.items():
            self.replace(target, before[name])
        verify(self.active)
        state["phase"] = "rolled-back"
        save(self.journal, state)

    def finish(self) -> None:
        state = self.load()
        if (
            state["phase"] != "verified"
            or self.fingerprints(self.active) != state["candidate"]
        ):
            raise ValueError("Only verified refresh can complete")
        state["phase"] = "complete"
        save(self.journal, state)
        for suffix in (".before", ".candidate"):
            path = self.paths(suffix)["recipient.key"]
            private(path)
            path.unlink()
