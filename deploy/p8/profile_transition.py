"""Restricted two- or three-application DB profile changes for owned local fixtures.

Image releases keep the C controller's unchanged-settings contract. This
controller changes only approved DB connection settings under a whole-ingress
maintenance barrier, and never treats a partially switched pair as available.
"""

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Protocol

from deploy.p8.conditions import canonical_file, operation_lock, validate_profile
from deploy.remote.core import RemoteUncertain

ROLES = ("edge-app-01", "edge-app-02")
HASH = re.compile(r"[0-9a-f]{64}\Z")
IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
FIELDS = {
    "profile",
    "database",
    "image_id",
    "version",
    "fixed_settings_sha256",
    "profile_settings_sha256",
}
FIXED_FIELDS = ("image_id", "version", "fixed_settings_sha256")


class ProfileError(RuntimeError):
    """The reviewed profile change could not be completed safely."""


class Backend(Protocol):
    """The adapter must enforce owned local identity on every mutation.

    preflight checks network/container identity and both approved connection
    profiles without writing either DB. fixed_settings_sha256 covers all
    settings except the explicitly allowed DB connection fields and secret
    mount. profile_settings_sha256 covers those allowed fields without exposing
    secrets. block is idempotent; resume validates the whole pair before opening
    either ingress. verify and work_digest are read-only.
    """

    lock_path: Path

    def preflight(self, target_profile: str) -> None: ...
    def snapshot(self, role: str) -> dict[str, str]: ...
    def approved_profile_settings(self, role: str, profile: str) -> str: ...
    def work_digest(self) -> str: ...
    def block(self) -> None: ...
    def drain(self) -> None: ...
    def switch(self, role: str, profile: str) -> None: ...
    def verify(self, role: str, profile: str) -> None: ...
    def resume(self) -> None: ...


def _profile(name: str) -> str:
    try:
        return validate_profile(name)
    except (TypeError, ValueError) as error:
        raise ProfileError("Use the reviewed work or benchmark profile.") from error


def _hash(value: str) -> str:
    if not isinstance(value, str) or not HASH.fullmatch(value):
        raise ProfileError("Expected a SHA256 digest, not credential contents.")
    return value


def _snapshot(value: dict[str, str]) -> dict[str, str]:
    if set(value) != FIELDS or not all(isinstance(v, str) for v in value.values()):
        raise ProfileError("Unexpected profile snapshot fields.")
    if value["database"] != _profile(value["profile"]):
        raise ProfileError("The actual database differs from its declared profile.")
    if not IMAGE.fullmatch(value["image_id"]) or not VERSION.fullmatch(
        value["version"]
    ):
        raise ProfileError("Expected the pinned application image and version.")
    _hash(value["fixed_settings_sha256"])
    _hash(value["profile_settings_sha256"])
    return dict(value)


def write_journal(path: Path, value: dict[str, Any]) -> None:
    path = canonical_file(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".e-profile-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


class Controller:
    def __init__(self, backend: Backend, journal: Path) -> None:
        self.backend = backend
        self.applications: tuple[str, ...] = getattr(backend, "applications", ROLES)
        if self.applications not in (ROLES, (*ROLES, "app-03")):
            raise ProfileError("Invalid application topology.")
        self.journal = journal
        self.state: dict[str, Any] = {}
        self.before: dict[str, dict[str, str]] = {}
        self.approved: dict[tuple[str, str], str] = {}
        self.work_before = ""

    def record(self, action: str, role: str = "", **details: Any) -> None:
        self.state["events"].append(dict(action=action, role=role, **details))
        write_journal(self.journal, self.state)

    def assert_work_preserved(self) -> None:
        if _hash(self.backend.work_digest()) != self.work_before:
            raise ProfileError("Work database changed; do not resume automatically.")

    def assert_current(self, role: str, allowed: set[str]) -> dict[str, str]:
        row = _snapshot(self.backend.snapshot(role))
        if row["profile"] not in allowed:
            raise ProfileError("The current profile is not part of this transaction.")
        if any(row[key] != self.before[role][key] for key in FIXED_FIELDS):
            raise ProfileError(
                "Image or non-DB settings changed outside this transaction."
            )
        if row["profile_settings_sha256"] != self.approved[(role, row["profile"])]:
            raise ProfileError("The actual DB settings are not the approved profile.")
        return row

    def begin(self, target: str) -> str:
        self.journal = canonical_file(self.journal)
        if self.journal.exists() or self.journal.is_symlink():
            raise ProfileError("Use a new journal; existing evidence is immutable.")
        self.backend.preflight(target)
        self.before = {
            role: _snapshot(self.backend.snapshot(role)) for role in self.applications
        }
        sources = {row["profile"] for row in self.before.values()}
        if len(sources) != 1:
            raise ProfileError("All applications must start on the same DB profile.")
        source = sources.pop()
        if source == target:
            raise ProfileError("The target profile is already active.")
        for key in ("image_id", "version"):
            if len({row[key] for row in self.before.values()}) != 1:
                raise ProfileError(
                    "All applications must use the same reviewed version."
                )
        for role in self.applications:
            for profile in (source, target):
                self.approved[(role, profile)] = _hash(
                    self.backend.approved_profile_settings(role, profile)
                )
            self.assert_current(role, {source})
            self.backend.verify(role, source)
        self.journal.parent.mkdir(parents=True, exist_ok=True)
        self.state = {
            "format": 1,
            "status": "prepared",
            "source_profile": source,
            "target_profile": target,
            "before": self.before,
            "approved_target_settings": {
                role: self.approved[(role, target)] for role in self.applications
            },
            "work_sha256_before": None,
            "events": [],
        }
        self.record("preflight_passed")
        return source

    def rollback(self, source: str, target: str) -> None:
        # Resume may have failed after partially reopening an ingress. Establish
        # a fresh complete barrier and drain before restoring either app.
        self.backend.block()
        self.backend.drain()
        if not self.work_before:
            # A known barrier failure can precede the first mutation. Finish
            # draining accepted requests before freezing the protected baseline.
            self.work_before = _hash(self.backend.work_digest())
            self.state["work_sha256_before"] = self.work_before
        self.record("rollback_barrier_ready")
        for role in self.applications:
            self.assert_current(role, {source, target})
        for role in self.applications:
            self.record("restore_start", role)
            self.backend.switch(role, source)
            self.assert_current(role, {source})
            self.backend.verify(role, source)
            self.record("restored", role)
        self.assert_work_preserved()
        for role in self.applications:
            self.assert_current(role, {source})
        self.backend.resume()
        self.state["status"] = "rolled_back"
        self.record("original_profile_resumed")

    def transition(self, target_profile: str) -> dict[str, Any]:
        _profile(target_profile)
        with operation_lock(self.backend.lock_path):
            source = self.begin(target_profile)
            try:
                self.state["status"] = "changing"
                self.record("maintenance_start")
                self.backend.block()
                self.backend.drain()
                for role in self.applications:
                    self.assert_current(role, {source})
                self.work_before = _hash(self.backend.work_digest())
                self.state["work_sha256_before"] = self.work_before
                self.record("maintenance_drained")
                for role in self.applications:
                    self.record("switch_start", role)
                    self.backend.switch(role, target_profile)
                    self.assert_current(role, {target_profile})
                    self.backend.verify(role, target_profile)
                    self.record("direct_verified", role)
                self.assert_work_preserved()
                for role in self.applications:
                    self.assert_current(role, {target_profile})
                self.record(
                    "pair_verified"
                    if self.applications == ROLES
                    else "three_apps_verified"
                )
                self.backend.resume()
                self.state["status"] = "committed"
                self.record("target_profile_resumed")
                return self.state
            except RemoteUncertain:
                self.state["status"] = "uncertain"
                self.record("operator_reconciliation_required")
                raise
            except Exception as error:
                try:
                    self.record("transition_failed", error_type=type(error).__name__)
                    self.rollback(source, target_profile)
                except RemoteUncertain:
                    self.state["status"] = "uncertain"
                    self.record("operator_reconciliation_required")
                    raise
                except Exception as rollback_error:
                    # Do not expose arbitrary backend exception strings: drivers
                    # can contain SQL or credentials. Preserve type names only.
                    barrier_restored = False
                    try:
                        self.backend.block()
                        self.backend.drain()
                        barrier_restored = True
                    except RemoteUncertain:
                        self.state["status"] = "uncertain"
                        self.record("operator_reconciliation_required")
                        raise
                    except Exception:
                        pass
                    self.state["status"] = "rollback_failed"
                    try:
                        self.record(
                            "operator_review_required",
                            error_type=type(rollback_error).__name__,
                            maintenance_confirmed=barrier_restored,
                        )
                    except OSError:
                        pass
                    raise ProfileError(
                        "Profile rollback failed; traffic must remain blocked and the journal requires review."
                    ) from None
                raise ProfileError(
                    "Profile transition failed; all applications returned to the original profile."
                ) from None
