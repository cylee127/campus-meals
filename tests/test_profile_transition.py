"""A DB profile change is unavailable until both apps agree and work data is intact."""

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from deploy.p8.conditions import PROFILES, operation_lock
from deploy.p8.profile_transition import ROLES, Controller, ProfileError


class FakeBackend:
    def __init__(self, folder: Path) -> None:
        self.lock_path = folder / "e-operation.lock"
        self.calls: list[tuple[str, ...]] = []
        self.current = {
            role: {
                "profile": "work",
                "database": PROFILES["work"],
                "image_id": "sha256:" + "a" * 64,
                "version": "p4-" + "a" * 16,
                "fixed_settings_sha256": "b" * 64,
                "profile_settings_sha256": self.approved_profile_settings(role, "work"),
            }
            for role in ROLES
        }
        self.blocked = False
        self.drained = False
        self.identity_valid = True
        self.digest = "c" * 64
        self.work_mutation = False
        self.fixed_drift = False
        self.switch_failures: set[tuple[str, str]] = set()
        self.verify_failures: set[tuple[str, str]] = set()
        self.resume_failures = 0
        self.block_failures = 0
        self.draining_writes = False

    def preflight(self, target_profile: str) -> None:
        self.calls.append(("preflight", target_profile))
        if not self.identity_valid:
            raise ProfileError("Not an owned local fixture.")

    def snapshot(self, role: str) -> dict[str, str]:
        return copy.deepcopy(self.current[role])

    def approved_profile_settings(self, role: str, profile: str) -> str:
        return hashlib.sha256((role + ":" + profile).encode()).hexdigest()

    def work_digest(self) -> str:
        return self.digest

    def block(self) -> None:
        self.calls.append(("block",))
        if self.block_failures:
            self.block_failures -= 1
            raise OSError("Some ingress failed to close.")
        self.blocked = True
        self.drained = False

    def drain(self) -> None:
        self.calls.append(("drain",))
        assert self.blocked
        if self.draining_writes:
            raise TimeoutError("A request has not finished.")
        self.drained = True

    def switch(self, role: str, profile: str) -> None:
        self.calls.append(("switch", role, profile))
        assert self.blocked and self.drained
        if (role, profile) in self.switch_failures:
            self.switch_failures.remove((role, profile))
            raise RuntimeError("Backend credentials=never-display-this-fixture-value")
        self.current[role].update(
            profile=profile,
            database=PROFILES[profile],
            profile_settings_sha256=self.approved_profile_settings(role, profile),
        )
        if profile == "benchmark" and self.work_mutation:
            self.digest = "d" * 64
        if profile == "benchmark" and self.fixed_drift:
            self.current[role]["fixed_settings_sha256"] = "e" * 64

    def verify(self, role: str, profile: str) -> None:
        self.calls.append(("verify", role, profile))
        assert self.current[role]["database"] == PROFILES[profile]
        if (role, profile) in self.verify_failures:
            self.verify_failures.remove((role, profile))
            raise RuntimeError("Direct DB/profile check failed.")

    def resume(self) -> None:
        self.calls.append(("resume",))
        assert {row["profile"] for row in self.current.values()} in (
            {"work"},
            {"benchmark"},
        )
        self.blocked = False
        if self.resume_failures:
            self.resume_failures -= 1
            raise OSError("Only one ingress resumed.")


def journal(path: Path) -> dict[str, Any]:
    value: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return value


def test_pair_transitions_and_returns_without_changing_work_data(
    tmp_path: Path,
) -> None:
    backend = FakeBackend(tmp_path)
    before = copy.deepcopy(backend.current)
    first = Controller(backend, tmp_path / "to-benchmark.json").transition("benchmark")
    assert first["status"] == "committed"
    assert {row["profile"] for row in backend.current.values()} == {"benchmark"}
    assert not backend.blocked
    actions = backend.calls
    assert actions.index(("block",)) < actions.index(("drain",))
    assert actions.index(("drain",)) < actions.index(("switch", ROLES[0], "benchmark"))
    assert actions.index(("verify", ROLES[1], "benchmark")) < actions.index(("resume",))
    returned = Controller(backend, tmp_path / "to-work.json").transition("work")
    assert returned["status"] == "committed"
    assert backend.current == before
    assert backend.digest == "c" * 64
    assert not backend.lock_path.exists()


@pytest.mark.parametrize(
    "profile", ["", "campus_meals", "other", "WORK", "work;DROP DATABASE"]
)
def test_unknown_profile_is_rejected_before_backend_calls(
    tmp_path: Path, profile: str
) -> None:
    backend = FakeBackend(tmp_path)
    with pytest.raises(ProfileError, match="reviewed"):
        Controller(backend, tmp_path / "change.json").transition(profile)
    assert backend.calls == []
    assert not (tmp_path / "change.json").exists()


def test_existing_journal_is_never_overwritten(tmp_path: Path) -> None:
    backend = FakeBackend(tmp_path)
    path = tmp_path / "change.json"
    path.write_text("existing evidence")
    with pytest.raises(ProfileError, match="immutable"):
        Controller(backend, path).transition("benchmark")
    assert path.read_text() == "existing evidence"
    assert backend.calls == []


def test_redirected_journal_ancestor_is_rejected_before_backend_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend(tmp_path)
    real = Path.is_symlink
    monkeypatch.setattr(
        Path, "is_symlink", lambda path: path.name == "redirected" or real(path)
    )
    with pytest.raises(ValueError, match="links or junctions"):
        Controller(
            backend, tmp_path / "redirected" / "child" / "journal.json"
        ).transition("benchmark")
    assert not backend.calls
    assert not (tmp_path / "redirected").exists()


def test_reset_and_transition_share_the_same_exclusion_lock(tmp_path: Path) -> None:
    backend = FakeBackend(tmp_path)
    with operation_lock(backend.lock_path):
        before = backend.lock_path.read_bytes()
        with pytest.raises(FileExistsError):
            Controller(backend, tmp_path / "change.json").transition("benchmark")
        assert backend.lock_path.read_bytes() == before
        assert backend.calls == []
    assert not backend.lock_path.exists()


@pytest.mark.parametrize(
    "case",
    [
        "identity",
        "mixed",
        "image",
        "version",
        "database",
        "settings",
        "extra_field",
        "same_target",
    ],
)
def test_bad_preconditions_cannot_reach_the_maintenance_barrier(
    tmp_path: Path, case: str
) -> None:
    backend = FakeBackend(tmp_path)
    row = backend.current[ROLES[1]]
    target = "benchmark"
    if case == "identity":
        backend.identity_valid = False
    elif case == "mixed":
        row.update(profile="benchmark", database=PROFILES["benchmark"])
    elif case == "image":
        row["image_id"] = "sha256:" + "f" * 64
    elif case == "version":
        row["version"] = "unreviewed-version"
    elif case == "database":
        row["database"] = "campus_meals_bench"
    elif case == "settings":
        row["profile_settings_sha256"] = "f" * 64
    elif case == "extra_field":
        row["password"] = "fixture-secret-not-published"
    else:
        target = "work"
    with pytest.raises(ProfileError):
        Controller(backend, tmp_path / "change.json").transition(target)
    assert ("block",) not in backend.calls
    assert not (tmp_path / "change.json").exists()


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("stage", ["switch", "verify"])
def test_failure_restores_both_apps_before_reopening(
    tmp_path: Path, role: str, stage: str
) -> None:
    backend = FakeBackend(tmp_path)
    before = copy.deepcopy(backend.current)
    errors = backend.switch_failures if stage == "switch" else backend.verify_failures
    errors.add((role, "benchmark"))
    path = tmp_path / "change.json"
    with pytest.raises(ProfileError, match="returned to the original") as error:
        Controller(backend, path).transition("benchmark")
    assert backend.current == before
    assert backend.calls[-1] == ("resume",)
    assert not backend.blocked
    assert journal(path)["status"] == "rolled_back"
    assert "never-display" not in path.read_text()
    assert "never-display" not in str(error.value)


def test_partial_reopening_is_closed_again_before_rollback(tmp_path: Path) -> None:
    backend = FakeBackend(tmp_path)
    backend.resume_failures = 1
    with pytest.raises(ProfileError, match="returned to the original"):
        Controller(backend, tmp_path / "change.json").transition("benchmark")
    first_resume = backend.calls.index(("resume",))
    assert backend.calls[first_resume + 1 : first_resume + 3] == [
        ("block",),
        ("drain",),
    ]
    assert backend.calls[-1] == ("resume",)
    assert {row["profile"] for row in backend.current.values()} == {"work"}


def test_failed_rollback_keeps_traffic_closed(tmp_path: Path) -> None:
    backend = FakeBackend(tmp_path)
    backend.switch_failures = {(ROLES[1], "benchmark"), (ROLES[0], "work")}
    path = tmp_path / "change.json"
    with pytest.raises(ProfileError, match="rollback failed"):
        Controller(backend, path).transition("benchmark")
    assert backend.blocked
    assert ("resume",) not in backend.calls
    assert journal(path)["status"] == "rollback_failed"
    assert journal(path)["events"][-1]["maintenance_confirmed"]


def test_work_data_mutation_never_becomes_a_successful_profile_change(
    tmp_path: Path,
) -> None:
    backend = FakeBackend(tmp_path)
    backend.work_mutation = True
    path = tmp_path / "change.json"
    with pytest.raises(ProfileError, match="rollback failed"):
        Controller(backend, path).transition("benchmark")
    assert backend.blocked
    assert backend.digest != "c" * 64
    assert ("resume",) not in backend.calls
    assert journal(path)["status"] == "rollback_failed"


def test_external_settings_drift_is_not_overwritten_by_rollback(tmp_path: Path) -> None:
    backend = FakeBackend(tmp_path)
    backend.fixed_drift = True
    path = tmp_path / "change.json"
    with pytest.raises(ProfileError, match="rollback failed"):
        Controller(backend, path).transition("benchmark")
    assert backend.blocked
    assert backend.current[ROLES[0]]["fixed_settings_sha256"] == "e" * 64
    assert not any(call[0] == "switch" and call[2] == "work" for call in backend.calls)


def test_drain_timeout_prevents_any_database_switch(tmp_path: Path) -> None:
    backend = FakeBackend(tmp_path)
    backend.draining_writes = True
    path = tmp_path / "change.json"
    with pytest.raises(ProfileError, match="rollback failed"):
        Controller(backend, path).transition("benchmark")
    assert backend.blocked
    assert not any(call[0] == "switch" for call in backend.calls)
    assert ("resume",) not in backend.calls


def test_barrier_failure_is_retried_and_original_profile_is_checked(
    tmp_path: Path,
) -> None:
    backend = FakeBackend(tmp_path)
    backend.block_failures = 1
    with pytest.raises(ProfileError, match="returned to the original"):
        Controller(backend, tmp_path / "change.json").transition("benchmark")
    assert {row["profile"] for row in backend.current.values()} == {"work"}
    assert backend.calls.count(("block",)) == 2
    assert not backend.blocked


@pytest.mark.parametrize(
    "field,value",
    [
        ("image_id", "mutable:latest"),
        ("fixed_settings_sha256", "not-a-hash"),
        ("version", "line\nbreak"),
    ],
)
def test_untrusted_snapshot_values_are_rejected_before_recording(
    tmp_path: Path, field: str, value: str
) -> None:
    backend = FakeBackend(tmp_path)
    backend.current[ROLES[0]][field] = value
    with pytest.raises(ProfileError):
        Controller(backend, tmp_path / "change.json").transition("benchmark")
    assert not (tmp_path / "change.json").exists()
