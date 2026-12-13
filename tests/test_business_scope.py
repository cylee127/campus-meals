"""Synthetic fixtures only; no actual credentials, SSH, Docker, or DB."""

import json
import os
import subprocess
import time
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from deploy.maintenance import business_scope as mod
from deploy.maintenance import helper_gate, helper_update
from deploy.p4.release_guest import Guest
from deploy.remote.guest import GuestContext

NOW = 1796800000.0


def identity() -> dict[str, Any]:
    return {
        "role": "edge-app-01",
        "account_id": "11111111-1111-4111-8111-111111111111",
        "zone_id": "22222222-2222-4222-8222-222222222222",
        "network_id": "33333333-3333-4333-8333-333333333333",
        "vm_id": "44444444-4444-4444-8444-444444444444",
        "instance_id": "44444444-4444-4444-8444-444444444444",
        "hostname": "campus-meals-edge-app-01",
        "ip": "10.42.0.11",
        "bundle_sha256": "a" * 64,
    }


def request(action: str = "activate") -> dict[str, Any]:
    value = {
        "format": 1,
        "action": action,
        "run_id": "c-release-fixture-20261209",
        "expected_identity": identity(),
    }
    if action == "activate":
        value["scope"] = {
            "operation": "release",
            "role": "edge-app-01",
            "vm_id": identity()["vm_id"],
            "version": mod.VERSIONS["release"],
            "inventory_id": 55,
            "menu_id": 3,
            "service_date": datetime.fromtimestamp(NOW, UTC)
            .astimezone(timezone(timedelta(hours=9)))
            .date()
            .isoformat(),
            "quantity": 1,
            "max_orders": 1,
            "expires_epoch": NOW + 300,
        }
    return value


def inactive() -> dict[str, Any]:
    return {
        "format": 1,
        "synthetic_student": {
            "id": 11,
            "username": "student",
            "password": "a" * 64,
            "synthetic": True,
        },
        "authorizations": {},
    }


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # Real file behavior is tested; Windows ACLs are not presented as Linux mode.
    def portable(
        root: Path, absolute: str, *, private: bool = False, directory: bool = False
    ) -> Path:
        path = root / absolute.lstrip("/")
        if not path.resolve().is_relative_to(root.resolve()) or path.is_symlink():
            raise mod.ScopeError("PATH_ESCAPE")
        if private and not path.is_file():
            raise FileNotFoundError
        if directory and not path.is_dir():
            raise FileNotFoundError
        return path

    monkeypatch.setattr(mod, "secure", portable)
    monkeypatch.setattr(mod, "fsync_directory", lambda path: None)
    monkeypatch.setattr(mod, "mutation_lock", lambda root: nullcontext())
    monkeypatch.setattr(helper_gate, "shared", lambda root: nullcontext())
    (tmp_path / "etc/campus-meals/remote").mkdir(parents=True)
    (tmp_path / "var/lib/campus-meals/remote").mkdir(parents=True)
    (tmp_path / mod.CREDENTIALS.lstrip("/")).write_bytes(
        (json.dumps(inactive(), indent=3) + "\n\n").encode()
    )
    return tmp_path


def call(root: Path, value: dict[str, Any], now: float = NOW) -> dict[str, Any]:
    return mod.process(value, root, identity(), now)


def credentials(root: Path) -> Path:
    return root / mod.CREDENTIALS.lstrip("/")


def run_folder(root: Path) -> Path:
    return root / mod.STATE.lstrip("/") / str(request()["run_id"])


def test_round_trip_and_receipt_privacy(root: Path) -> None:
    original = credentials(root).read_bytes()
    first = call(root, request("inspect"))
    assert first["active_authorizations"] == 0 and first["read_only"]
    assert not (root / mod.STATE.lstrip("/")).exists()
    active = call(root, request())
    assert active["active_authorizations"] == 1 and active["activation_confirmed"]
    saved = json.loads(credentials(root).read_bytes())
    assert saved["synthetic_student"] == inactive()["synthetic_student"]
    assert saved["authorizations"] == {request()["run_id"]: request()["scope"]}
    assert (run_folder(root) / "original.json").read_bytes() == original
    inspection = call(root, request("inspect"))
    assert inspection["own_scope_present"] and inspection["state"]["activated"]
    revoked = call(root, request("revoke"), NOW + 1000)
    assert revoked["active_authorizations"] == 0 and revoked["original_bytes_restored"]
    assert credentials(root).read_bytes() == original
    assert call(root, request("revoke"))["already_revoked"]
    assert not call(root, request("inspect"))["own_scope_present"]
    output = json.dumps([first, active, inspection, revoked])
    for forbidden in [
        "a" * 64,
        identity()["vm_id"],
        "synthetic_student",
        "inventory_id",
        "menu_id",
        "credential_document_sha256",
    ]:
        assert forbidden not in output


@pytest.mark.parametrize(
    "field,value",
    [
        ("quantity", 2),
        ("quantity", True),
        ("max_orders", 2),
        ("max_orders", True),
        ("inventory_id", 0),
        ("inventory_id", True),
        ("menu_id", -1),
        ("menu_id", "3"),
        ("operation", "reset"),
        ("role", "edge-app-02"),
        ("vm_id", "55555555-5555-4555-8555-555555555555"),
        ("version", "p4-0000000000000000"),
        ("service_date", "2000-01-01"),
        ("expires_epoch", NOW),
        ("expires_epoch", NOW - 1),
        ("expires_epoch", NOW + 3601),
        ("expires_epoch", float("nan")),
        ("expires_epoch", float("inf")),
        ("expires_epoch", True),
    ],
)
def test_scope_rejects_excess_or_mismatched_authority(
    root: Path, field: str, value: Any
) -> None:
    checked = request()
    checked["scope"][field] = value
    original = credentials(root).read_bytes()
    with pytest.raises(mod.ScopeError):
        call(root, checked)
    assert credentials(root).read_bytes() == original
    assert not (root / mod.STATE.lstrip("/")).exists()


@pytest.mark.parametrize("action", ["inspect", "revoke"])
def test_nonactivation_rejects_scope_input(root: Path, action: str) -> None:
    checked = request(action)
    checked["scope"] = request()["scope"]
    with pytest.raises(mod.ScopeError, match="REQUEST_FIELDS"):
        call(root, checked)


@pytest.mark.parametrize(
    "field,value",
    [
        ("format", True),
        ("action", "delete"),
        ("run_id", "../../delete"),
        ("run_id", "short"),
    ],
)
def test_request_rejects_unreviewed_shape(root: Path, field: str, value: Any) -> None:
    checked = request()
    checked[field] = value
    with pytest.raises(mod.ScopeError):
        call(root, checked)


@pytest.mark.parametrize(
    "field,value",
    [
        ("role", "db-primary"),
        ("bundle_sha256", "b" * 64),
        ("account_id", "not-uuid"),
        ("hostname", "unexpected"),
        ("ip", "127.0.0.1"),
        ("ip", "0.0.0.0"),
    ],
)
def test_identity_rejects_wrong_scope(root: Path, field: str, value: Any) -> None:
    checked = request()
    checked["expected_identity"][field] = value
    with pytest.raises(mod.ScopeError):
        call(root, checked)


def test_actual_identity_mismatch(root: Path) -> None:
    actual = identity()
    actual["ip"] = "10.42.0.12"
    with pytest.raises(mod.ScopeError, match="ACTUAL_IDENTITY_CHANGED"):
        mod.process(request(), root, actual, NOW)


def test_rollback_must_target_a(root: Path) -> None:
    checked = request()
    checked["scope"]["operation"] = "rollback"
    with pytest.raises(mod.ScopeError, match="SCOPE_TARGET"):
        call(root, checked)
    checked["scope"]["version"] = mod.VERSIONS["rollback"]
    assert call(root, checked)["activation_confirmed"]


def test_other_scope_never_overwritten(root: Path) -> None:
    current = inactive()
    current["authorizations"] = {"another-run": {"private": "not-reviewed"}}
    credentials(root).write_bytes(mod.encoded(current))
    before = credentials(root).read_bytes()
    with pytest.raises(mod.ScopeError, match="OTHER_OR_EXISTING_SCOPE"):
        call(root, request())
    assert credentials(root).read_bytes() == before


def test_repeated_activation_and_rearming_are_rejected(root: Path) -> None:
    call(root, request())
    with pytest.raises(mod.ScopeError, match="OTHER_OR_EXISTING_SCOPE"):
        call(root, request())
    call(root, request("revoke"))
    with pytest.raises(mod.ScopeError, match="PREVIOUS_RUN_STATE"):
        call(root, request())


@pytest.mark.parametrize("change", ["other_scope", "password"])
def test_revoke_preserves_unexpected_change(root: Path, change: str) -> None:
    call(root, request())
    current = json.loads(credentials(root).read_bytes())
    if change == "other_scope":
        current["authorizations"]["other-run"] = request()["scope"]
    else:
        current["synthetic_student"]["password"] = "b" * 64
    credentials(root).write_bytes(mod.encoded(current))
    before = credentials(root).read_bytes()
    with pytest.raises(mod.ScopeError, match="ACTIVE_DOCUMENT_CHANGED"):
        call(root, request("revoke"))
    assert credentials(root).read_bytes() == before


def test_missing_run_does_not_write_credentials(root: Path) -> None:
    before = credentials(root).read_bytes()
    with pytest.raises(FileNotFoundError):
        call(root, request("revoke"))
    assert credentials(root).read_bytes() == before


def test_partial_activation_retains_original(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = credentials(root).read_bytes()
    real_save = mod.save

    def fail_receipt(root: Path, name: str, content: bytes) -> None:
        if name.endswith("/activated.json"):
            raise OSError("private synthetic exception detail")
        real_save(root, name, content)

    monkeypatch.setattr(mod, "save", fail_receipt)
    with pytest.raises(OSError):
        call(root, request())
    assert (run_folder(root) / "original.json").read_bytes() == original
    assert call(root, request("inspect"))["own_scope_present"]
    with pytest.raises(FileNotFoundError):
        call(root, request("revoke"))


def test_partial_revoke_requires_reconciliation(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    call(root, request())
    before = credentials(root).read_bytes()
    monkeypatch.setattr(
        mod,
        "replace_exact",
        lambda *args: (_ for _ in ()).throw(OSError("synthetic disk failure")),
    )
    with pytest.raises(OSError):
        call(root, request("revoke"))
    assert credentials(root).read_bytes() == before
    with pytest.raises(mod.ScopeError, match="PARTIAL_REVOCATION"):
        call(root, request("revoke"))


def test_concurrent_change_before_replace_is_preserved(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_save = mod.save
    concurrent = json.dumps(inactive(), indent=7).encode()

    def concurrent_save(root: Path, name: str, content: bytes) -> None:
        real_save(root, name, content)
        if name.endswith("-activate.tmp"):
            credentials(root).write_bytes(concurrent)

    monkeypatch.setattr(mod, "save", concurrent_save)
    with pytest.raises(mod.ScopeError, match="CREDENTIAL_CONCURRENT_CHANGE"):
        call(root, request())
    assert credentials(root).read_bytes() == concurrent
    assert (run_folder(root) / "intent.json").exists()
    assert not (run_folder(root) / "activated.json").exists()


@pytest.mark.parametrize(
    "field,value",
    [
        ("username", "staff"),
        ("synthetic", False),
        ("id", True),
        ("password", "not-a-reviewed-token"),
    ],
)
def test_student_identity_is_fixed(root: Path, field: str, value: Any) -> None:
    current = inactive()
    current["synthetic_student"][field] = value
    credentials(root).write_bytes(mod.encoded(current))
    with pytest.raises(mod.ScopeError):
        call(root, request())


def test_main_suppresses_exception_details(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(os, "name", "posix")
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(time, "time", lambda: NOW)
    monkeypatch.setattr(
        mod,
        "verified_identity",
        lambda _: (_ for _ in ()).throw(ValueError("PRIVATE_SYNTHETIC_SECRET")),
    )
    assert mod.main(request()) == 2
    value = capsys.readouterr().out
    assert "PRIVATE_SYNTHETIC_SECRET" not in value
    assert json.loads(value)["reason"] == "PRIVATE_DETAILS_WITHHELD"


def test_stdin_wrapper_preserves_future_import() -> None:
    source = Path(mod.__file__).read_text(encoding="utf-8")
    outer = (
        "REQUEST="
        + repr(request())
        + "\nexec(compile("
        + repr(source)
        + ",'scope-public','exec'))\n"
    )
    namespace: dict[str, Any] = {"__name__": "synthetic_import"}
    exec(compile(outer, "wrapper", "exec"), namespace)
    assert namespace["REQUEST"] == request()


def test_public_authorization_contract(root: Path) -> None:
    from deploy.p4.release_business import authorization

    call(root, request())
    live = json.loads(credentials(root).read_bytes())
    student, scope = authorization(
        live,
        "edge-app-01",
        request()["run_id"],
        identity()["vm_id"],
        mod.VERSIONS["release"],
        NOW,
    )
    assert student == inactive()["synthetic_student"] and scope == request()["scope"]


def test_revoke_after_expiry_and_next_day(root: Path) -> None:
    original = credentials(root).read_bytes()
    call(root, request())
    assert call(root, request("revoke"), NOW + 90000)["original_bytes_restored"]
    assert credentials(root).read_bytes() == original


def test_post_revoke_change_not_overwritten(root: Path) -> None:
    call(root, request())
    call(root, request("revoke"))
    current = inactive()
    current["synthetic_student"]["password"] = "b" * 64
    credentials(root).write_bytes(mod.encoded(current))
    with pytest.raises(mod.ScopeError, match="REVOKED_STATE_CHANGED"):
        call(root, request("revoke"))


def test_tampered_intent_identity_rejected(root: Path) -> None:
    call(root, request())
    path = run_folder(root) / "intent.json"
    value = json.loads(path.read_bytes())
    value["identity"]["ip"] = "10.42.0.12"
    path.write_bytes(mod.encoded(value))
    with pytest.raises(mod.ScopeError, match="RECORDED_IDENTITY_CHANGED"):
        call(root, request("revoke"))


def test_restored_bytes_without_revoked_receipt_still_require_reconciliation(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = credentials(root).read_bytes()
    call(root, request())
    real_save = mod.save

    def fail_receipt(root: Path, name: str, content: bytes) -> None:
        if name.endswith("/revoked.json"):
            raise OSError("synthetic receipt failure")
        real_save(root, name, content)

    monkeypatch.setattr(mod, "save", fail_receipt)
    with pytest.raises(OSError):
        call(root, request("revoke"))
    assert credentials(root).read_bytes() == original
    inspected = call(root, request("inspect"))
    assert inspected["active_authorizations"] == 0
    assert inspected["state"]["revoke-intent"] is True
    assert inspected["state"]["revoked"] is False
    with pytest.raises(mod.ScopeError, match="ACTIVE_DOCUMENT_CHANGED"):
        call(root, request("revoke"))


def test_expired_entries_are_still_counted_for_explicit_cleanup(root: Path) -> None:
    call(root, request())
    inspected = call(root, request("inspect"), NOW + 5000)
    assert inspected["active_authorizations"] == 1 and inspected["own_scope_present"]


def test_prepare_has_no_scope_and_does_not_activate(root: Path) -> None:
    original = credentials(root).read_bytes()
    result = call(root, request("prepare"))
    assert result["prepared"] and result["active_authorizations"] == 0
    assert credentials(root).read_bytes() == original
    assert call(root, request())["activation_confirmed"]


def test_maintenance_gate_rejects_before_loader_or_writes(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from collections.abc import Iterator
    from contextlib import contextmanager

    @contextmanager
    def held(_root: Path) -> Iterator[None]:
        raise helper_gate.MaintenanceError("held")
        yield

    monkeypatch.setattr(helper_gate, "shared", held)

    def forbidden() -> dict[str, Any]:
        pytest.fail("Loader must not run during maintenance")

    original = credentials(root).read_bytes()
    with pytest.raises(helper_gate.MaintenanceError):
        mod.run_with_loader(request(), root, forbidden, now=NOW)
    assert credentials(root).read_bytes() == original
    assert not (root / mod.STATE.lstrip("/")).exists()


def test_shared_gate_precedes_business_lock(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from collections.abc import Iterator
    from contextlib import contextmanager

    seen: list[str] = []

    @contextmanager
    def gate(_root: Path) -> Iterator[None]:
        seen.append("gate")
        yield
        seen.append("gate-release")

    @contextmanager
    def lock(_root: Path) -> Iterator[None]:
        assert seen == ["gate"]
        seen.append("business")
        yield
        seen.append("business-release")

    monkeypatch.setattr(helper_gate, "shared", gate)
    monkeypatch.setattr(mod, "mutation_lock", lock)
    call(root, request())
    assert seen == ["gate", "business", "business-release", "gate-release"]


def test_reviewed_hash_is_compared_to_actual_identity(root: Path) -> None:
    value = request()
    value["expected_identity"]["bundle_sha256"] = "b" * 64
    with pytest.raises(mod.ScopeError, match="ACTUAL_IDENTITY_CHANGED"):
        call(root, value)


def reviewed_tree(root: Path) -> dict[str, Any]:
    names = {
        "deploy/remote/guest.py",
        "deploy/remote/core.py",
        "deploy/p4/release_business.py",
        "deploy/maintenance/helper_gate.py",
        *(f"deploy/p4/fixture_{index}.py" for index in range(74)),
    }
    assert len(names) == 78
    data = b"# synthetic reviewed source\n"
    manifest = mod.encoded(
        {"format": 1, "files": {name: helper_update.sha(data) for name in names}}
    )
    expected = {**identity(), "bundle_sha256": helper_update.sha(manifest)}
    tree = root / mod.BUNDLE.lstrip("/")
    for name in names:
        path = tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o444)
    (tree / "bundle-manifest.json").write_bytes(manifest)
    (tree / "bundle-manifest.json").chmod(0o444)
    for path in [tree, *tree.rglob("*")]:
        if path.is_dir():
            path.chmod(0o755)
    installed = root / "etc/campus-meals/remote/identity.json"
    installed.write_bytes(mod.encoded(expected))
    installed.chmod(0o600)
    return expected


def observe_identity(expected: dict[str, Any]) -> dict[str, Any]:
    return {
        "hostname": expected["hostname"],
        "instance_id": expected["instance_id"],
        "addresses": [expected["ip"]],
        "boot_id": "synthetic-boot",
        "containers": {},
    }


def test_installed_manifest_78_files_and_live_observer_contract(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = reviewed_tree(root)
    seen: list[Path] = []

    def observe(actual_root: Path) -> dict[str, Any]:
        seen.append(actual_root)
        return observe_identity(expected)

    monkeypatch.setattr(helper_update, "production_observe", observe)
    assert mod.verified_identity(expected, root) == expected
    assert seen == [root]
    tampered = root / mod.BUNDLE.lstrip("/") / "deploy/remote/core.py"
    tampered.chmod(0o644)
    tampered.write_bytes(b"# changed source\n")
    tampered.chmod(0o444)
    with pytest.raises(helper_update.UpdateError, match="source set or content"):
        mod.verified_identity(expected, root)


def write_override(root: Path, version: str) -> Path:
    path = root / mod.BUNDLE.lstrip("/") / mod.OVERRIDE
    path.write_bytes(
        mod.encoded(
            {
                "services": {
                    "web": {
                        "image": mod.IMAGES[version],
                        "environment": {"APP_VERSION": version},
                    }
                }
            }
        )
    )
    path.chmod(0o600)
    return path


def test_actual_release_replace_override_allows_revoke_and_next_rollback(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = reviewed_tree(root)
    original = credentials(root).read_bytes()
    monkeypatch.setattr(
        helper_update, "production_observe", lambda _: observe_identity(expected)
    )
    live = {
        "image": mod.IMAGES[mod.VERSIONS["rollback"]],
        "version": mod.VERSIONS["rollback"],
        "role": expected["role"],
    }
    monkeypatch.setattr(mod, "observe_web", lambda _: dict(live))
    guest = Guest(
        GuestContext(
            role=expected["role"],
            root=root,
            inventory_identity=expected,
            run_id="release-fixture-20261210",
            token="a" * 64,
        )
    )
    monkeypatch.setattr(guest, "container", lambda _: {"Id": "same-redis"})
    monkeypatch.setattr(
        guest,
        "snapshot",
        lambda: {
            "image_id": live["image"],
            "version": live["version"],
            "settings_ref": "same-settings",
        },
    )

    def docker(*args: str, mutate: bool = False) -> str:
        if mutate:
            assert args[0] == "compose" and args[-1] == "web"
            path = root / mod.BUNDLE.lstrip("/") / mod.OVERRIDE
            image, version = mod.override_pair(path.read_bytes())
            live.update(image=image, version=version)
        else:
            assert args[:2] == ("image", "inspect")
        return "[]"

    monkeypatch.setattr(guest, "docker", docker)

    def run(value: dict[str, Any]) -> dict[str, Any]:
        value["expected_identity"] = expected
        return mod.run_with_loader(
            value, root, lambda: mod.verified_identity(expected, root), now=NOW
        )

    for operation in ("release", "rollback"):
        active = request()
        active["run_id"] = "scope-fixture-" + operation
        active["scope"]["operation"] = operation
        active["scope"]["version"] = mod.VERSIONS[operation]
        base = {k: v for k, v in active.items() if k != "scope"}
        assert run({**base, "action": "prepare"})["prepared"]
        assert run(active)["activation_confirmed"]
        version = mod.VERSIONS[operation]
        guest.replace(mod.IMAGES[version], version)
        assert run({**base, "action": "revoke"})["original_bytes_restored"]
        assert credentials(root).read_bytes() == original
    assert live["version"] == mod.VERSIONS["rollback"]
    checked = helper_update.checked_tree(root, mod.BUNDLE, expected["bundle_sha256"])
    assert (
        checked[mod.OVERRIDE]
        == (root / mod.BUNDLE.lstrip("/") / mod.OVERRIDE).read_bytes()
    )
    helper_update.validate_release_override(checked[mod.OVERRIDE])


@pytest.mark.parametrize(
    "tamper",
    [
        "extra-file",
        "partial-tmp",
        "source",
        "manifest",
        "extra-key",
        "wrong-pair",
        "duplicate-key",
        "symlink",
        "hardlink",
        "directory",
        "mode",
        "owner",
        "runtime-image",
        "runtime-version",
        "runtime-role",
    ],
)
def test_override_never_weakens_source_permissions_or_running_binding(
    root: Path, monkeypatch: pytest.MonkeyPatch, tamper: str
) -> None:
    if tamper in {"mode", "owner", "symlink"} and os.name == "nt":
        pytest.skip("Real POSIX mode, owner and symlink checks run on Linux")
    expected = reviewed_tree(root)
    version = mod.VERSIONS["release"]
    path = write_override(root, version)
    live = {"image": mod.IMAGES[version], "version": version, "role": expected["role"]}
    monkeypatch.setattr(mod, "observe_web", lambda _: live)
    tree = path.parent
    if tamper in {"extra-file", "partial-tmp"}:
        (
            tree
            / (
                "extra.json"
                if tamper == "extra-file"
                else "release-override.json.release-next"
            )
        ).write_bytes(b"{}")
    elif tamper in {"source", "manifest"}:
        changed = tree / (
            "deploy/remote/core.py" if tamper == "source" else "bundle-manifest.json"
        )
        changed.chmod(0o644)
        changed.write_bytes(b"{}")
        changed.chmod(0o444)
    elif tamper in {"extra-key", "wrong-pair"}:
        value = json.loads(path.read_bytes())
        if tamper == "extra-key":
            value["services"]["web"]["environment"]["UNREVIEWED"] = "value"
        else:
            value["services"]["web"]["image"] = mod.IMAGES[mod.VERSIONS["rollback"]]
        path.write_bytes(mod.encoded(value))
    elif tamper == "duplicate-key":
        raw = path.read_bytes()
        path.write_bytes(b'{"services":{},' + raw[1:])
    elif tamper == "symlink":
        path.unlink()
        path.symlink_to(root / "etc/campus-meals/remote/identity.json")
    elif tamper == "hardlink":
        os.link(path, root / "override-hardlink")
    elif tamper == "directory":
        path.unlink()
        path.mkdir()
    elif tamper == "mode":
        path.chmod(0o644)
    elif tamper == "owner":
        os.chown(path, 12345, 12345)
    else:
        live[tamper.removeprefix("runtime-")] = "unreviewed"
    with pytest.raises((mod.ScopeError, helper_update.UpdateError)):
        mod.checked_release_tree(root, expected)


def test_override_detects_change_during_running_observation(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = reviewed_tree(root)
    version = mod.VERSIONS["release"]
    write_override(root, version)

    def observe(_: Path) -> dict[str, str]:
        write_override(root, mod.VERSIONS["rollback"])
        return {
            "image": mod.IMAGES[version],
            "version": version,
            "role": expected["role"],
        }

    monkeypatch.setattr(mod, "observe_web", observe)
    with pytest.raises(mod.ScopeError, match="OVERRIDE_CONCURRENT_CHANGE"):
        mod.checked_release_tree(root, expected)


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        "stopped",
        "project",
        "service",
        "user",
        "privileged",
        "numeric-privileged",
        "duplicate-node",
    ],
)
def test_fixed_docker_observation_exports_only_approved_environment_fields(
    monkeypatch: pytest.MonkeyPatch,
    invalid: str | None,
) -> None:
    # A fake os object avoids changing pathlib platform semantics on Windows.
    from types import SimpleNamespace

    monkeypatch.setattr(mod, "os", SimpleNamespace(name="posix", geteuid=lambda: 0))
    version = mod.VERSIONS["release"]
    lines = [
        json.dumps(value)
        for value in [
            mod.IMAGES[version],
            True,
            "campus-meals-edge",
            "web",
            "65534:65534",
            False,
        ]
    ] + ["APP_VERSION=" + version, "APP_NODE=edge-app-01"]
    if invalid == "stopped":
        lines[1] = "false"
    elif invalid in {"project", "service", "user"}:
        lines[{"project": 2, "service": 3, "user": 4}[invalid]] = '"unreviewed"'
    elif invalid == "privileged":
        lines[5] = "true"
    elif invalid == "numeric-privileged":
        lines[5] = "0"
    elif invalid == "duplicate-node":
        lines[6] = "APP_NODE=edge-app-01"

    def run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        assert args == [
            "docker",
            "--host",
            "unix:///var/run/docker.sock",
            "container",
            "inspect",
            "--format",
            mod.WEB_FORMAT,
            "campus-meals-web",
        ]
        assert "{{json .Config.Env}}" not in mod.WEB_FORMAT
        assert "APP_VERSION" in mod.WEB_FORMAT and "APP_NODE" in mod.WEB_FORMAT
        assert kwargs["capture_output"] and not kwargs["check"]
        return subprocess.CompletedProcess(
            args, 0, ("\n".join(lines) + "\n").encode(), b""
        )

    monkeypatch.setattr(subprocess, "run", run)
    if invalid is not None:
        with pytest.raises(mod.ScopeError):
            mod.observe_web(Path("/"))
        return
    assert mod.observe_web(Path("/")) == {
        "image": mod.IMAGES[version],
        "version": version,
        "role": "edge-app-01",
    }
    lines.append("APP_VERSION=duplicate")
    with pytest.raises(mod.ScopeError, match="WEB_OBSERVATION_SHAPE"):
        mod.observe_web(Path("/"))
