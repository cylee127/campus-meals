"""Real local files and locks; synthetic four-guest maintenance, no network."""

from __future__ import annotations

import copy
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest

from deploy.maintenance import helper_finalize as final
from deploy.maintenance import helper_gate as gate
from deploy.maintenance import helper_remote as remote
from deploy.maintenance import helper_update as update
from deploy.maintenance import settings_refresh as refresh
from deploy.p4.release_settings import create_reference, verify_reference


def put(root: Path, name: str, value: Any, mode: int = 0o600) -> Path:
    path = root / name.lstrip("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.chmod(0o600)
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
    path.chmod(mode)
    return path


def bundle(version: str) -> tuple[dict[str, bytes], str, bytes]:
    files = {
        "deploy/remote/guest.py": ("# " + version).encode(),
        "deploy/remote/core.py": b"# fixture",
        "deploy/maintenance/helper_gate.py": b"# fixture gate",
    }
    manifest = json.dumps(
        {
            "format": 1,
            "files": {name: update.sha(content) for name, content in files.items()},
        },
        sort_keys=True,
    ).encode()
    files["bundle-manifest.json"] = manifest
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            member.mode = 0o444
            archive.addfile(member, io.BytesIO(content))
    return files, update.sha(manifest), buffer.getvalue()


class Guest:
    def __init__(self, root: Path, identity: dict[str, Any]):
        self.root, self.identity = root, identity
        self.settings_ref: str | None = None

    def private_snapshot(self) -> dict[str, Any]:
        return {
            "image_id": "sha256:" + "c" * 64,
            "version": "p4-" + "d" * 16,
            "settings_sha256": "e" * 64,
        }

    def prepare_settings_reference(self) -> str:
        return create_reference(
            self.root, self.identity["role"], self.identity, "e" * 64
        )

    def snapshot(self) -> dict[str, Any]:
        verify_reference(
            self.root, self.settings_ref, self.identity["role"], self.identity, "e" * 64
        )
        return {
            "image_id": "sha256:" + "c" * 64,
            "version": "p4-" + "d" * 16,
            "settings_ref": self.settings_ref,
        }


class Lab:
    def __init__(self, base: Path, roles: tuple[str, ...] = final.ROLES):
        old_files, old, _ = bundle("old")
        _, new, self.archive = bundle("new")
        self.roots = {}
        self.observations: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str, str]] = []
        self.attestations: list[str] = []
        cohort, settings = {}, {}
        for index, role in enumerate(roles, 1):
            root = base / role
            root.mkdir()
            self.roots[role] = root
            (root / gate.STATE.lstrip("/")).mkdir(parents=True, mode=0o700)
            identity = {
                "role": role,
                "account_id": "11111111-1111-4111-8111-111111111111",
                "zone_id": "22222222-2222-4222-8222-222222222222",
                "network_id": "33333333-3333-4333-8333-333333333333",
                "vm_id": f"44444444-4444-4444-8444-{index:012d}",
                "instance_id": "fixture-" + role,
                "hostname": "campus-meals-" + role,
                "ip": "10.42.0." + str(index),
                "bundle_sha256": old,
            }
            for name, content in old_files.items():
                put(root, update.TREE + "/" + name, content, 0o444)
            put(root, update.IDENTITY, identity)
            cohort[role] = {
                "format": 1,
                "action": "verify",
                "run_id": "helper-update-finalize-fixture",
                "expected_identity": identity,
                "old_bundle_sha256": old,
                "new_bundle_sha256": new,
                "archive_sha256": update.sha(self.archive),
            }
            self.observations[role] = {
                "hostname": identity["hostname"],
                "instance_id": identity["instance_id"],
                "addresses": [identity["ip"]],
                "boot_id": "synthetic-boot",
                "containers": {"synthetic": "unchanged"},
            }
            if role in refresh.EDGES:
                put(
                    root,
                    update.CREDENTIALS,
                    {
                        "format": 1,
                        "synthetic_student": {
                            "id": 1,
                            "username": "fixture",
                            "password": "synthetic-only",
                            "synthetic": True,
                        },
                        "authorizations": {},
                    },
                )
            if role in refresh.APPLICATIONS:
                previous = (
                    create_reference(root, role, identity, "e" * 64)
                    if role in refresh.EDGES
                    else None
                )
                settings[role] = {
                    "format": 1,
                    "action": "verify",
                    "run_id": cohort[role]["run_id"],
                    "expected_identity": {**identity, "bundle_sha256": new},
                    "expected_image_id": "sha256:" + "c" * 64,
                    "expected_version": "p4-" + "d" * 16,
                    "previous_bundle_sha256": old,
                    "previous_settings_ref": previous,
                }
        self.plan = {
            "format": 1,
            "run_id": "helper-update-finalize-fixture",
            "created_epoch": 900,
            "expires_epoch": 2000,
            "inventory_sha256": "a" * 64,
            "packet_sha256": "f" * 64,
            "cohort": cohort,
            "settings": settings,
            "host_keys": dict.fromkeys(roles, "SHA256:" + "A" * 43),
        }

    def loader(self, request: dict[str, Any]) -> tuple[dict[str, Any], Guest]:
        identity = request["expected_identity"]
        return identity, Guest(self.roots[identity["role"]], identity)

    def attest(self, role: str, plan: dict[str, Any]) -> dict[str, Any]:
        self.attestations.append(role)
        root = self.roots[role]
        identity = json.loads((root / update.IDENTITY.lstrip("/")).read_bytes())
        binding = (
            json.loads((root / gate.MARKER.lstrip("/")).read_bytes())
            if gate.blocked(root)
            else None
        )
        return {
            "identity": identity,
            "inventory_sha256": plan["inventory_sha256"],
            "packet_sha256": plan["packet_sha256"],
            "host_key_pin": plan["host_keys"][role],
            "management_immutable": True,
            "observed_epoch": 1000,
            "maintenance_binding": binding,
        }

    def invoke(
        self, role: str, envelope: dict[str, Any], *, execute: bool
    ) -> dict[str, Any]:
        tool, request = envelope["tool"], envelope["request"]
        action = request["action"]
        assert execute == (action not in {"inspect", "verify", "status"})
        self.calls.append((role, tool, action))
        root = self.roots[role]
        if tool == "update":
            return update.execute(
                request,
                self.archive if action in {"stage", "inspect"} else None,
                root=root,
                observer=lambda _: copy.deepcopy(self.observations[role]),
            )
        if tool == "settings":
            return refresh.run_with_loader(request, root, lambda: self.loader(request))
        return final.run(
            request,
            packet_sha256=self.plan["packet_sha256"],
            root=root,
            observer=lambda _: copy.deepcopy(self.observations[role]),
            loader=self.loader,
            now=lambda: 1000,
        )

    def prepare(self) -> dict[str, Any]:
        for role in final.ROLES:
            request = self.plan["cohort"][role]
            for action in ("stage", "activate", "verify"):
                self.invoke(
                    role,
                    {"tool": "update", "request": {**request, "action": action}},
                    execute=action != "verify",
                )
        for role in refresh.EDGES:
            self.invoke(
                role,
                {
                    "tool": "settings",
                    "request": {**self.plan["settings"][role], "action": "prepare"},
                },
                execute=True,
            )
        return {role: self.finalize(role, "check", {}, {}) for role in final.ROLES}

    def finalize(
        self, role: str, action: str, checks: dict[str, Any], released: dict[str, Any]
    ) -> dict[str, Any]:
        request = remote.finalize_request(self.plan, role, action, checks, released)
        return self.invoke(
            role, {"tool": "finalize", "request": request}, execute=action != "status"
        )


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    return Lab(tmp_path)


def test_finalize_requires_all_checks_and_releases_ops_last(lab: Lab) -> None:
    checks = lab.prepare()
    with pytest.raises(final.FinalizeRejected):
        lab.finalize("ops-01", "release", checks, {})
    released = {}
    for role in final.RELEASE_ORDER:
        result = lab.finalize(role, "release", checks, released)
        assert result["phase"] == "released" and not gate.blocked(lab.roots[role])
        released[role] = result
        assert lab.finalize(role, "status", checks, released) == result
    assert len(released) == 4


@pytest.mark.parametrize(
    "change",
    ["missing-peer", "stale", "wrong-run", "wrong-packet", "forged-own", "extra-field"],
)
def test_inconsistent_peer_receipts_retain_hold(lab: Lab, change: str) -> None:
    checks = lab.prepare()
    if change == "missing-peer":
        checks.pop("db-primary")
    elif change == "stale":
        checks["ops-01"]["verified_epoch"] = 0
    elif change == "wrong-run":
        checks["ops-01"]["run_id"] = "helper-update-wrong-run"
    elif change == "wrong-packet":
        checks["ops-01"]["packet_sha256"] = "b" * 64
    elif change == "forged-own":
        checks["edge-app-02"]["verification_id"] = "1" * 64
    else:
        checks["ops-01"]["unexpected"] = "value"
    with pytest.raises(final.FinalizeRejected):
        lab.finalize("edge-app-02", "release", checks, {})
    assert all(gate.blocked(root) for root in lab.roots.values())


@pytest.mark.parametrize(
    "change", ["credential", "backup", "identity", "container", "reference-journal"]
)
def test_post_check_drift_blocks_release(lab: Lab, change: str) -> None:
    checks = lab.prepare()
    role = "edge-app-02"
    root = lab.roots[role]
    if change == "credential":
        path = root / update.CREDENTIALS.lstrip("/")
        value = json.loads(path.read_bytes())
        value["authorizations"] = {"other": {}}
        put(root, update.CREDENTIALS, value)
    elif change == "backup":
        put(
            root,
            update.STATE
            + "/"
            + lab.plan["run_id"]
            + "/backup-tree/deploy/remote/core.py",
            b"changed",
            0o444,
        )
    elif change == "identity":
        put(root, update.IDENTITY, lab.plan["cohort"][role]["expected_identity"])
    elif change == "container":
        lab.observations[role]["containers"] = {"changed": "new"}
    else:
        path = root / (
            refresh.STATE + "/" + lab.plan["run_id"] + "/receipt.json"
        ).lstrip("/")
        path.unlink()
    with pytest.raises(
        (
            final.FinalizeRejected,
            update.UpdateError,
            refresh.RefreshRejected,
            FileNotFoundError,
        )
    ):
        lab.finalize(role, "release", checks, {})
    assert gate.blocked(root)


def test_duplicate_check_preserves_original_record(lab: Lab) -> None:
    lab.prepare()
    path = lab.roots["ops-01"] / (
        final.STATE + "/" + lab.plan["run_id"] + "/verified.json"
    ).lstrip("/")
    before = path.read_bytes()
    with pytest.raises(final.FinalizeRejected):
        lab.finalize("ops-01", "check", {}, {})
    assert path.read_bytes() == before


def test_post_unlock_fsync_failure_is_uncertain_not_claimed_retained(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    checks = lab.prepare()
    root = lab.roots["edge-app-02"]
    original = gate.sync_directory

    def failed(path: Path) -> None:
        if path == root / gate.STATE.lstrip("/") and not gate.blocked(root):
            raise OSError("synthetic final fsync")
        original(path)

    monkeypatch.setattr(gate, "sync_directory", failed)
    with pytest.raises(final.FinalizeUncertain):
        lab.finalize("edge-app-02", "release", checks, {})
    assert not gate.blocked(root)
    with pytest.raises(FileNotFoundError):
        lab.finalize("edge-app-02", "status", checks, {})
    with pytest.raises(gate.MaintenanceError):
        lab.finalize("edge-app-02", "release", checks, {})
