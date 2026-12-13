"""Only synthetic guest trees are changed; no SSH, real Docker or credentials."""

import copy
import io
import json
import os
import stat
import tarfile
from contextlib import contextmanager
from pathlib import Path

import pytest

from deploy.maintenance import helper_update as update


def bundle(version):
    files = {
        "deploy/remote/guest.py": f"# synthetic guest {version}\n".encode(),
        "deploy/remote/core.py": f"# synthetic core {version}\n".encode(),
        "deploy/maintenance/helper_gate.py": b"# synthetic reviewed gate\n",
    }
    manifest = (
        json.dumps(
            {"format": 1, "files": {k: update.sha(v) for k, v in files.items()}},
            sort_keys=True,
        )
        + "\n"
    ).encode()
    files["bundle-manifest.json"] = manifest
    return files, update.sha(manifest), pack(files)


def pack(files, transform=None):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for name, content in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            entry.mode = 0o444
            entry.uid = entry.gid = 0
            if transform:
                transform(entry)
            archive.addfile(entry, io.BytesIO(content))
    return output.getvalue()


def put(root, name, value, mode=0o600):
    path = root / name.lstrip("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
    path.chmod(mode)
    return path


@pytest.fixture
def case(tmp_path, monkeypatch):
    old_files, old_hash, _ = bundle("old")
    new_files, new_hash, archive = bundle("new")
    root = tmp_path / "guest"
    root.mkdir()
    identity = {
        "role": "edge-app-01",
        "account_id": "11111111-1111-4111-8111-111111111111",
        "zone_id": "22222222-2222-4222-8222-222222222222",
        "network_id": "33333333-3333-4333-8333-333333333333",
        "vm_id": "44444444-4444-4444-8444-444444444444",
        "instance_id": "44444444-4444-4444-8444-444444444444",
        "hostname": "campus-meals-edge-app-01",
        "ip": "10.42.0.11",
        "bundle_sha256": old_hash,
    }
    for name, content in old_files.items():
        put(root, update.TREE + "/" + name, content, 0o444)
    put(root, update.IDENTITY, identity)
    put(
        root,
        update.CREDENTIALS,
        {
            "format": 1,
            "synthetic_student": {
                "id": 1,
                "username": "synthetic",
                "password": "synthetic-only-value",
                "synthetic": True,
            },
            "authorizations": {},
        },
    )
    put(
        root,
        update.REFERENCES + "/" + "1" * 64 + ".json",
        {"original": "private-reference"},
    )
    put(root, "/etc/campus-meals/ingress/nginx.conf", b"synthetic ingress")
    put(root, "/opt/campus-meals/p4/edge.yaml", b"synthetic compose")
    put(root, "/home/mealsops/.ssh/authorized_keys", b"synthetic public key")
    request = {
        "format": 1,
        "action": "inspect",
        "run_id": "helper-update-synthetic-20261210",
        "expected_identity": identity,
        "old_bundle_sha256": old_hash,
        "new_bundle_sha256": new_hash,
        "archive_sha256": update.sha(archive),
    }
    observed = {
        "hostname": identity["hostname"],
        "instance_id": identity["instance_id"],
        "addresses": [identity["ip"]],
        "boot_id": "synthetic-boot",
        "containers": {"synthetic": "original|running"},
    }
    events = []

    @contextmanager
    def portable_guard(root, request):
        # The Linux maintenance gate has its own real-filesystem tests. This
        # portable fixture records the fence without calling OS flock on Windows.
        marker = root / "var/lib/campus-meals/remote/helper-maintenance.json"
        if request["action"] == "inspect":
            yield
            return
        if request["action"] == "stage":
            if marker.exists():
                raise update.UpdateError("Existing synthetic hold")
            put(
                root,
                "/var/lib/campus-meals/remote/helper-maintenance.json",
                {"run_id": request["run_id"]},
            )
            events.append("hold-created")
        else:
            assert json.loads(marker.read_text())["run_id"] == request["run_id"]
        yield

    monkeypatch.setattr(update, "maintenance_guard", portable_guard)
    value = {
        "root": root,
        "request": request,
        "archive": archive,
        "observed": observed,
        "events": events,
        "old_files": old_files,
        "new_files": new_files,
    }

    def run(action, **changes):
        document = {**copy.deepcopy(request), "action": action, **changes}
        return update.execute(
            document,
            archive if action in {"inspect", "stage"} else None,
            root=root,
            observer=lambda _: copy.deepcopy(observed),
        )

    value["run"] = run
    return value


def state(case):
    return case["root"] / update.STATE.lstrip("/") / case["request"]["run_id"]


def active_tree(case):
    return case["root"] / update.TREE.lstrip("/")


def protected(case):
    return update.protected_files(
        case["root"], case["request"]["expected_identity"]["role"]
    )


def test_inspection_makes_no_files_or_changes(case):
    before = {
        str(p.relative_to(case["root"])): p.read_bytes()
        for p in case["root"].rglob("*")
        if p.is_file()
    }
    assert case["run"]("inspect")["mutated"] is False
    after = {
        str(p.relative_to(case["root"])): p.read_bytes()
        for p in case["root"].rglob("*")
        if p.is_file()
    }
    assert after == before and case["events"] == []


def test_stage_activate_verify_restore_preserves_originals_and_secrets(case):
    baseline = protected(case)
    identity_bytes = (case["root"] / update.IDENTITY.lstrip("/")).read_bytes()
    assert case["run"]("stage")["phase"] == "staged"
    assert (
        update.checked_tree(
            case["root"], update.TREE, case["request"]["old_bundle_sha256"]
        )
        == case["old_files"]
    )
    assert case["run"]("activate")["phase"] == "active"
    assert case["run"]("verify")["phase"] == "active"
    assert (
        update.checked_tree(
            case["root"], update.TREE, case["request"]["new_bundle_sha256"]
        )
        == case["new_files"]
    )
    assert protected(case) == baseline
    put(
        case["root"],
        update.REFERENCES + "/" + "2" * 64 + ".json",
        {"new": "opaque-reference"},
    )
    assert case["run"]("verify")["phase"] == "active"
    assert case["run"]("restore")["phase"] == "restored"
    assert case["run"]("verify")["phase"] == "restored"
    assert (case["root"] / update.IDENTITY.lstrip("/")).read_bytes() == identity_bytes
    assert (
        update.checked_tree(
            case["root"], update.TREE, case["request"]["old_bundle_sha256"]
        )
        == case["old_files"]
    )
    assert (state(case) / "backup-tree").is_dir()
    assert (state(case) / "retired-tree").is_dir()
    assert (state(case) / "displaced-tree").is_dir()
    assert case["events"] == ["hold-created"]
    for result_action in ["inspect", "verify"]:
        public = json.dumps(case["run"](result_action))
        assert "synthetic-only-value" not in public
        assert "settings_fingerprint" not in public


def release_override():
    return {
        "services": {
            "web": {
                "image": "sha256:" + "a" * 64,
                "environment": {"APP_VERSION": "p4-" + "b" * 16},
            }
        }
    }


def test_existing_c_override_survives_update_and_explicit_restore(case):
    path = put(case["root"], update.TREE + "/release-override.json", release_override())
    original = path.read_bytes()
    baseline = protected(case)
    for action in ("inspect", "stage", "activate", "verify", "restore", "verify"):
        case["run"](action)
        assert path.read_bytes() == original
        assert protected(case) == baseline
        if os.name != "nt":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
    backup = state(case) / "backup-tree/release-override.json"
    assert backup.read_bytes() == original


@pytest.mark.parametrize("change", ["mount", "environment", "image", "version"])
def test_unreviewed_c_override_never_enters_a_candidate(case, change):
    value = release_override()
    web = value["services"]["web"]
    if change == "mount":
        web["volumes"] = ["/:/host"]
    elif change == "environment":
        web["environment"]["DB_NAME"] = "other"
    elif change == "image":
        web["image"] = "mutable:latest"
    else:
        web["environment"]["APP_VERSION"] = "unreviewed"
    put(case["root"], update.TREE + "/release-override.json", value)
    with pytest.raises(update.UpdateError):
        case["run"]("inspect")
    assert not state(case).exists()


def test_changed_override_after_staging_blocks_activation(case):
    path = put(case["root"], update.TREE + "/release-override.json", release_override())
    case["run"]("stage")
    changed = release_override()
    changed["services"]["web"]["image"] = "sha256:" + "c" * 64
    path.write_text(json.dumps(changed))
    with pytest.raises(update.UpdateError):
        case["run"]("activate")


@pytest.mark.parametrize("action", ["activate", "restore"])
def test_repeated_mutation_is_not_silently_retried(case, action):
    case["run"]("stage")
    case["run"]("activate")
    if action == "restore":
        case["run"]("restore")
    with pytest.raises(update.UpdateError):
        case["run"](action)


@pytest.mark.parametrize(
    "mutation", ["vm", "role", "bundle", "hostname", "run", "hash", "extra"]
)
def test_bad_review_is_rejected_before_creating_hold(case, mutation):
    request = copy.deepcopy(case["request"])
    if mutation == "vm":
        request["expected_identity"]["vm_id"] = "not-a-uuid"
    elif mutation == "role":
        request["expected_identity"]["role"] = "db-replica"
    elif mutation == "bundle":
        request["expected_identity"]["bundle_sha256"] = "f" * 64
    elif mutation == "hostname":
        request["expected_identity"]["hostname"] = "another-host"
    elif mutation == "run":
        request["run_id"] = "../../escape"
    elif mutation == "hash":
        request["archive_sha256"] = "bad"
    else:
        request["unexpected"] = "reboot"
    with pytest.raises(update.UpdateError):
        update.execute(
            request,
            case["archive"],
            root=case["root"],
            observer=lambda _: case["observed"],
        )
    assert case["events"] == []


def test_run_identifier_boundary_matches_shared_maintenance_gate(case):
    prefix = "helper-update-"
    longest = prefix + "a" * (64 - len(prefix))
    assert case["run"]("inspect", run_id=longest)["mutated"] is False
    with pytest.raises(update.UpdateError):
        case["run"]("stage", run_id=longest + "a")
    assert case["events"] == []
    assert not state(case).exists()


@pytest.mark.parametrize(
    "drift", ["hostname", "instance_id", "addresses", "boot_id", "containers"]
)
def test_live_drift_blocks_activation_without_replacing_tree(case, drift):
    case["run"]("stage")
    case["observed"][drift] = (
        [] if drift == "addresses" else {} if drift == "containers" else "changed"
    )
    with pytest.raises(update.UpdateError):
        case["run"]("activate")
    assert not (state(case) / "retired-tree").exists()
    assert (
        update.checked_tree(
            case["root"], update.TREE, case["request"]["old_bundle_sha256"]
        )
        == case["old_files"]
    )


@pytest.mark.parametrize(
    "path",
    [
        update.CREDENTIALS,
        update.REFERENCES + "/" + "1" * 64 + ".json",
        "/etc/campus-meals/ingress/nginx.conf",
        "/opt/campus-meals/p4/edge.yaml",
        "/home/mealsops/.ssh/authorized_keys",
    ],
)
def test_protected_content_drift_blocks_activation(case, path):
    case["run"]("stage")
    target = case["root"] / path.lstrip("/")
    if path == update.CREDENTIALS:
        value = json.loads(target.read_text())
        value["synthetic_student"]["password"] = "changed-synthetic"
        target.write_text(json.dumps(value))
    else:
        target.write_bytes(b"changed")
    with pytest.raises((update.UpdateError, ValueError)):
        case["run"]("activate")
    assert not (state(case) / "retired-tree").exists()


def test_active_authorization_prevents_staging(case):
    path = case["root"] / update.CREDENTIALS.lstrip("/")
    value = json.loads(path.read_text())
    value["authorizations"]["other-run"] = {}
    path.write_text(json.dumps(value))
    with pytest.raises(update.UpdateError):
        case["run"]("stage")
    assert not state(case).exists()


@pytest.mark.parametrize(
    "name",
    [
        "release-override.json",
        "release-candidate.conf",
        "deploy/remote/__pycache__/undeclared.cpython-312.pyc",
    ],
)
def test_existing_unreviewed_runtime_files_are_preserved_and_rejected(case, name):
    path = put(case["root"], update.TREE + "/" + name, b"preserve runtime data")
    with pytest.raises(update.UpdateError):
        case["run"]("stage")
    assert path.read_bytes() == b"preserve runtime data"
    assert not state(case).exists()


def test_declared_source_cache_is_retained_privately_but_not_activated(case):
    name = "deploy/remote/__pycache__/guest.cpython-312.pyc"
    original = put(
        case["root"], update.TREE + "/" + name, b"synthetic cache bytes", 0o644
    )
    case["run"]("stage")
    assert original.read_bytes() == b"synthetic cache bytes"
    assert (state(case) / "backup-tree" / name).read_bytes() == b"synthetic cache bytes"
    case["run"]("activate")
    assert (
        state(case) / "retired-tree" / name
    ).read_bytes() == b"synthetic cache bytes"
    assert not (active_tree(case) / name).exists()
    case["run"]("restore")
    assert not (active_tree(case) / name).exists()
    assert (state(case) / "backup-tree" / name).read_bytes() == b"synthetic cache bytes"


def test_installed_cache_bytes_are_bounded_before_backup(case, monkeypatch):
    name = "deploy/remote/__pycache__/guest.cpython-312.pyc"
    path = put(case["root"], update.TREE + "/" + name, b"x" * 1024, 0o644)
    monkeypatch.setattr(update, "MAX_TOTAL", 1000)
    with pytest.raises(update.UpdateError, match="Installed helper tree"):
        case["run"]("stage")
    assert path.read_bytes() == b"x" * 1024
    assert not state(case).exists()


@pytest.mark.parametrize("artifact", ["cache", "identity"])
def test_private_original_byte_corruption_blocks_activation(case, artifact):
    name = "deploy/remote/__pycache__/guest.cpython-312.pyc"
    put(case["root"], update.TREE + "/" + name, b"original cache", 0o644)
    case["run"]("stage")
    target = state(case) / (
        "backup-tree/" + name if artifact == "cache" else "old-identity.json"
    )
    target.chmod(0o600)
    target.write_bytes(
        b"altered cache" if artifact == "cache" else target.read_bytes() + b"\n"
    )
    target.chmod(0o444 if artifact == "cache" else 0o600)
    with pytest.raises(update.UpdateError):
        case["run"]("activate")
    assert not (state(case) / "retired-tree").exists()


@pytest.mark.skipif(os.name == "nt", reason="Requires Linux synthetic fixture UID")
def test_mealsops_owned_authorized_keys_preserved_without_owner_changes(
    case, monkeypatch
):
    import pwd
    from types import SimpleNamespace

    monkeypatch.setattr(pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=1001))
    key = case["root"] / "home/mealsops/.ssh/authorized_keys"
    for path in (key, key.parent, key.parent.parent):
        os.chown(path, 1001, 1001)
    before = protected(case)
    case["run"]("stage")
    case["run"]("activate")
    case["run"]("restore")
    assert protected(case) == before
    assert key.stat().st_uid == 1001
    assert key.read_bytes() == b"synthetic public key"


@pytest.fixture(
    params=[
        ("ops-01", "/etc/campus-meals/observability/admin-password", 472),
        ("edge-app-01", "/etc/campus-meals/p4/runtime-db", 65534),
        ("edge-app-02", "/etc/campus-meals/p4/runtime-db", 65534),
    ]
)
def service_leaf(case, request):
    if os.name == "nt":
        pytest.skip("Requires real Linux service UID/GID and file permissions")
    role, name, owner = request.param
    identity = case["request"]["expected_identity"]
    identity["role"] = role
    identity["hostname"] = "campus-meals-" + role
    case["observed"]["hostname"] = identity["hostname"]
    put(case["root"], update.IDENTITY, identity)
    path = put(case["root"], name, b"synthetic-service-value", 0o400)
    os.chown(path, owner, owner)
    return case, path, owner


def test_service_owned_leaf_survives_complete_update_and_restore(service_leaf):
    case, path, owner = service_leaf
    baseline = protected(case)
    assert case["run"]("inspect")["mutated"] is False
    assert case["events"] == []
    case["run"]("stage")
    case["run"]("activate")
    case["run"]("verify")
    case["run"]("restore")
    assert protected(case) == baseline
    info = path.stat()
    assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (
        owner,
        owner,
        0o400,
    )
    assert path.read_bytes() == b"synthetic-service-value"
    with pytest.raises(update.UpdateError, match="root controlled"):
        update.secure(case["root"], "/" + path.relative_to(case["root"]).as_posix())


@pytest.mark.skipif(os.name == "nt", reason="Requires real Linux UID/GID")
@pytest.mark.parametrize("role", ["edge-app-01", "edge-app-02"])
@pytest.mark.parametrize("gid", [0, 65534])
def test_benchmark_group_preserved_during_update_and_restore(case, role, gid):
    identity = case["request"]["expected_identity"]
    identity["role"] = role
    identity["hostname"] = "campus-meals-" + role
    case["observed"]["hostname"] = identity["hostname"]
    put(case["root"], update.IDENTITY, identity)
    name = "/etc/campus-meals/benchmark/db-password"
    path = put(case["root"], name, b"synthetic", 0o400)
    os.chown(path, 65534, gid)
    baseline = protected(case)
    assert name in baseline
    for action in ("inspect", "stage", "activate", "verify", "restore"):
        case["run"](action)
        assert protected(case) == baseline
    os.chown(path, 65534, 65534 if gid == 0 else 0)
    with pytest.raises(update.UpdateError, match="Original credentials"):
        update.verify_protected(baseline, protected(case))


@pytest.mark.skipif(os.name == "nt", reason="Requires real Linux UID/GID")
@pytest.mark.parametrize(
    ("role", "leaf", "uid", "gid", "mode", "link"),
    [
        ("app-03", "benchmark/db-password", 65534, 0, 0o400, False),
        ("db-primary", "benchmark/db-password", 65534, 0, 0o400, False),
        ("edge-app-01", "p4/runtime-db", 65534, 0, 0o400, False),
        ("edge-app-01", "benchmark/db-password", 65534, 1001, 0o400, False),
        ("edge-app-02", "benchmark/db-password", 1001, 0, 0o400, False),
        ("edge-app-02", "benchmark/db-password", 65534, 0, 0o440, False),
        ("edge-app-01", "benchmark/db-password", 65534, 0, 0o400, True),
    ],
)
def test_legacy_group_is_scoped(case, role, leaf, uid, gid, mode, link):
    name = "/etc/campus-meals/" + leaf
    path = put(case["root"], name, b"synthetic", mode)
    os.chown(path, uid, gid)
    if link:
        os.link(path, path.with_name("unexpected-link"))
    with pytest.raises(update.UpdateError):
        update.protected_path(case["root"], name, role, file=True)


@pytest.mark.parametrize(
    "defect",
    [
        "uid",
        "gid",
        "root-owner",
        "writable",
        "group-readable",
        "world-readable",
        "symlink",
        "hardlink",
        "directory",
        "oversized",
        "ancestor-owner",
        "ancestor-writable",
        "ancestor-link",
        "wrong-role",
        "wrong-path",
    ],
)
def test_service_owned_exception_cannot_expand_trust(service_leaf, defect):
    case, path, owner = service_leaf
    role = case["request"]["expected_identity"]["role"]
    if defect == "uid":
        os.chown(path, 1001, owner)
    elif defect == "gid":
        os.chown(path, owner, 1001)
    elif defect == "root-owner":
        os.chown(path, 0, 0)
    elif defect in {"writable", "group-readable", "world-readable"}:
        path.chmod(
            {"writable": 0o600, "group-readable": 0o440, "world-readable": 0o444}[
                defect
            ]
        )
    elif defect == "symlink":
        path.unlink()
        path.symlink_to(case["root"] / update.IDENTITY.lstrip("/"))
    elif defect == "hardlink":
        os.link(path, case["root"] / "synthetic-hardlink")
    elif defect == "directory":
        path.unlink()
        path.mkdir(mode=0o400)
        os.chown(path, owner, owner)
    elif defect == "oversized":
        path.write_bytes(b"x" * (update.MAX_FILE + 1))
    elif defect == "ancestor-owner":
        os.chown(path.parent, owner, owner)
    elif defect == "ancestor-writable":
        path.parent.chmod(0o770)
    elif defect == "ancestor-link":
        target = path.parent.with_name(path.parent.name + "-original")
        path.parent.rename(target)
        path.parent.symlink_to(target, target_is_directory=True)
    elif defect == "wrong-role":
        role = "db-primary"
    elif defect == "wrong-path":
        path.rename(path.with_name(path.name + "-unreviewed"))
    with pytest.raises(update.UpdateError):
        update.protected_files(case["root"], role)
    assert not state(case).exists()
    assert case["events"] == []


@pytest.mark.skipif(os.name == "nt", reason="Requires real Linux UID/GID")
@pytest.mark.parametrize("metadata", ["uid", "gid"])
def test_protected_fingerprint_binds_ownership(case, monkeypatch, metadata):
    import pwd
    from types import SimpleNamespace

    monkeypatch.setattr(pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=1001))
    baseline = protected(case)
    if metadata == "uid":
        path = case["root"] / "home/mealsops/.ssh/authorized_keys"
        os.chown(path, 1001, 0)
    else:
        path = case["root"] / "etc/campus-meals/ingress/nginx.conf"
        os.chown(path, 0, 1001)
    current = protected(case)
    with pytest.raises(update.UpdateError, match="Original credentials"):
        update.verify_protected(baseline, current)


@pytest.mark.parametrize(
    "point", ["first-rename", "second-rename", "identity", "active-receipt"]
)
def test_partial_activation_stops_then_explicit_restore_recovers(
    case, monkeypatch, point
):
    case["run"]("stage")
    original_rename, original_save = update.os.rename, update.save_state
    calls = []

    def rename(source, target):
        calls.append((Path(source).name, Path(target).name))
        if (
            point == "first-rename"
            and len(calls) == 1
            or point == "second-rename"
            and len(calls) == 2
        ):
            raise OSError("synthetic rename failure")
        return original_rename(source, target)

    def save(path, value):
        if (
            point == "identity"
            and path.name == "identity.json"
            or point == "active-receipt"
            and value.get("status") == "active"
        ):
            raise OSError("synthetic evidence failure")
        return original_save(path, value)

    monkeypatch.setattr(update.os, "rename", rename)
    monkeypatch.setattr(update, "save_state", save)
    with pytest.raises(update.UpdateUncertain):
        case["run"]("activate")
    call_count = len(calls)
    assert call_count == (1 if point == "first-rename" else 2)
    assert (
        case["root"] / "var/lib/campus-meals/remote/helper-maintenance.json"
    ).is_file()
    monkeypatch.setattr(update.os, "rename", original_rename)
    monkeypatch.setattr(update, "save_state", original_save)
    assert case["run"]("restore")["phase"] == "restored"
    assert case["run"]("verify")["phase"] == "restored"
    assert (
        update.checked_tree(
            case["root"], update.TREE, case["request"]["old_bundle_sha256"]
        )
        == case["old_files"]
    )


def test_staging_failure_leaves_live_tree_and_explicit_restoration_can_confirm_it(
    case, monkeypatch
):
    original = update.write_tree

    def fail(root, absolute, files):
        if absolute.endswith("candidate-tree"):
            raise OSError("synthetic staging failure")
        return original(root, absolute, files)

    monkeypatch.setattr(update, "write_tree", fail)
    with pytest.raises(update.UpdateUncertain):
        case["run"]("stage")
    assert (
        update.checked_tree(
            case["root"], update.TREE, case["request"]["old_bundle_sha256"]
        )
        == case["old_files"]
    )
    assert case["run"]("restore")["phase"] == "restored"


def test_backup_corruption_blocks_activation_and_restore(case):
    case["run"]("stage")
    path = state(case) / "backup-tree/deploy/remote/core.py"
    path.chmod(0o600)
    path.write_bytes(b"corrupted")
    path.chmod(0o444)
    with pytest.raises(update.UpdateError):
        case["run"]("activate")
    assert not (state(case) / "retired-tree").exists()


@pytest.mark.parametrize(
    "kind",
    [
        "traversal",
        "absolute",
        "duplicate",
        "symlink",
        "hardlink",
        "mode",
        "owner",
        "secret",
        "oversize",
        "digest",
    ],
)
def test_archive_rejects_unsafe_members(kind):
    files, bundle_hash, _ = bundle("candidate")
    if kind in {"traversal", "absolute", "secret"}:
        files[
            {
                "traversal": "../escape.py",
                "absolute": "/escape.py",
                "secret": "deploy/maintenance/passwords.py",
            }[kind]
        ] = b"x"

    def transform(entry):
        if entry.name != "deploy/remote/guest.py":
            return
        if kind == "duplicate":
            entry.name = "deploy/remote/core.py"
        elif kind == "symlink":
            entry.type = tarfile.SYMTYPE
            entry.linkname = "/etc/shadow"
            entry.size = 0
        elif kind == "hardlink":
            entry.type = tarfile.LNKTYPE
            entry.linkname = "/etc/shadow"
            entry.size = 0
        elif kind == "mode":
            entry.mode = 0o644
        elif kind == "owner":
            entry.uid = 1000
        elif kind == "oversize":
            entry.size = update.MAX_FILE + 1

    if kind == "oversize":
        files["deploy/remote/guest.py"] = b"x" * (update.MAX_FILE + 1)
    data = pack(files, transform)
    with pytest.raises(update.UpdateError):
        update.unpack(
            data, "f" * 64 if kind == "digest" else update.sha(data), bundle_hash
        )


def test_identity_original_bytes_and_partial_files_remain_private(case):
    case["run"]("stage")
    for name in ("before.json", "old-identity.json", "state.json"):
        path = state(case) / name
        assert path.is_file()
        if os.name != "nt":
            assert path.stat().st_mode & 0o777 == 0o600
    assert "synthetic-only-value" not in (state(case) / "before.json").read_text()
    assert json.loads((state(case) / "state.json").read_text())["status"] == "staged"


def test_fixed_read_observer_refuses_nonproduction_root_without_processes(
    case, monkeypatch
):
    monkeypatch.setattr(
        update.subprocess, "run", lambda *args, **kwargs: pytest.fail("No subprocess")
    )
    with pytest.raises(update.UpdateError):
        update.production_observe(case["root"])


@pytest.mark.skipif(
    os.name == "nt",
    reason="Actual Linux flock/root-mode checks run in checks container",
)
def test_real_linux_maintenance_gate_integrates_with_update(case, monkeypatch):
    from deploy.maintenance.helper_gate import begin_hold, exclusive, require_hold

    @contextmanager
    def real_guard(root, request):
        args = (
            root,
            request["run_id"],
            request["expected_identity"],
            request["old_bundle_sha256"],
            request["new_bundle_sha256"],
        )
        with exclusive(root):
            if request["action"] == "stage":
                begin_hold(*args)
            else:
                require_hold(*args)
            yield

    monkeypatch.setattr(update, "maintenance_guard", real_guard)
    case["run"]("stage")
    case["run"]("activate")
    assert case["run"]("verify")["phase"] == "active"
