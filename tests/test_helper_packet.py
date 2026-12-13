"""Public maintenance packets are tested using synthetic source files only."""

import base64
import hashlib
import io
import json
import os
import tarfile
from types import SimpleNamespace

import pytest

from deploy.maintenance import helper_entry as entry
from deploy.maintenance import helper_package as package


def write_source(root, name, data=b"# synthetic public maintenance source\n"):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


@pytest.fixture
def source(tmp_path):
    root = tmp_path / "synthetic-project"
    root.mkdir()
    for name in entry.SOURCES:
        write_source(root, name)
    return root


@pytest.fixture
def packet(source, tmp_path):
    destination = source / ".local" / "test-packet"
    report = package.build(source, destination)
    installed = tmp_path / "synthetic-installed-packet"
    installed.mkdir(mode=0o700)
    with tarfile.open(destination / "campus-meals-maintenance-tools.tar.gz") as archive:
        for member in archive.getmembers():
            data = archive.extractfile(member)
            assert data is not None
            path = write_source(installed, member.name, data.read())
            path.chmod(0o444)
    return installed, report["tool_manifest_sha256"]


def update_manifest(root, transform):
    path = root / "tool-manifest.json"
    value = json.loads(path.read_bytes())
    transform(value)
    path.chmod(0o600)
    data = json.dumps(value, sort_keys=True).encode()
    path.write_bytes(data)
    path.chmod(0o444)
    return hashlib.sha256(data).hexdigest()


def test_local_package_contains_only_fixed_public_sources(source):
    hidden = b"synthetic-never-export-marker"
    write_source(source, ".local/student/password", hidden)
    write_source(source, "terraform.tfvars", hidden)
    write_source(source, "deploy/maintenance/credentials.py", hidden)
    target = source / ".local" / "public-packet"
    result = package.build(source, target)
    assert result["source_files"] == 6
    assert result["installed"] is False and result["ssh_calls"] == 0
    assert result["status"] == "LOCAL_PACKET_ONLY"
    archive_path = target / "campus-meals-maintenance-tools.tar.gz"
    assert (
        result["archive_sha256"]
        == hashlib.sha256(archive_path.read_bytes()).hexdigest()
    )
    with tarfile.open(archive_path) as archive:
        members = archive.getmembers()
        assert {m.name for m in members} == entry.SOURCES | {"tool-manifest.json"}
        for member in members:
            assert member.isfile() and member.mode == 0o444
            assert member.uid == member.gid == member.mtime == 0
            data = archive.extractfile(member)
            assert data is not None and hidden not in data.read()
    encoded = (target / "tool-manifest.json").read_bytes()
    assert result["tool_manifest_sha256"] == hashlib.sha256(encoded).hexdigest()
    assert result["required_installation_path"].endswith(result["tool_manifest_sha256"])


@pytest.mark.parametrize("location", ["outside", "public", "existing"])
def test_package_destination_is_new_project_private_directory(
    source, tmp_path, location
):
    target = {
        "outside": tmp_path / "outside",
        "public": source / "public-packet",
        "existing": source / ".local" / "existing",
    }[location]
    if location == "existing":
        target.mkdir(parents=True)
    with pytest.raises(ValueError):
        package.build(source, target)
    assert not (target / "tool-manifest.json").exists()


def test_missing_source_does_not_publish_partial_packet(source):
    (source / sorted(entry.SOURCES)[0]).unlink()
    destination = source / ".local" / "missing-source"
    with pytest.raises(FileNotFoundError):
        package.build(source, destination)
    assert not destination.exists()


def test_source_change_during_packaging_does_not_create_ready_receipt(
    source, monkeypatch
):
    original = tarfile.TarFile.addfile
    changed = []

    def fault(archive, member, fileobj=None):
        original(archive, member, fileobj)
        if not changed:
            changed.append(True)
            (source / sorted(entry.SOURCES)[0]).write_bytes(
                b"# changed during packing\n"
            )

    monkeypatch.setattr(tarfile.TarFile, "addfile", fault)
    destination = source / ".local" / "changed-source"
    with pytest.raises(ValueError, match="changed during"):
        package.build(source, destination)
    assert not (destination / "preparation.json").exists()


def test_verified_packet_requires_pinned_manifest_and_exact_content(packet):
    root, expected = packet
    result = entry.verify_packet(root, expected)
    assert set(result) == entry.SOURCES
    with pytest.raises(entry.PacketError, match="differs from review"):
        entry.verify_packet(root, "f" * 64)


@pytest.mark.parametrize("expected", ["", "A" * 64, "a" * 63, "a" * 64 + "\n", None])
def test_invalid_manifest_pin_is_rejected(packet, expected):
    with pytest.raises(entry.PacketError):
        entry.verify_packet(packet[0], expected)


@pytest.mark.parametrize("change", ["format", "extra", "missing", "bad_hash"])
def test_incomplete_or_invalid_allowlist_is_rejected_even_when_pinned(packet, change):
    root, _ = packet

    def mutate(value):
        if change == "format":
            value["format"] = True
        elif change == "extra":
            value["files"]["unexpected.py"] = "a" * 64
        elif change == "missing":
            value["files"].pop(sorted(entry.SOURCES)[0])
        else:
            value["files"][sorted(entry.SOURCES)[0]] = "not-a-hash"

    expected = update_manifest(root, mutate)
    with pytest.raises(entry.PacketError):
        entry.verify_packet(root, expected)


def test_tampered_source_is_rejected(packet):
    root, expected = packet
    path = root / sorted(entry.SOURCES)[0]
    path.chmod(0o600)
    path.write_bytes(b"# tampered\n")
    path.chmod(0o444)
    with pytest.raises(entry.PacketError, match="source differs"):
        entry.verify_packet(root, expected)


def test_extra_packet_file_is_rejected(packet):
    root, expected = packet
    write_source(root, ".local/private", b"synthetic-never-export")
    with pytest.raises(entry.PacketError, match="Unexpected"):
        entry.verify_packet(root, expected)


@pytest.mark.parametrize("kind", ["symlink", "junction"])
def test_linked_source_and_ancestors_are_rejected(packet, monkeypatch, kind):
    root, expected = packet
    linked = root / "deploy"
    method = "is_symlink" if kind == "symlink" else "is_junction"
    original = getattr(type(linked), method)
    monkeypatch.setattr(type(linked), method, lambda p: p == linked or original(p))
    with pytest.raises(entry.PacketError, match="Linked"):
        entry.verify_packet(root, expected)


@pytest.mark.parametrize("target", ["source", "manifest"])
def test_hardlinked_packet_files_are_rejected(packet, tmp_path, target):
    root, expected = packet
    name = sorted(entry.SOURCES)[0] if target == "source" else "tool-manifest.json"
    path = root / name
    os.link(path, tmp_path / (target + "-alias"))
    with pytest.raises(entry.PacketError):
        entry.verify_packet(root, expected)


def test_package_rejects_hardlinked_source(source, tmp_path):
    path = source / sorted(entry.SOURCES)[0]
    os.link(path, tmp_path / "source-alias")
    destination = source / ".local" / "hardlinked-source"
    with pytest.raises(ValueError):
        package.build(source, destination)
    assert not destination.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode and ownership semantics")
@pytest.mark.parametrize(
    "target,mode", [("source", 0o644), ("manifest", 0o644), ("parent", 0o777)]
)
def test_packet_permissions_must_be_immutable_and_root_controlled(packet, target, mode):
    root, expected = packet
    path = {
        "source": root / sorted(entry.SOURCES)[0],
        "manifest": root / "tool-manifest.json",
        "parent": root / "deploy",
    }[target]
    path.chmod(mode)
    with pytest.raises(entry.PacketError):
        entry.verify_packet(root, expected)


@pytest.mark.parametrize(
    "tool,action",
    [
        ("initial", "install"),
        ("initial", "remove"),
        ("initial", "release"),
        ("update", "stage"),
        ("update", "activate"),
        ("update", "restore"),
        ("settings", "prepare"),
        ("finalize", "check"),
        ("finalize", "release"),
    ],
)
def test_mutations_require_explicit_execute(tool, action):
    value = {"tool": tool, "request": {"action": action}}
    if tool == "update":
        value["archive_base64"] = None
    if tool == "initial":
        value["archive_base64"] = "AA=="
    with pytest.raises(entry.PacketError, match="explicit reviewed"):
        entry.validate_envelope(value, execute=False)
    assert entry.validate_envelope(value, execute=True) == value


@pytest.mark.parametrize("tool", ["update", "settings"])
@pytest.mark.parametrize("action", ["inspect", "verify"])
def test_read_only_actions_do_not_need_execute(tool, action):
    value = {"tool": tool, "request": {"action": action}}
    if tool == "update":
        value["archive_base64"] = None
    assert entry.validate_envelope(value, execute=False) == value


@pytest.mark.parametrize(
    "value",
    [
        None,
        {},
        {"tool": "ssh", "request": {}},
        {"tool": "settings", "request": {"action": "delete"}},
        {"tool": "settings", "request": {"action": "inspect"}, "password": "forbidden"},
        {"tool": "settings", "request": []},
        {"tool": "update", "request": {"action": "inspect"}, "archive_base64": 5},
    ],
)
def test_invalid_or_unrelated_envelope_rejected(value):
    with pytest.raises(entry.PacketError):
        entry.validate_envelope(value, execute=True)


def test_settings_dispatch_defers_guest_loading_to_locked_loader(monkeypatch, tmp_path):
    from deploy.maintenance import settings_refresh

    calls = []
    request = {"action": "inspect"}
    packet_files = {"gate": "synthetic"}
    guest = object()

    def loader(root, actual, files):
        assert calls == ["gate-owned"]
        assert root == tmp_path and actual == request and files == packet_files
        calls.append("loaded")
        return {"identity": "synthetic"}, guest

    def locked(actual, root, deferred):
        assert calls == [] and root == tmp_path and actual == request
        calls.append("gate-owned")
        assert deferred() == ({"identity": "synthetic"}, guest)
        return {"status": "PASS"}

    monkeypatch.setattr(entry, "runtime_guest", loader)
    monkeypatch.setattr(settings_refresh, "run_with_loader", locked)
    assert entry.dispatch(
        {"tool": "settings", "request": request}, tmp_path, packet_files
    ) == {"status": "PASS"}
    assert calls == ["gate-owned", "loaded"]


def test_update_dispatch_passes_exact_archive_without_shell(monkeypatch, tmp_path):
    from deploy.maintenance import helper_update

    calls = []
    request = {"action": "inspect"}

    def execute(actual, archive, *, root, observer):
        calls.append((actual, archive, root, observer))
        return {"status": "PASS"}

    monkeypatch.setattr(helper_update, "execute", execute)
    assert entry.dispatch(
        {
            "tool": "update",
            "request": request,
            "archive_base64": base64.b64encode(b"synthetic-archive").decode(),
        },
        tmp_path,
        {},
    ) == {"status": "PASS"}
    assert calls == [
        (request, b"synthetic-archive", tmp_path, helper_update.production_observe)
    ]


def test_main_redacts_exception_details_without_reading_request(monkeypatch, capsys):
    monkeypatch.setattr(
        entry.sys, "argv", ["helper_entry.py", "--manifest-sha256", "a" * 64]
    )
    monkeypatch.setattr(entry.sys, "stdin", io.StringIO("synthetic-private-input"))

    def denied():
        raise RuntimeError("synthetic-private-observation")

    monkeypatch.setattr(entry, "os", SimpleNamespace(name="posix", geteuid=denied))
    with pytest.raises(SystemExit) as error:
        entry.main()
    assert error.value.code == 2
    output = capsys.readouterr()
    assert "synthetic-private" not in output.out + output.err
    assert json.loads(output.out) == {
        "status": "STOP",
        "error_type": "RuntimeError",
        "operator_reconciliation_required": True,
    }
    assert entry.sys.stdin.tell() == 0
