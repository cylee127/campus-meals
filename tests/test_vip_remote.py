"""Isolated real staging/files and fake SSH; these tests never contact a guest."""

import io
import json
import os
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from deploy.p7.vip import artifact, pc, stage
from deploy.p7.vip.remote import VipSSH
from deploy.p7.vip.verification import Verifier
from deploy.remote.core import RemoteError, RemoteUncertain
from deploy.remote.transport import SshTransport, prepare_connection
from tests.test_remote_core import inventory_document
from tests.test_vip_lifecycle import Fixture


@pytest.fixture(scope="module")
def bundle():
    return artifact.build(Path.cwd())


def signed(review):
    review["payload_sha256"] = stage.digest(
        {k: v for k, v in review.items() if k != "payload_sha256"}
    )
    return review


def stage_review(inv, manifest):
    role = "edge-app-01"
    node = inv["hosts"][role]
    now = time.time()
    return signed(
        {
            "format": 1,
            "action": "stage",
            "role": role,
            "identity": {
                **{k: node[k] for k in ("vm_id", "hostname", "ip")},
                "network_id": inv["network_id"],
            },
            "protected_vm_ids": inv["protected_vm_ids"],
            "protected_vm_ids_sha256": inv["protected_vm_ids_sha256"],
            "boot_sha256": "b" * 64,
            **{
                k: manifest[k]
                for k in ("bundle_sha256", "archive_sha256", "bootstrap_sha256")
            },
            "operator_reviewed": True,
            "reviewed_epoch": now - 1,
            "expires_epoch": now + 300,
        }
    )


@pytest.fixture
def connection(tmp_path):
    inventory = inventory_document()
    config = prepare_connection(
        inventory,
        tmp_path / "한글 # SSH 설정",
        user="mealsops",
        bastion_host="172.20.1.9",
        identity_file=tmp_path / "absent-private-key",
    )
    calls = []

    def runner(command, **options):
        calls.append((command, options))
        request = json.loads(options["input"])
        return subprocess.CompletedProcess(
            command,
            0,
            json.dumps(
                {
                    "request_id": request["request_id"],
                    "ok": True,
                    "result": {"inspected": True},
                }
            ),
            "",
        )

    transport = SshTransport(
        config, inventory=inventory, enabled=True, timeout=60, runner=runner
    )
    return transport, calls


def test_artifact_is_deterministic_and_contains_no_credentials(bundle):
    archive, manifest = bundle
    again, other = artifact.build(Path.cwd())
    assert archive == again and manifest == other
    assert not manifest["execution_authorized"]
    files = stage.unpack(archive, manifest["archive_sha256"], manifest["bundle_sha256"])
    assert all(stage.filename(n) for n in files)
    assert not any(n.endswith((".env", ".tfvars", ".key")) for n in files)


@pytest.mark.parametrize(
    "kind",
    (
        "parent",
        "absolute",
        "link",
        "hardlink",
        "duplicate",
        "extra",
        "pax",
        "oversized",
        "wrong-hash",
    ),
)
def test_archive_boundary_rejects_unreviewed_members(bundle, kind):
    archive, manifest = bundle
    files = stage.unpack(archive, manifest["archive_sha256"], manifest["bundle_sha256"])
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        info = tarfile.TarInfo(
            {
                "parent": "deploy/../escape.py",
                "absolute": "/escape.py",
                "extra": "deploy/secret.key",
            }.get(kind, next(iter(files)))
        )
        if kind == "link":
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/shadow"
        if kind == "hardlink":
            info.type = tarfile.LNKTYPE
            info.linkname = "/etc/passwd"
        if kind == "pax":
            info.pax_headers = {"path": "/escape.py"}
        if kind == "oversized":
            info.size = stage.LIMIT + 1
        if kind != "oversized":
            tar.addfile(info, io.BytesIO(b""))
    raw = buf.getvalue()
    if kind == "oversized":
        raw = b"0" * (stage.LIMIT + 1)
    with pytest.raises((stage.Rejected, tarfile.TarError)):
        stage.unpack(
            raw,
            "0" * 64 if kind == "wrong-hash" else stage.sha(raw),
            manifest["bundle_sha256"],
        )


@pytest.fixture
def guest(tmp_path, bundle):
    if os.name == "nt":
        pytest.skip("POSIX file ownership and locking run in Linux checks")
    archive, manifest = bundle
    review = stage_review(inventory_document(), manifest)
    for name in ("helper-maintenance.flock", "business-scope-update.lock"):
        path = tmp_path / "var/lib/campus-meals/remote" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        path.chmod(0o600)
    old = tmp_path / "opt/campus-meals/remote/original-helper"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"unchanged")
    live = {k: review[k] for k in ("identity", "boot_sha256")}
    return tmp_path, archive, manifest, review, live, old


def test_real_staging_preserves_helper_and_has_no_service_commands(guest):
    root, archive, manifest, review, live, old = guest
    result = stage.stage(
        review, archive, manifest["bootstrap_sha256"], root=root, observation=live
    )
    assert result["phase"] == "staged" and result["service_changes"] == 0
    tree = stage.attest_bundle(root, manifest["bundle_sha256"])
    assert old.read_bytes() == b"unchanged"
    assert (tree / "deploy/p7/vip/rpc.py").stat().st_mode & 0o777 == 0o600
    with pytest.raises(stage.Rejected):
        stage.stage(
            review, archive, manifest["bootstrap_sha256"], root=root, observation=live
        )
    (tree / "deploy/p7/vip/rpc.py").write_bytes(b"changed")
    with pytest.raises(stage.Rejected):
        stage.attest_bundle(root, manifest["bundle_sha256"])


@pytest.mark.parametrize(
    "bad", ("role", "boot", "expired", "review", "bootstrap", "lock", "linked", "held")
)
def test_staging_rejections_before_upload(guest, bad):
    root, archive, manifest, review, live, old = guest
    source = manifest["bootstrap_sha256"]
    if bad == "role":
        review["role"] = "db-primary"
        signed(review)
    elif bad == "boot":
        live["boot_sha256"] = "c" * 64
    elif bad == "expired":
        review["expires_epoch"] = time.time() - 10
        signed(review)
    elif bad == "review":
        review["operator_reviewed"] = False
        signed(review)
    elif bad == "bootstrap":
        source = "c" * 64
    elif bad == "lock":
        (root / "var/lib/campus-meals/remote/helper-maintenance.json").write_text("{}")
    elif bad == "linked":
        p = root / "opt/campus-meals/vip-tools"
        p.symlink_to(old.parent, target_is_directory=True)
    elif bad == "held":
        with stage.exclusive(root):
            with pytest.raises((OSError, stage.Rejected)):
                stage.stage(review, archive, source, root=root, observation=live)
        return
    with pytest.raises((OSError, stage.Rejected)):
        stage.stage(review, archive, source, root=root, observation=live)
    assert old.read_bytes() == b"unchanged"
    assert not (
        root / "opt/campus-meals/vip-tools" / manifest["bundle_sha256"]
    ).exists()


def test_disabled_vip_transport_is_zero_processes(connection, tmp_path, bundle):
    base, calls = connection
    transport = VipSSH(base, tmp_path / "journal")
    with pytest.raises(RemoteError):
        transport.invoke(
            "edge-app-01",
            "inspect",
            "vip-local-fixture-01",
            bundle[1]["bundle_sha256"],
            {},
        )
    assert calls == [] and not (tmp_path / "journal").exists()


def test_fixed_rpc_command_pinned_connection_and_stdin_only(
    connection, tmp_path, bundle
):
    base, calls = connection
    transport = VipSSH(base, tmp_path / "journal", enabled=True)
    assert transport.invoke(
        "edge-app-01", "inspect", "vip-local-fixture-01", bundle[1]["bundle_sha256"], {}
    ) == {"inspected": True}
    command, options = calls[0]
    assert command[-2] == "edge-app-01"
    assert (
        command[-1]
        == "sudo -n /usr/bin/python3 -I -B "
        + stage.PREFIX
        + "/"
        + bundle[1]["bundle_sha256"]
        + "/deploy/p7/vip/rpc.py"
    )
    assert "-T" in command and "-oForwardAgent=no" in command
    assert "shell" not in options and options["cwd"] == base.config.parent
    assert json.loads(options["input"])["execute"] is False
    assert len(list((tmp_path / "journal").glob("*.json"))) == 1


@pytest.mark.parametrize(
    "bad", ("config", "pins", "manifest", "role", "bundle", "action", "run")
)
def test_changed_settings_or_injected_command_blocks_before_process(
    connection, tmp_path, bundle, bad
):
    base, calls = connection
    transport = VipSSH(base, tmp_path / "journal", enabled=True)
    role, action, run, bhash = (
        "edge-app-01",
        "inspect",
        "vip-local-fixture-01",
        bundle[1]["bundle_sha256"],
    )
    if bad in ("config", "pins", "manifest"):
        path = {
            "config": base.config,
            "pins": base.config.parent / "known_hosts",
            "manifest": base.config.parent / "connection-manifest.json",
        }[bad]
        path.write_text("changed")
    elif bad == "role":
        role = "ops-01"
    elif bad == "bundle":
        bhash = "a;reboot"
    elif bad == "action":
        action = "activate"
    else:
        run = "vip-run;reboot"
    with pytest.raises((RemoteError, stage.Rejected)):
        transport.invoke(role, action, run, bhash, {})
    assert calls == []


@pytest.mark.parametrize(
    "bad", ("timeout", "non-json", "request-id", "exit", "ok", "extra", "write")
)
def test_ambiguous_response_never_retries_and_retains_journal(
    connection, tmp_path, bundle, bad, monkeypatch
):
    base, calls = connection

    def fail(command, **options):
        calls.append((command, options))
        if bad == "timeout":
            raise subprocess.TimeoutExpired(command, 1)
        value = json.loads(options["input"])
        output = {"request_id": value["request_id"], "ok": True, "result": {}}
        if bad == "request-id":
            output["request_id"] = str(uuid4())
        if bad == "ok":
            output["ok"] = False
        if bad == "extra":
            output["secret"] = "withheld"
        if bad == "write":
            import deploy.p7.vip.remote as remote

            monkeypatch.setattr(
                remote,
                "atomic_json",
                lambda *args: (_ for _ in ()).throw(OSError("full")),
            )
        return subprocess.CompletedProcess(
            command,
            255 if bad == "exit" else 0,
            "raw secret" if bad == "non-json" else json.dumps(output),
            "private stderr",
        )

    base.runner = fail
    transport = VipSSH(base, tmp_path / "journal", enabled=True)
    with pytest.raises(RemoteUncertain):
        transport.invoke(
            "edge-app-01",
            "inspect",
            "vip-local-fixture-01",
            bundle[1]["bundle_sha256"],
            {},
        )
    with pytest.raises(RemoteError):
        transport.invoke(
            "edge-app-01",
            "inspect",
            "vip-local-fixture-01",
            bundle[1]["bundle_sha256"],
            {},
        )
    assert len(calls) == 1 and list((tmp_path / "journal").glob("*.json"))
    assert "raw secret" not in next((tmp_path / "journal").glob("*.json")).read_text()


def test_upload_requires_global_ingress_lock_before_process(
    connection, tmp_path, bundle
):
    base, calls = connection
    archive, manifest = bundle
    review = stage_review(base.inventory, manifest)
    gateway = SimpleNamespace(
        token=None,
        operation=None,
        inventory=base.inventory,
        uncertain=False,
        held=False,
    )
    transport = VipSSH(base, tmp_path / "journal", enabled=True)
    with pytest.raises(RemoteError):
        transport.upload(review, archive, gateway)
    assert calls == []


def test_bootstrap_transport_uses_reviewed_source_only(connection, tmp_path, bundle):
    base, calls = connection
    archive, manifest = bundle
    review = stage_review(base.inventory, manifest)
    gateway = SimpleNamespace(
        token="f" * 64,
        operation="ingress",
        inventory=base.inventory,
        uncertain=False,
        held=False,
    )

    def runner(command, **options):
        calls.append((command, options))
        # Run the exact generated bootstrap script, replacing only the staging
        # function after source load so this never creates a real guest tree.
        source = options["input"]
        compiled = compile(source, "local-transport-contract", "exec")
        assert compiled and "namespace['bootstrap']" in source
        prefix = source[: source.index("try:\n")]
        values = {}
        exec(prefix, values)
        request = values["envelope"]
        assert request["review"] == review
        return subprocess.CompletedProcess(
            command,
            0,
            json.dumps(
                {
                    "request_id": request["request_id"],
                    "ok": True,
                    "result": {
                        "status": "PASS",
                        "phase": "staged",
                        "role": "edge-app-01",
                        "bundle_sha256": manifest["bundle_sha256"],
                        "service_changes": 0,
                    },
                }
            ),
            "",
        )

    base.runner = runner
    result = VipSSH(base, tmp_path / "journal", enabled=True).upload(
        review, archive, gateway
    )
    assert (
        result["phase"] == "staged"
        and calls[0][0][-1] == "sudo -n /usr/bin/python3 -I -B -"
    )


def test_posix_dpkg_multiarch_name_round_trip(tmp_path):
    if os.name == "nt":
        pytest.skip("Linux ownership fixture")
    fixture = Fixture(tmp_path)
    original = fixture.backend.run

    def native(args):
        code, text = original(args)
        if args[0] == "dpkg-query":
            text = text.replace("libfixture\t", "libfixture:amd64\t")
        return code, text

    fixture.backend.run = native
    fixture.controller.install(fixture.packet())
    assert fixture.controller.rollback(fixture.rollback_review())["status"] == "PASS"


def job_document():
    now = time.time()
    job = {
        "format": 1,
        "action": "inspect",
        "role": "edge-app-01",
        "run_id": "vip-local-fixture-01",
        "execution_id": "vip-local-attempt-01",
        "bundle_sha256": "a" * 64,
        "payload": {},
        "verification": {},
    }
    job["review"] = {
        "operator_reviewed": True,
        "reviewed_epoch": now - 1,
        "expires_epoch": now + 300,
        "payload_sha256": stage.digest(job),
    }
    return job


def test_pc_default_review_does_not_need_connection_or_credentials(tmp_path):
    path = tmp_path / "job.json"
    path.write_text(json.dumps(job_document()))
    result = subprocess.run(
        [sys.executable, "-m", "deploy.p7.vip.pc", "--job", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert json.loads(result.stdout) == {
        "status": "REVIEW_ONLY",
        "role": "edge-app-01",
        "action": "inspect",
        "ssh_calls": 0,
        "http_calls": 0,
        "mutations": 0,
    }


def test_rollback_restores_before_tls_checks_and_uses_fresh_execution_id(
    tmp_path, monkeypatch
):
    job = job_document()
    job["action"] = "rollback"
    job["verification"] = {"address": "172.20.1.9"}
    job["review"]["payload_sha256"] = stage.digest(
        {k: v for k, v in job.items() if k != "review"}
    )
    calls = []

    class VerificationFixture:
        def __init__(self, *args):
            pass

        def preflight(self, role):
            raise AssertionError("Broken TLS must not block rollback")

        def __call__(self, role):
            calls.append("post-rollback-verification")
            return {"tls": True, "business": True, "sessions": True}

    monkeypatch.setattr(pc, "Verifier", VerificationFixture)
    manifest = tmp_path / "connection-manifest.json"
    manifest.write_text(json.dumps({"bastion_host": "172.20.1.9"}))

    def invoke(role, action, run_id, *args):
        assert action == "rollback" and run_id == job["run_id"]
        calls.append("original-installation-rollback")
        return {"status": "PASS"}

    transport = SimpleNamespace(
        connection=SimpleNamespace(
            config=tmp_path / "ssh.conf", verify_settings=lambda: None
        ),
        invoke=invoke,
    )
    gateway = SimpleNamespace(run_id=job["execution_id"])

    def operate(g, role, action, invoke, verify):
        assert g.run_id != job["run_id"]
        result = invoke()
        verify(role)
        return result

    monkeypatch.setattr(pc.coordination, "operate", operate)
    assert (
        pc.execute(job, gateway, transport, tmp_path / "ca", None)["status"] == "PASS"
    )
    assert calls == ["original-installation-rollback", "post-rollback-verification"]


@pytest.mark.parametrize("bad", ("changed", "expired", "unreviewed"))
def test_pc_job_requires_fresh_unchanged_explicit_review(bad):
    job = job_document()
    if bad == "changed":
        job["role"] = "edge-app-02"
    elif bad == "expired":
        job["review"]["expires_epoch"] = time.time() - 1
    else:
        job["review"]["operator_reviewed"] = False
    with pytest.raises(RemoteError):
        pc.validate(job, time.time())


@pytest.mark.parametrize(
    "bad", ("preflight", "login", "cancel", "session", "tls", "none")
)
def test_verifier_uses_actual_helper_receipt_and_never_invents_success(
    tmp_path, bad, monkeypatch
):
    ca = tmp_path / "ca"
    ca.write_bytes(b"fixture-ca")
    calls = []

    def request(role, action, payload, **kwargs):
        calls.append((role, action, payload, kwargs))
        if action == "release.business_preflight":
            return {
                "status": "FAIL" if bad == "preflight" else "PASS",
                "role": role,
                "version": payload["version"],
                "scope_validated": True,
            }
        if bad in ("login", "session"):
            raise RemoteUncertain("guest login/logout failed")
        return {
            "status": "PASS",
            "role": role,
            "version": payload["version"],
            "created_orders": 1,
            "idempotent_retries": 1,
            "cancelled_orders": 0 if bad == "cancel" else 1,
            "cancellation_confirmed": True,
            "inventory_consistent": True,
        }

    gateway = SimpleNamespace(request=request)
    config = {
        "address": "172.20.1.9",
        "ports": {"edge-app-01": 443, "edge-app-02": 8443},
        "ca_sha256": stage.sha(ca.read_bytes()),
        "settings_refs": {"edge-app-01": "a" * 64, "edge-app-02": "b" * 64},
        "version": "p4-" + "a" * 16,
        "business_authorized": True,
    }
    verifier = Verifier(gateway, config, ca)

    def tls(role):
        if bad == "tls":
            raise RemoteError("TLS failure")
        return True

    monkeypatch.setattr(verifier, "tls", tls)
    if bad == "none":
        verifier.preflight("edge-app-01")
        assert verifier("edge-app-01") == {
            "tls": True,
            "business": True,
            "sessions": True,
        }
        assert calls[-1][3] == {"mutate": True}
    else:
        with pytest.raises((RemoteError, RemoteUncertain)):
            verifier.preflight("edge-app-01")
            verifier("edge-app-01")
        if bad in ("preflight", "tls"):
            assert not any(c[1] == "release.business" for c in calls)
