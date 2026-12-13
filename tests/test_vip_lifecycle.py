"""VIP installer runs only against an isolated filesystem and command recorder."""

import copy
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_DNS, uuid5

import pytest

from deploy.maintenance import helper_gate as gate
from deploy.p7.vip.coordination import operate
from deploy.p7.vip.entry import bundle_digest
from deploy.p7.vip.ingress_patch import LOCAL_OLD, PUBLIC_ANCHOR
from deploy.p7.vip.lifecycle import (
    STEPS,
    UNDO,
    Controller,
    Rejected,
    Uncertain,
    digest,
    validate,
)
from deploy.p7.vip.preparation import prepare
from deploy.p7.vip.system import (
    AUTH,
    CANDIDATE,
    CHECKER,
    FILES,
    KEEPALIVED,
    NGINX,
    LinuxBackend,
    apt_changes,
)
from deploy.remote.core import RemoteUncertain

NOW = dt.datetime(2026, 12, 11, 4, tzinfo=dt.timezone.utc)


def uuid(name: str) -> str:
    return str(uuid5(NAMESPACE_DNS, name))


def review(packet: dict[str, Any]) -> dict[str, Any]:
    packet["review"] = {
        "operator_reviewed": True,
        "payload_sha256": digest({k: v for k, v in packet.items() if k != "review"}),
        "reviewed_epoch": NOW.timestamp(),
        "expires_epoch": NOW.timestamp() + 600,
    }
    return packet


class Fixture:
    def __init__(self, root: Path):
        self.root = root
        self.calls: list[list[str]] = []
        self.installed = {"base-files": "1"}
        self.masked = False
        self.enabled = False
        self.active = False
        self.fail: str | None = None
        self.role = "edge-app-01"
        self.live = {
            "instance_id": uuid(self.role),
            "hostname": "campus-meals-" + self.role,
            "addresses": ["192.0.2.11"],
            "boot_id": "fixture-boot",
            "containers": {"a" * 64: "running-original"},
        }
        self.identity = {
            "vm_id": uuid(self.role),
            "network_id": uuid("network"),
            "hostname": self.live["hostname"],
            "ip": "192.0.2.11",
        }
        self.write(
            "/etc/campus-meals/remote/identity.json", json.dumps(self.identity), 0o600
        )
        for name in AUTH:
            self.write(name, "fixture-auth-never-exported", 0o600)
        self.write(
            NGINX,
            "events {}\nhttp {\n"
            + LOCAL_OLD
            + "\n    server {\n        listen 443 ssl;\n"
            + PUBLIC_ANCHOR
            + "    }\n}\n",
            0o644,
        )
        (root / gate.STATE.lstrip("/")).mkdir(parents=True)
        self.backend = LinuxBackend(
            "vip-local-fixture-01",
            root=root,
            run=self.run,
            observe=lambda _: copy.deepcopy(self.live),
        )
        self.controller = Controller(self.backend, now=NOW.timestamp)

    def write(self, name: str, text: str, mode: int) -> None:
        path = self.root / name.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        path.chmod(mode)

    def run(self, args: list[str]) -> tuple[int, str]:
        self.calls.append(args)
        if self.fail and self.fail in args:
            self.fail = None
            return 7, "SENSITIVE STDERR MUST NOT ESCAPE"
        if args[0] == "dpkg-query":
            return 0, "".join(
                f"{k}\t{v}\tii \n" for k, v in sorted(self.installed.items())
            )
        if args[:2] == ["systemctl", "show"]:
            load = (
                "masked"
                if self.masked
                else ("loaded" if "keepalived" in self.installed else "not-found")
            )
            enabled = (
                "masked-runtime"
                if self.masked
                else (
                    ("enabled" if self.enabled else "disabled")
                    if "keepalived" in self.installed
                    else ""
                )
            )
            return (
                0,
                f"LoadState={load}\nActiveState={'active' if self.active else 'inactive'}\nUnitFileState={enabled}\n",
            )
        if args[:2] == ["systemctl", "mask"]:
            self.masked = True
        elif args[:2] == ["systemctl", "unmask"]:
            self.masked = False
        elif args[:2] == ["systemctl", "disable"]:
            self.enabled = False
        elif args[0] == "apt-get":
            remove = "purge" in args
            names = args[args.index("purge" if remove else "install") + 1 :]
            if "--simulate" in args:
                if remove:
                    return 0, "\n".join(
                        f"Purg {k} [{self.installed[k]}]" for k in names
                    )
                return 0, "\n".join(
                    f"Inst {p.split('=')[0]} ({p.split('=')[1]} Ubuntu:24.04/noble [amd64])"
                    for p in names
                )
            assert self.masked, "package install/purge must never auto-start Keepalived"
            if remove:
                for name in names:
                    self.installed.pop(name)
            else:
                self.installed.update(p.split("=", 1) for p in names)
                self.enabled = True
        elif args[:2] == ["docker", "inspect"]:
            if "{{json .Mounts}}" in args:
                return 0, json.dumps(
                    [
                        {
                            "Source": str(Path(NGINX).parent),
                            "Destination": "/etc/campus-ingress",
                            "RW": False,
                        }
                    ]
                )
            return 0, self.role
        elif args[0] == "ip":
            return 0, '[{"addr_info":[{"local":"192.0.2.11","prefixlen":24}]}]'
        return 0, ""

    def packet(self) -> dict[str, Any]:
        inventory = {
            r: {
                "id": uuid(r),
                "name": "campus-meals-" + r,
                "private_ip": "192.0.2." + str(11 + i),
            }
            for i, r in enumerate(
                ("edge-app-01", "edge-app-02", "db-primary", "db-replica", "ops-01")
            )
        }
        source = {
            "network_id": uuid("network"),
            "source_ref": "isolated-fixture",
            "source_sha256": "a" * 64,
            "observed_utc": NOW.isoformat(),
        }
        allocation = source | {
            "source_kind": "administrator-confirmation",
            "cidr": "192.0.2.0/24",
            "dhcp_ranges": [{"start": "192.0.2.2", "end": "192.0.2.180"}],
            "assigned_ips": [r["private_ip"] for r in inventory.values()],
            "complete_network_allocation": True,
            "exclusive_for_project": True,
        }
        observations = {
            r: source
            | {
                "role": r,
                "vm_id": inventory[r]["id"],
                "private_ip": inventory[r]["private_ip"],
                "identity_verified": True,
                "candidate_vip": "192.0.2.200",
                "interface": "eth0",
                "vip_present": False,
                "keepalived_unit": {"ActiveState": "inactive"},
            }
            for r in ("edge-app-01", "edge-app-02")
        }
        live = self.backend.inspect()
        expected = {k: live[k] for k in ("boot", "containers")}
        expected["packages"] = digest(live["packages"])
        expected.update(
            {k: None if v is None else v["sha256"] for k, v in live["files"].items()}
        )
        protected_ids = [uuid("protected-" + str(i)) for i in range(3)]
        return review(
            {
                "format": 1,
                "run_id": "vip-local-fixture-01",
                "role": self.role,
                "identity": self.identity.copy(),
                "protected_vm_ids": protected_ids,
                "protected_vm_ids_sha256": hashlib.sha256(
                    "\n".join(sorted(protected_ids)).encode("utf-8")
                ).hexdigest(),
                "outputs": {
                    "network_id": {"value": uuid("network")},
                    "candidate_vip": {"value": "192.0.2.200"},
                    "inventory": {"value": inventory},
                },
                "allocation": allocation,
                "observations": observations,
                "mode": "multicast",
                "packages": {"keepalived": "1:2.2.8-1build2", "libfixture": "1.0"},
                "expected": expected,
                "bundle_sha256": bundle_digest(),
            }
        )

    def rollback_review(self) -> dict[str, Any]:
        view = self.controller.inspect()
        return {
            "operator_reviewed": True,
            "binding": view["state"]["binding"],
            "inspection_sha256": view["inspection_sha256"],
            "reviewed_epoch": NOW.timestamp(),
            "expires_epoch": NOW.timestamp() + 600,
        }


@pytest.fixture
def fixture(tmp_path: Path) -> Fixture:
    if os.name == "nt":
        pytest.skip("POSIX modes are verified by the Linux checks container")
    return Fixture(tmp_path)


def test_real_file_snapshot_install_restore_modes_and_no_activation(
    fixture: Fixture,
) -> None:
    packet = fixture.packet()
    before = {k: fixture.backend.record(p) for k, p in FILES.items()}
    result = fixture.controller.install(packet)
    assert result["phase"] == "installed-inactive" and not result["vip_activated"]
    assert not fixture.backend.path(gate.MARKER).exists()
    journal = fixture.backend.load()
    assert journal and journal["completed"] == list(STEPS)
    assert (
        fixture.backend.path(fixture.backend.work + "/journal.json").stat().st_mode
        & 0o777
        == 0o600
    )
    assert fixture.backend.path(CHECKER).stat().st_mode & 0o777 == 0o755
    assert "/ingress-healthz" in fixture.backend.path(NGINX).read_text()
    assert "unicast_" not in fixture.backend.path(KEEPALIVED).read_text()
    assert (
        fixture.controller.rollback(fixture.rollback_review())["phase"] == "rolled-back"
    )
    assert {k: fixture.backend.record(p) for k, p in FILES.items()} == before
    assert fixture.installed == {"base-files": "1"}
    assert not fixture.backend.path(CANDIDATE).exists()
    assert not fixture.backend.path(gate.MARKER).exists()
    assert not any(
        c[0] in ("ssh", "reboot", "shutdown", "terraform")
        or (c[0] == "systemctl" and c[1] in ("start", "restart", "stop", "enable"))
        for c in fixture.calls
    )


@pytest.mark.parametrize("failed", STEPS)
def test_each_interrupted_step_retains_hold_and_supports_explicit_rollback(
    fixture: Fixture, failed: str
) -> None:
    original = fixture.backend.effect

    def interrupt(step: str, state: dict[str, Any]) -> None:
        original(step, state)
        if step == failed:
            raise TimeoutError("lost acknowledgement")

    fixture.backend.effect = interrupt  # type: ignore[method-assign]
    with pytest.raises(Uncertain):
        fixture.controller.install(fixture.packet())
    journal = fixture.backend.load()
    assert journal and journal["pending"] == failed
    assert fixture.backend.path(gate.MARKER).exists()
    fixture.backend.effect = original  # type: ignore[method-assign]
    result = Controller(fixture.backend, now=NOW.timestamp).rollback(
        fixture.rollback_review()
    )
    assert result["status"] == "PASS"


@pytest.mark.parametrize(
    "drift", ("boot_id", "containers", "instance_id", "hostname", "addresses")
)
def test_runtime_drift_blocks_before_package_changes(
    fixture: Fixture, drift: str
) -> None:
    packet = fixture.packet()
    fixture.live[drift] = [] if drift == "addresses" else "changed"
    with pytest.raises(Rejected):
        fixture.controller.install(packet)
    assert not fixture.backend.path(gate.MARKER).exists()
    assert not any(c[0] == "apt-get" and "--simulate" not in c for c in fixture.calls)


@pytest.mark.parametrize(
    "field",
    (
        "exclusive_for_project",
        "complete_network_allocation",
        "dhcp_ranges",
        "source_sha256",
    ),
)
def test_missing_address_proof_blocks_install_not_just_activation(
    fixture: Fixture, field: str
) -> None:
    packet = fixture.packet()
    packet["allocation"].pop(field)
    review(packet)
    with pytest.raises(Rejected):
        fixture.controller.install(packet)
    assert not fixture.backend.path(gate.MARKER).exists()


def test_install_phase_has_no_circular_health_prerequisite(fixture: Fixture) -> None:
    p = fixture.packet()
    assert validate(p, NOW.timestamp())["status"] == "READY_FOR_REVIEW"
    activation = prepare(p["outputs"], p["allocation"], p["observations"], {}, now=NOW)
    assert activation["status"] == "BLOCKED"
    assert "vrrp_communication_not_verified" in activation["blockers"]
    assert "edge-app-01:keepalived_installation_required" in activation["blockers"]


@pytest.mark.parametrize(
    "kind", ("payload", "expired", "unapproved", "protected", "unicast", "extra")
)
def test_review_bindings_fail_closed(fixture: Fixture, kind: str) -> None:
    packet = fixture.packet()
    if kind == "payload":
        packet["packages"]["libfixture"] = "2"
    elif kind == "expired":
        packet["review"]["expires_epoch"] = NOW.timestamp()
    elif kind == "unapproved":
        packet["review"]["operator_reviewed"] = False
    elif kind == "protected":
        packet["protected_vm_ids"][0] = packet["identity"]["vm_id"]
        packet["protected_vm_ids_sha256"] = hashlib.sha256(
            "\n".join(sorted(packet["protected_vm_ids"])).encode("utf-8")
        ).hexdigest()
        review(packet)
    elif kind == "unicast":
        packet["mode"] = "unicast"
        review(packet)
    else:
        packet["extra"] = "not allowed"
        review(packet)
    with pytest.raises(Rejected):
        fixture.controller.install(packet)


def test_new_review_required_for_rollback_and_journal_replay_rejected(
    fixture: Fixture,
) -> None:
    packet = fixture.packet()
    fixture.controller.install(packet)
    rollback = fixture.rollback_review()
    fixture.backend.path(NGINX).write_text("unrelated modification")
    with pytest.raises(Rejected):
        fixture.controller.rollback(rollback)
    with pytest.raises(Rejected):
        fixture.controller.install(packet)


@pytest.mark.parametrize("path", (NGINX, CANDIDATE, CHECKER))
def test_managed_symlinks_are_rejected(fixture: Fixture, path: str) -> None:
    packet = fixture.packet()
    target = fixture.root / "outside"
    target.write_text("keep")
    leaf = fixture.backend.path(path)
    leaf.parent.mkdir(parents=True, exist_ok=True)
    leaf.unlink(missing_ok=True)
    leaf.symlink_to(target)
    with pytest.raises((Rejected, gate.MaintenanceError)):
        fixture.controller.install(packet)
    assert target.read_text() == "keep"


def test_other_maintenance_hold_never_removed(fixture: Fixture) -> None:
    fixture.write(gate.MARKER, '{"kind":"other"}', 0o600)
    with pytest.raises(Rejected):
        fixture.controller.install(fixture.packet())
    assert json.loads(fixture.backend.path(gate.MARKER).read_bytes()) == {
        "kind": "other"
    }


def test_durable_journal_failure_before_install_leaves_only_hold(
    fixture: Fixture,
) -> None:
    def failed(_state: dict[str, Any]) -> None:
        raise OSError("disk full")

    fixture.backend.persist = failed  # type: ignore[method-assign]
    with pytest.raises(Uncertain):
        fixture.controller.install(fixture.packet())
    assert fixture.backend.path(gate.MARKER).exists()
    assert fixture.installed == {"base-files": "1"}


@pytest.mark.parametrize(
    "output",
    (
        "Inst keepalived [old] (new Ubuntu [amd64])",
        "Inst x malformed",
        "Purg x invalid",
    ),
)
def test_unknown_apt_upgrade_or_removal_format_is_rejected(output: str) -> None:
    with pytest.raises(Rejected):
        apt_changes(output)


def test_cli_rejects_activation_and_unreviewed_execution() -> None:
    for args in (("activate",), ("install", "--run-id", "vip-local-fixture-01")):
        result = subprocess.run(
            [sys.executable, "-m", "deploy.p7.vip.entry", *args],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 2


def test_only_fixed_install_and_rollback_steps() -> None:
    assert not any("activate" in step or "restart" in step for step in (*STEPS, *UNDO))


@pytest.mark.parametrize("failed", UNDO)
def test_interrupted_rollback_retains_hold_and_can_be_reconciled(
    fixture: Fixture, failed: str
) -> None:
    fixture.controller.install(fixture.packet())
    approval = fixture.rollback_review()
    original = fixture.backend.effect

    def interrupt(step: str, state: dict[str, Any]) -> None:
        original(step, state)
        if step == failed:
            raise TimeoutError("lost acknowledgement")

    fixture.backend.effect = interrupt  # type: ignore[method-assign]
    with pytest.raises(Uncertain):
        fixture.controller.rollback(approval)
    assert fixture.backend.path(gate.MARKER).exists()
    fixture.backend.effect = original  # type: ignore[method-assign]
    assert fixture.controller.rollback(fixture.rollback_review())["status"] == "PASS"
    with pytest.raises(Rejected):
        fixture.controller.rollback(approval)


def test_candidate_syntax_failure_does_not_replace_original_nginx(
    fixture: Fixture,
) -> None:
    packet = fixture.packet()
    before = fixture.backend.record(NGINX)
    fixture.fail = "/etc/campus-ingress/vip-candidate.conf"
    with pytest.raises(Uncertain):
        fixture.controller.install(packet)
    assert fixture.backend.record(NGINX) == before
    assert fixture.backend.load()["pending"] == "test-nginx-candidate"
    assert fixture.controller.rollback(fixture.rollback_review())["status"] == "PASS"


@pytest.mark.parametrize("remove", (True, False))
def test_apt_simulation_blocks_unreviewed_dependency_effects(
    fixture: Fixture, remove: bool
) -> None:
    fixture.backend.run = lambda args: (
        0,
        "Purg unrelated [1]" if remove else "Inst extra (1 Ubuntu [amd64])",
    )
    with pytest.raises(Rejected):
        fixture.backend.package_plan({"keepalived": "1"}, remove=remove)


@pytest.mark.parametrize(
    "bad", ("ack", "tls", "business", "sessions", "receipt", "none")
)
def test_global_ops_lock_and_real_verification_contract(bad: str) -> None:
    class GatewayFixture:
        held = False

        def ensure_identity(self, role: str) -> None:
            assert role == "edge-app-01"

        @contextmanager
        def exclusive(self, action: str):
            assert action == "ingress"
            self.held = True
            yield
            self.held = False

    gateway = GatewayFixture()

    def invoke() -> dict[str, Any]:
        assert gateway.held
        if bad == "ack":
            raise TimeoutError("lost reply")
        return {
            "status": "FAIL" if bad == "receipt" else "PASS",
            "phase": "installed-inactive",
            "role": "edge-app-01",
        }

    def verify(_role: str) -> dict[str, bool]:
        return {k: k != bad for k in ("tls", "business", "sessions")}

    if bad == "none":
        assert operate(gateway, "edge-app-01", "install", invoke, verify)[
            "ops_ingress_lock_used"
        ]
        assert not gateway.held
    else:
        with pytest.raises(RemoteUncertain):
            operate(gateway, "edge-app-01", "install", invoke, verify)
        assert gateway.held
