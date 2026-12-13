"""Exercise the real adapter's guards with a fake Docker subprocess boundary."""

import copy
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from deploy.p4.release import ReleaseError
from deploy.p4.release_runtime import ROLES, LocalDockerBackend

RUN = "cm-release-" + "a" * 12
NETWORK = "1" * 64
OLD = "sha256:" + "a" * 64
NEW = "sha256:" + "b" * 64
VERSION = "p4-" + "a" * 16
NEW_VERSION = "p4-" + "b" * 16
SCHEMA = "c" * 64


class DockerBoundary:
    def __init__(self, folder: Path) -> None:
        self.calls: list[list[str]] = []
        self.fail_next_up = False
        self.failing_payload = "synthetic-private-output-must-stay-hidden"
        self.network: dict[str, Any] = {
            "Id": NETWORK,
            "Name": RUN + "-network",
            "Internal": True,
            "Driver": "bridge",
            "Labels": {"campus-meals.release": RUN},
        }
        self.rows: dict[str, dict[str, Any]] = {}
        self.specs: dict[str, dict[str, Any]] = {}
        apps: dict[str, Any] = {}
        ingresses: dict[str, Any] = {}
        self.manifest: dict[str, Any] = {
            "format": 1,
            "version": NEW_VERSION,
            "source_sha256": "b" * 64,
            "image_id": NEW,
            "repo_digests": [],
            "schema_sha256": SCHEMA,
            "settings_sha256": {},
        }
        for i, role in enumerate(ROLES, start=11):
            name = RUN + "-" + role
            ip = f"10.42.0.{i}"
            compose = folder / f"{role}.json"
            env = folder / f"{role}.env"
            compose.write_text("fixture compose metadata", encoding="utf-8")
            env.write_text("SYNTHETIC_SETTING=test\n", encoding="utf-8")
            self.rows[name] = self.row(role, str(i) * 32, ip)
            apps[role] = {
                "container": name,
                "container_id": self.rows[name]["Id"],
                "ip": ip,
                "image_id": OLD,
                "version": VERSION,
                "settings_path": compose.name,
                "env_path": env.name,
                "settings_sha256": hashlib.sha256(
                    compose.read_bytes() + b"\0" + env.read_bytes()
                ).hexdigest(),
            }
            self.manifest["settings_sha256"][role + "/compose"] = hashlib.sha256(
                compose.read_bytes()
            ).hexdigest()
            self.manifest["settings_sha256"][role + "/env"] = hashlib.sha256(
                env.read_bytes()
            ).hexdigest()
            self.specs[role] = {
                "services": {
                    "web": {
                        "image": OLD,
                        "container_name": name,
                        "hostname": "campus-meals-" + role,
                        "labels": {
                            "campus-meals.release": RUN,
                            "campus-meals.role": role,
                        },
                        "environment": {"APP_NODE": role, "APP_VERSION": VERSION},
                        "networks": {"fixture": {"ipv4_address": ip}},
                        "read_only": True,
                        "tmpfs": ["/tmp"],
                        "cap_drop": ["ALL"],
                        "security_opt": ["no-new-privileges:true"],
                        "command": ["gunicorn", "app:create_app()"],
                    }
                },
                "networks": {
                    "fixture": {"name": self.network["Name"], "external": True}
                },
            }
            ingress = RUN + "-ingress-" + role
            self.rows[ingress] = self.row(
                role, "3" + str(i) * 31 + "3", f"10.42.0.{i + 10}"
            )
            config = folder / f"{role}-nginx.conf"
            config.write_text("events {} http {}", encoding="utf-8")
            ingresses[role] = {
                "container": ingress,
                "container_id": self.rows[ingress]["Id"],
                "config_path": config.name,
            }
        client = RUN + "-client"
        self.rows[client] = self.row("client", "5" * 64, "10.42.0.30")
        self.document: dict[str, Any] = {
            "format": 1,
            "scope": "local-release-fixture",
            "run_id": RUN,
            "apps": apps,
            "ingresses": ingresses,
            "network_id": NETWORK,
            "schema_sha256": SCHEMA,
            "schema_live_sha256": "d" * 64,
            "data_probe": {
                "container": client,
                "command": ["python", "/fixture/release_fixture_client.py", "snapshot"],
            },
        }
        self.path = folder / "inventory.json"
        self.save()

    def save(self) -> None:
        self.path.write_text(json.dumps(self.document), encoding="utf-8")

    @staticmethod
    def row(role: str, identity: str, ip: str) -> dict[str, Any]:
        return {
            "Id": identity,
            "Image": OLD,
            "HostConfig": {
                "Privileged": False,
                "PortBindings": {},
                "NetworkMode": NETWORK,
            },
            "Config": {
                "Labels": {"campus-meals.release": RUN},
                "Hostname": "campus-meals-" + role,
                "Env": ["APP_NODE=" + role, "APP_VERSION=" + VERSION],
            },
            "NetworkSettings": {
                "Networks": {RUN + "-network": {"NetworkID": NETWORK, "IPAddress": ip}}
            },
        }

    def run(
        self, command: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        assert command[:3] == ["docker", "--context", "desktop-linux"]
        args = command[3:]
        self.calls.append(args)
        payload: Any
        if args[:2] == ["network", "inspect"]:
            payload = [self.network]
        elif args[:2] == ["container", "inspect"]:
            payload = [self.rows[args[2]]]
        elif args[:2] == ["container", "ls"]:
            name = (
                args[args.index("--filter") + 1]
                .removeprefix("name=^/")
                .removesuffix("$")
            )
            return subprocess.CompletedProcess(
                command, 0, self.rows.get(name, {}).get("Id", ""), ""
            )
        elif args[:2] == ["image", "inspect"]:
            payload = [
                {
                    "Id": args[2],
                    "Config": {"Labels": {"campus-meals.source-sha256": "b" * 64}},
                }
            ]
        elif args[0] == "compose":
            role = args[args.index("-p") + 1].removeprefix(RUN + "-")
            if "config" in args:
                payload = self.specs[role]
            else:
                assert args[-1] == "web" and "--no-deps" in args
                name = self.document["apps"][role]["container"]
                if self.fail_next_up:
                    self.fail_next_up = False
                    self.rows.pop(name)
                    return subprocess.CompletedProcess(
                        command, 1, self.failing_payload, self.failing_payload
                    )
                row = self.row(role, "9" * 64, self.document["apps"][role]["ip"])
                row["Image"] = kwargs["env"]["RELEASE_IMAGE"]
                row["Config"]["Env"] = [
                    "APP_NODE=" + role,
                    "APP_VERSION=" + kwargs["env"]["APP_VERSION"],
                ]
                self.rows[name] = row
                payload = {}
        elif args[0] == "exec":
            payload = {
                "schema_sha256": SCHEMA,
                "schema_live_sha256": "d" * 64,
                "inventory_mismatches": 0,
            }
        else:
            raise AssertionError("Unexpected fake Docker operation")
        return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")

    def mutations(self) -> list[list[str]]:
        return [args for args in self.calls if args[0] == "compose" and "up" in args]


@pytest.fixture
def adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[LocalDockerBackend, DockerBoundary]:
    boundary = DockerBoundary(tmp_path)
    monkeypatch.setattr(subprocess, "run", boundary.run)
    return LocalDockerBackend(boundary.path), boundary


def test_valid_fixture_preflight_only_reads_owned_local_resources(
    adapter: tuple[LocalDockerBackend, DockerBoundary],
) -> None:
    backend, boundary = adapter
    backend.preflight(boundary.manifest)
    assert boundary.mutations() == []
    assert len([call for call in boundary.calls if call[0] == "compose"]) == 2


@pytest.mark.parametrize(
    "field,value",
    [
        ("scope", "production"),
        ("run_id", "another-project"),
        ("network_id", "network-name"),
    ],
)
def test_inventory_rejection_happens_before_any_docker_call(
    adapter: tuple[LocalDockerBackend, DockerBoundary], field: str, value: str
) -> None:
    _, boundary = adapter
    boundary.document[field] = value
    boundary.save()
    boundary.calls.clear()
    with pytest.raises(ReleaseError):
        LocalDockerBackend(boundary.path)
    assert boundary.calls == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("Internal", False),
        ("Driver", "host"),
        ("Labels", {"campus-meals.release": "unrelated"}),
    ],
)
def test_network_is_rechecked_before_preflight(
    adapter: tuple[LocalDockerBackend, DockerBoundary], field: str, value: Any
) -> None:
    backend, boundary = adapter
    boundary.network[field] = value
    with pytest.raises(ReleaseError):
        backend.preflight(boundary.manifest)
    assert boundary.mutations() == []


@pytest.mark.parametrize(
    "failure", ["label", "network", "identity", "role", "ip", "image", "settings"]
)
def test_changed_application_identity_or_settings_refuses_preflight(
    adapter: tuple[LocalDockerBackend, DockerBoundary], failure: str
) -> None:
    backend, boundary = adapter
    name = boundary.document["apps"][ROLES[0]]["container"]
    row = boundary.rows[name]
    if failure == "label":
        row["Config"]["Labels"]["campus-meals.release"] = "unrelated"
    elif failure == "network":
        next(iter(row["NetworkSettings"]["Networks"].values()))["NetworkID"] = "0" * 64
    elif failure == "identity":
        row["Id"] = "0" * 64
    elif failure == "role":
        row["Config"]["Hostname"] = "unrelated-vm"
    elif failure == "ip":
        next(iter(row["NetworkSettings"]["Networks"].values()))["IPAddress"] = (
            "10.42.0.99"
        )
    elif failure == "image":
        row["Image"] = NEW
    else:
        backend.file(backend.apps[ROLES[0]]["env_path"]).write_text(
            "changed", encoding="utf-8"
        )
    with pytest.raises(ReleaseError):
        backend.preflight(boundary.manifest)
    assert boundary.mutations() == []


@pytest.mark.parametrize(
    "field,value",
    [
        (
            "volumes",
            [
                {
                    "source": "/var/run/docker.sock",
                    "target": "/var/run/docker.sock",
                    "type": "bind",
                }
            ],
        ),
        ("cap_add", ["SYS_ADMIN"]),
        ("pid", "host"),
        ("ipc", "host"),
        ("devices", ["/dev/sda"]),
        ("privileged", True),
        ("ports", ["80:80"]),
        ("depends_on", {"db": {"condition": "service_started"}}),
        ("networks", {"external-service": {}}),
        ("read_only", False),
    ],
)
def test_unsafe_compose_settings_are_rejected_before_container_recreation(
    adapter: tuple[LocalDockerBackend, DockerBoundary], field: str, value: Any
) -> None:
    backend, boundary = adapter
    boundary.specs[ROLES[0]]["services"]["web"][field] = value
    with pytest.raises(ReleaseError):
        backend.preflight(boundary.manifest)
    assert boundary.mutations() == []


def test_candidate_schema_and_settings_must_match_before_replacement(
    adapter: tuple[LocalDockerBackend, DockerBoundary],
) -> None:
    backend, boundary = adapter
    for field in ("schema_sha256", "settings_sha256"):
        candidate = copy.deepcopy(boundary.manifest)
        candidate[field] = "0" * 64 if field == "schema_sha256" else {"wrong": "0" * 64}
        with pytest.raises(ReleaseError):
            backend.preflight(candidate)
    assert boundary.mutations() == []


def test_input_and_settings_archive_cannot_escape_fixture(
    adapter: tuple[LocalDockerBackend, DockerBoundary], tmp_path: Path
) -> None:
    backend, _ = adapter
    outside = tmp_path.parent / f"outside-{tmp_path.name}.env"
    outside.write_text("outside fixture", encoding="utf-8")
    with pytest.raises(ReleaseError):
        backend.file(str(outside))
    destination = tmp_path.parent / f"archive-{tmp_path.name}"
    with pytest.raises(ReleaseError):
        backend.archive_settings(destination)
    assert not destination.exists()


def test_partial_compose_failure_can_restore_only_its_owned_replacement(
    adapter: tuple[LocalDockerBackend, DockerBoundary],
) -> None:
    backend, boundary = adapter
    backend.preflight(boundary.manifest)
    boundary.fail_next_up = True
    with pytest.raises(ReleaseError) as error:
        backend.replace(ROLES[0], NEW, NEW_VERSION)
    assert boundary.failing_payload not in str(error.value)
    assert ROLES[0] in backend.pending_replacement
    backend.replace(ROLES[0], OLD, VERSION)
    assert backend.snapshot(ROLES[0])["image_id"] == OLD
    assert not backend.pending_replacement
    assert len(boundary.mutations()) == 2


def test_recovery_refuses_a_name_claimed_by_another_owner(
    adapter: tuple[LocalDockerBackend, DockerBoundary],
) -> None:
    backend, boundary = adapter
    boundary.fail_next_up = True
    with pytest.raises(ReleaseError):
        backend.replace(ROLES[0], NEW, NEW_VERSION)
    name = backend.apps[ROLES[0]]["container"]
    boundary.rows[name] = boundary.row(ROLES[0], "8" * 64, backend.apps[ROLES[0]]["ip"])
    boundary.rows[name]["Config"]["Labels"]["campus-meals.release"] = "different-owner"
    with pytest.raises(ReleaseError, match="ownership"):
        backend.replace(ROLES[0], OLD, VERSION)
    assert len(boundary.mutations()) == 1
