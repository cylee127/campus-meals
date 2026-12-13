"""Docker Desktop adapter restricted to explicitly labelled, isolated local fixtures.

The controller is transport-independent. This adapter deliberately has no SSH or
cloud transport; production application needs its own reviewed transport binding.
"""

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from deploy.p4.release import ReleaseError, write_json
from deploy.p4.release_manifest import validate_image_id

ROLES = ("edge-app-01", "edge-app-02")
PROCESS_PROBE = r"""for f in /proc/[0-9]*/stat; do
 p=${f%/stat}; c=$(tr '\000' ' ' < "$p/cmdline" 2>/dev/null) || continue
 case "$c" in
   'nginx: master process '*) role=master ;;
   'nginx: worker process'*) role=worker ;;
   *) continue ;;
 esac
 birth=$(awk '{print $22}' "$f" 2>/dev/null) || continue
 printf '%s %s %s\n' "$role" "${p##*/}" "$birth"
done"""


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class LocalDockerBackend:
    def __init__(self, inventory: Path) -> None:
        self.path = inventory.resolve(strict=True)
        self.root = self.path.parent
        self.document: dict[str, Any] = json.loads(
            self.path.read_text(encoding="utf-8")
        )
        if (
            self.document.get("format") != 1
            or self.document.get("scope") != "local-release-fixture"
        ):
            raise ReleaseError("Only a local release fixture inventory is accepted.")
        self.run_id = self.document["run_id"]
        if not isinstance(self.run_id, str) or not re.fullmatch(
            r"cm-release-[a-f0-9]{12,32}", self.run_id
        ):
            raise ReleaseError("Invalid local fixture identity.")
        if set(self.document.get("apps", {})) != set(ROLES) or set(
            self.document.get("ingresses", {})
        ) != set(ROLES):
            raise ReleaseError(
                "The local fixture must contain exactly two applications and two ingresses."
            )
        self.apps: dict[str, dict[str, Any]] = {
            role: self.document["apps"][role] for role in ROLES
        }
        self.ingresses: dict[str, dict[str, Any]] = {
            role: self.document["ingresses"][role] for role in ROLES
        }
        self.lock_path = self.root / ".release.lock"
        self.ready_timeout = 12.0
        self.drain_timeout = 12.0
        self.pending_replacement: set[str] = set()
        self.network = self.document["network_id"]
        if not re.fullmatch(r"[a-f0-9]{64}", self.network):
            raise ReleaseError("Use the exact local network ID.")
        probe = self.document.get("data_probe", {})
        if probe.get("command") != [
            "python",
            "/fixture/release_fixture_client.py",
            "snapshot",
        ]:
            raise ReleaseError("Only the fixed local read-only data probe is allowed.")
        self.client = probe["container"]
        self.check_network()

    def docker(
        self,
        *arguments: str,
        environment: dict[str, str] | None = None,
        timeout: float = 30,
    ) -> str:
        result = subprocess.run(
            ["docker", "--context", "desktop-linux", *arguments],
            text=True,
            capture_output=True,
            timeout=timeout,
            env={**os.environ, "MSYS_NO_PATHCONV": "1", **(environment or {})},
            encoding="utf-8",
        )
        if result.returncode != 0:
            # Inspect/compose outputs may contain secrets. Keep them out of errors.
            raise ReleaseError(
                f"Local Docker {arguments[0]} failed (exit {result.returncode})."
            )
        return result.stdout

    def file(self, value: str) -> Path:
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = self.root / candidate
        if candidate.is_symlink():
            raise ReleaseError("Release input links are forbidden.")
        resolved = candidate.resolve(strict=True)
        if not resolved.is_relative_to(self.root) or not resolved.is_file():
            raise ReleaseError(
                "Release inputs must remain inside the local fixture directory."
            )
        return resolved

    def check_network(self) -> None:
        net = json.loads(self.docker("network", "inspect", self.network))[0]
        if (
            not net.get("Internal")
            or net.get("Driver") != "bridge"
            or net.get("Labels", {}).get("campus-meals.release") != self.run_id
        ):
            raise ReleaseError(
                "The fixture requires its own labelled internal bridge network."
            )
        self.network_name = net["Name"]

    def container(self, name: str, expected_id: str | None = None) -> dict[str, Any]:
        if not isinstance(name, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]+", name
        ):
            raise ReleaseError("Invalid local container name.")
        row: dict[str, Any] = json.loads(self.docker("container", "inspect", name))[0]
        host = row["HostConfig"]
        if row["Config"].get("Labels", {}).get("campus-meals.release") != self.run_id:
            raise ReleaseError("Container ownership label mismatch.")
        networks = row["NetworkSettings"]["Networks"].values()
        if len(row["NetworkSettings"]["Networks"]) != 1 or {
            net["NetworkID"] for net in networks
        } != {self.network}:
            raise ReleaseError("Container is outside the isolated fixture network.")
        if (
            host.get("Privileged")
            or host.get("PortBindings")
            or host.get("NetworkMode") == "host"
        ):
            raise ReleaseError(
                "Privileged, host-network or published-port containers are forbidden."
            )
        if expected_id is not None and row["Id"] != expected_id:
            raise ReleaseError("Container identity changed outside the release.")
        return row

    def settings(self, role: str) -> str:
        node = self.apps[role]
        compose = self.file(node["settings_path"]).read_bytes()
        environment = self.file(node["env_path"]).read_bytes()
        return hashlib.sha256(compose + b"\0" + environment).hexdigest()

    def snapshot(self, role: str) -> dict[str, Any]:
        node = self.apps[role]
        row = self.container(node["container"], node["container_id"])
        environment = dict(
            value.split("=", 1) for value in row["Config"]["Env"] if "=" in value
        )
        ip = next(iter(row["NetworkSettings"]["Networks"].values()))["IPAddress"]
        if (
            row["Config"]["Hostname"] != f"campus-meals-{role}"
            or environment.get("APP_NODE") != role
            or ip != node["ip"]
        ):
            raise ReleaseError("Application role or IP identity mismatch.")
        if (
            row["Image"] != node["image_id"]
            or environment.get("APP_VERSION") != node["version"]
        ):
            raise ReleaseError(
                "Application image or version differs from the saved inventory."
            )
        if self.settings(role) != node["settings_sha256"]:
            raise ReleaseError("Application settings changed outside the release.")
        return dict(
            image_id=validate_image_id(row["Image"]),
            version=environment["APP_VERSION"],
            settings_sha256=node["settings_sha256"],
        )

    def preflight(self, manifest: dict[str, Any]) -> None:
        self.check_network()
        self.container(self.client)
        addresses = [ipaddress.IPv4Address(node["ip"]) for node in self.apps.values()]
        if len(set(addresses)) != 2 or not all(ip.is_private for ip in addresses):
            raise ReleaseError("Expected two distinct private application addresses.")
        image = json.loads(self.docker("image", "inspect", manifest["image_id"]))[0]
        if (
            image["Id"] != manifest["image_id"]
            or image["Config"].get("Labels", {}).get("campus-meals.source-sha256")
            != manifest["source_sha256"]
        ):
            raise ReleaseError(
                "The candidate image does not match its source manifest."
            )
        if manifest["schema_sha256"] != self.document["schema_sha256"]:
            raise ReleaseError(
                "Schema-changing releases need a separate migration plan."
            )
        actual_settings: dict[str, str] = {}
        for role in self.apps:
            self.snapshot(role)
            node = self.apps[role]
            actual_settings[f"{role}/compose"] = digest(
                self.file(node["settings_path"])
            )
            actual_settings[f"{role}/env"] = digest(self.file(node["env_path"]))
            # Explicitly limit Compose to the web service and its existing network.
            spec = json.loads(
                self.compose(
                    role,
                    "config",
                    "--format",
                    "json",
                    image=node["image_id"],
                    version=node["version"],
                )
            )
            if set(spec.get("services", {})) != {"web"}:
                raise ReleaseError("Release Compose may define only the web service.")
            service = spec["services"]["web"]
            permitted = {
                "image",
                "container_name",
                "hostname",
                "labels",
                "environment",
                "networks",
                "read_only",
                "tmpfs",
                "cap_drop",
                "security_opt",
                "command",
                "entrypoint",
            }
            if set(service) - permitted:
                raise ReleaseError(
                    "Unexpected capabilities, mounts or service settings."
                )
            network_spec = spec.get("networks", {}).get("fixture", {})
            if (
                set(spec.get("networks", {})) != {"fixture"}
                or network_spec.get("name") != self.network_name
                or network_spec.get("external") is not True
                or set(network_spec) - {"name", "external", "ipam"}
                or network_spec.get("ipam") not in (None, {})
                or service.get("entrypoint") is not None
                or set(service.get("networks", {})) != {"fixture"}
                or service["networks"]["fixture"].get("ipv4_address") != node["ip"]
                or not service.get("read_only")
                or service.get("cap_drop") != ["ALL"]
                or service.get("security_opt") != ["no-new-privileges:true"]
                or any(key in spec for key in ("volumes", "secrets", "configs"))
            ):
                raise ReleaseError(
                    "Compose must preserve the isolated network and restricted runtime."
                )
            if (
                service.get("ports")
                or service.get("privileged")
                or service.get("network_mode") == "host"
                or service.get("depends_on")
            ):
                raise ReleaseError("Unsafe application Compose settings.")
            if (
                service.get("container_name") != node["container"]
                or service.get("labels", {}).get("campus-meals.release") != self.run_id
            ):
                raise ReleaseError("Compose does not target the expected application.")
        if manifest["settings_sha256"] != actual_settings:
            raise ReleaseError(
                "The candidate settings manifest differs from the fixture."
            )
        for role in self.ingresses:
            node = self.ingresses[role]
            self.container(node["container"], node["container_id"])
            self.file(node["config_path"])
        self.data()

    def archive_settings(self, destination: Path) -> None:
        if not destination.resolve().is_relative_to(self.root):
            raise ReleaseError(
                "Private settings archives must remain inside the fixture."
            )
        destination.mkdir(mode=0o700, exist_ok=False)
        for role, node in self.apps.items():
            for key in ("settings_path", "env_path"):
                target = destination / f"{role}-{key}"
                shutil.copyfile(self.file(node[key]), target)
                target.chmod(0o600)

    def config(self, role: str) -> str:
        node = self.ingresses[role]
        self.container(node["container"], node["container_id"])
        return self.file(node["config_path"]).read_text(encoding="utf-8")

    def processes(self, name: str) -> tuple[set[str], set[str]]:
        masters: set[str] = set()
        workers: set[str] = set()
        for line in self.docker("exec", name, "sh", "-c", PROCESS_PROBE).splitlines():
            kind, pid, birth = line.split()
            (masters if kind == "master" else workers).add(f"{pid}:{birth}")
        if len(masters) != 1:
            raise ReleaseError("Expected one stable Nginx master process.")
        return masters, workers

    @staticmethod
    def atomic_text(path: Path, content: str) -> None:
        temporary = path.with_name(path.name + ".part")
        temporary.write_text(content, encoding="utf-8", newline="\n")
        os.replace(temporary, path)

    def reload(self, role: str, expected: str, desired: str) -> None:
        node = self.ingresses[role]
        name = node["container"]
        if self.config(role) != expected:
            raise ReleaseError("Ingress settings changed concurrently.")
        path = self.file(node["config_path"])
        candidate = path.with_name("release-candidate.conf")
        self.atomic_text(candidate, desired)
        self.docker(
            "exec",
            name,
            "nginx",
            "-c",
            "/etc/campus-ingress/release-candidate.conf",
            "-t",
        )
        masters, old_workers = self.processes(name)
        if not old_workers:
            raise ReleaseError("No live Nginx worker before reload.")
        self.atomic_text(path, desired)
        try:
            self.docker(
                "exec",
                name,
                "nginx",
                "-c",
                "/etc/campus-ingress/nginx.conf",
                "-s",
                "reload",
            )
            deadline = time.monotonic() + self.drain_timeout
            while time.monotonic() < deadline:
                actual_masters, workers = self.processes(name)
                if actual_masters != masters:
                    raise ReleaseError(
                        "The Nginx master changed during graceful reload."
                    )
                if workers and not (workers & old_workers):
                    body = self.docker(
                        "exec",
                        name,
                        "wget",
                        "-q",
                        "-T",
                        "2",
                        "-O",
                        "-",
                        "http://127.0.0.1:18081/ingress-healthz",
                    )
                    if json.loads(body) == {"status": "ok", "component": "nginx"}:
                        return
                time.sleep(0.05)
            raise ReleaseError(
                "Nginx worker drain deadline exceeded; do not replace the application."
            )
        except Exception:
            # Restore the exact file before reporting failure; do not kill workers.
            if path.read_text(encoding="utf-8") != desired:
                raise ReleaseError(
                    "Concurrent ingress edit prevents configuration recovery."
                ) from None
            self.atomic_text(path, expected)
            self.docker(
                "exec", name, "nginx", "-c", "/etc/campus-ingress/nginx.conf", "-t"
            )
            self.docker(
                "exec",
                name,
                "nginx",
                "-c",
                "/etc/campus-ingress/nginx.conf",
                "-s",
                "reload",
            )
            raise

    def compose(self, role: str, *arguments: str, image: str, version: str) -> str:
        node = self.apps[role]
        return self.docker(
            "compose",
            "-p",
            f"{self.run_id}-{role}",
            "--env-file",
            str(self.file(node["env_path"])),
            "-f",
            str(self.file(node["settings_path"])),
            *arguments,
            environment={
                "RELEASE_IMAGE": validate_image_id(image),
                "APP_VERSION": version,
            },
            timeout=45,
        )

    def replace(self, role: str, image: str, version: str) -> None:
        node = self.apps[role]
        if role not in self.pending_replacement:
            self.snapshot(role)
        else:
            # Only a replacement started by this controller can recover a removed
            # container. Existing names must still belong to this fixture.
            existing = self.docker(
                "container",
                "ls",
                "-a",
                "--filter",
                f"name=^/{node['container']}$",
                "--format",
                "{{.ID}}",
            ).strip()
            if existing:
                self.container(node["container"])
            if self.settings(role) != node["settings_sha256"]:
                raise ReleaseError(
                    "Cannot recover a replacement after settings changed."
                )
        validate_image_id(image)
        if not re.fullmatch(r"p4-[a-f0-9]{16}", version):
            raise ReleaseError("Invalid release version.")
        self.docker("image", "inspect", image)
        self.pending_replacement.add(role)
        self.compose(
            role,
            "up",
            "-d",
            "--no-deps",
            "--force-recreate",
            "--pull",
            "never",
            "web",
            image=image,
            version=version,
        )
        row = self.container(node["container"])
        if row["Image"] != image:
            raise ReleaseError("The recreated container has the wrong actual image ID.")
        node.update(container_id=row["Id"], image_id=image, version=version)
        write_json(self.path, self.document)
        self.snapshot(role)
        self.pending_replacement.remove(role)

    def ready(self, role: str, image: str, version: str) -> None:
        node = self.apps[role]
        self.snapshot(role)
        code = (
            "import json,sys; from urllib.request import urlopen; "
            "r=urlopen(sys.argv[1],timeout=2); "
            "print(json.dumps({'status':r.status,'body':json.load(r),'node':r.headers.get('X-App-Node'),'version':r.headers.get('X-App-Version')}))"
        )
        deadline = time.monotonic() + self.ready_timeout
        while time.monotonic() < deadline:
            try:
                row = json.loads(
                    self.docker(
                        "exec",
                        self.client,
                        "python",
                        "-c",
                        code,
                        f"http://{node['ip']}:15050/readyz",
                        timeout=5,
                    )
                )
                if (
                    row["status"] == 200
                    and row["body"].get("status") == "ready"
                    and row["node"] == role
                    and row["version"] == version
                ):
                    if self.snapshot(role)["image_id"] == image:
                        return
            except (ReleaseError, ValueError, subprocess.TimeoutExpired):
                pass
            time.sleep(0.1)
        raise ReleaseError(f"Direct readiness failed for {role}.")

    def data(self) -> dict[str, Any]:
        self.container(self.client)
        row: dict[str, Any] = json.loads(
            self.docker("exec", self.client, *self.document["data_probe"]["command"])
        )
        if (
            row.get("schema_sha256") != self.document["schema_sha256"]
            or row.get("schema_live_sha256") != self.document["schema_live_sha256"]
        ):
            raise ReleaseError(
                "Live DB schema differs from the verified fixture baseline."
            )
        if row.get("inventory_mismatches") != 0:
            raise ReleaseError("The fixture inventory ledger is inconsistent.")
        return row
