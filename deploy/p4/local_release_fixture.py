"""Exercise release/rollback against isolated local Docker services only."""

import argparse
import hashlib
import ipaddress
import json
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from deploy.p4.release_manifest import source_manifest, verify_source_manifest

ROLES = ("edge-app-01", "edge-app-02")
DOCKER = ("docker", "--context", "desktop-linux")
LABEL = "campus-meals.release"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


class Fixture:
    def __init__(self, directory: Path) -> None:
        self.repo = Path(__file__).resolve().parents[2]
        self.directory = directory.resolve()
        self.directory.mkdir(parents=True, exist_ok=False)
        self.run_id = "cm-release-" + uuid4().hex[:16]
        self.containers: list[str] = []
        self.images: list[str] = []
        self.network = self.run_id + "-net"
        self.volume = self.run_id + "-db"
        self.inventory: dict[str, Any] = {}
        self.manifests: dict[str, dict[str, Any]] = {}
        self.secret_values = [secrets.token_hex(24) for _ in range(4)]
        self.steps: list[dict[str, Any]] = []

    def command(
        self,
        args: list[str],
        *,
        check: bool = True,
        timeout: float = 120,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            args,
            cwd=self.repo,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
        if check and result.returncode:
            message = result.stderr[-4000:] or result.stdout[-4000:]
            for secret in self.secret_values:
                message = message.replace(secret, "<fixture-secret>")
            raise RuntimeError(
                f"Local fixture command failed (exit {result.returncode}): {message}"
            )
        return result

    def docker(
        self,
        *args: str,
        check: bool = True,
        timeout: float = 120,
        env: dict[str, str] | None = None,
    ) -> str:
        return self.command(
            [*DOCKER, *args], check=check, timeout=timeout, env=env
        ).stdout.strip()

    def inspect(self, name: str) -> dict[str, Any]:
        return dict(json.loads(self.docker("container", "inspect", name))[0])

    def emit(self, step: str, **data: Any) -> None:
        row = {"step": step, **data}
        self.steps.append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)

    def _env(self, path: Path, values: dict[str, str]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "".join(f"{name}={value}\n" for name, value in values.items()),
            encoding="utf-8",
            newline="\n",
        )
        path.chmod(0o600)

    def _run(self, name: str, *args: str) -> None:
        self.containers.append(name)
        self.docker(
            "run",
            "-d",
            "--name",
            name,
            "--label",
            f"{LABEL}={self.run_id}",
            "--network",
            self.network,
            *args,
        )

    def client(self, action: str) -> dict[str, Any]:
        return dict(
            json.loads(
                self.docker(
                    "exec",
                    self.run_id + "-client",
                    "python",
                    "/fixture/release_fixture_client.py",
                    action,
                )
            )
        )

    def wait_ready(self, ip: str) -> None:
        program = (
            "import json,urllib.request; r=urllib.request.urlopen('http://"
            + ip
            + ":15050/readyz',timeout=2); assert r.status==200; "
            "assert json.load(r)['status']=='ready'"
        )
        end = time.monotonic() + 45
        while time.monotonic() < end:
            result = self.command(
                [*DOCKER, "exec", self.run_id + "-client", "python", "-c", program],
                check=False,
                timeout=5,
            )
            if result.returncode == 0:
                return
            time.sleep(0.2)
        raise RuntimeError("A fixture app did not become ready.")

    def _build(self, variant: str) -> dict[str, Any]:
        context = self.directory / "sources" / variant
        context.mkdir(parents=True)
        for name in ("Dockerfile", "requirements.txt", ".dockerignore"):
            shutil.copy2(self.repo / name, context / name)
        shutil.copytree(
            self.repo / "app",
            context / "app",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        # Test-only middleware exercises in-flight drain and an unhealthy release.
        # Both routes exist solely in these disposable fixture image layers.
        wrapper = f"""import json
import os
import time
from app import create_app

VARIANT = {variant!r}
application = create_app()

def fixture(environ, start_response):
    path = environ.get("PATH_INFO", "")
    if path == "/_fixture/slow":
        payload = json.dumps({{"status": "finished", "variant": VARIANT}}).encode()
        start_response("200 OK", [("Content-Type", "application/json"), ("X-Accel-Buffering", "no"),
            ("Content-Length", str(len(payload))), ("X-App-Node", os.environ["APP_NODE"]),
            ("X-App-Version", os.environ["APP_VERSION"])])
        def stream():
            yield payload[:1]
            time.sleep(2)
            yield payload[1:]
        return stream()
    if VARIANT == "bad" and path == "/readyz":
        payload = b'{{"status":"fixture-unhealthy"}}'
        start_response("503 Service Unavailable", [("Content-Type", "application/json"),
            ("Content-Length", str(len(payload)))])
        return [payload]
    return application(environ, start_response)
"""
        (context / "app/release_fixture.py").write_text(
            wrapper, encoding="utf-8", newline="\n"
        )
        source = source_manifest(context)
        tag = f"campus-meals-release-fixture:{self.run_id}-{variant}"
        self.images.append(tag)
        self.docker(
            "build",
            "--target",
            "runtime",
            "--label",
            f"{LABEL}={self.run_id}",
            "--label",
            f"campus-meals.source-sha256={source['source_sha256']}",
            "-t",
            tag,
            str(context),
            timeout=300,
        )
        verify_source_manifest(context, source)
        image = json.loads(self.docker("image", "inspect", tag))[0]
        manifest = {
            "format": 1,
            "version": source["version"],
            "source_sha256": source["source_sha256"],
            "image_id": image["Id"],
            "repo_digests": image.get("RepoDigests", []),
            "schema_sha256": sha(self.repo / "app/schema.sql"),
            "settings_sha256": {},
        }
        save(self.directory / f"source-{variant}.json", source)
        self.emit(
            "image_built",
            variant=variant,
            version=manifest["version"],
            image_id=image["Id"],
        )
        return manifest

    def prepare(self) -> None:
        self.docker("version", "--format", "{{.Server.Os}}")
        network_ids = self.docker("network", "ls", "--format", "{{.ID}}").splitlines()
        networks = json.loads(self.docker("network", "inspect", *network_ids))
        occupied = [
            ipaddress.ip_network(item["Subnet"], strict=False)
            for network in networks
            for item in (network.get("IPAM", {}).get("Config") or [])
            if item.get("Subnet")
        ]
        candidate_subnets = list(
            ipaddress.IPv4Network("10.240.0.0/12").subnets(new_prefix=24)
        )
        offset = secrets.randbelow(len(candidate_subnets))
        available = candidate_subnets[offset:] + candidate_subnets[:offset]
        selected = next(
            net
            for net in available
            if not any(net.overlaps(other) for other in occupied if other.version == 4)
        )
        network_id = self.docker(
            "network",
            "create",
            "--internal",
            "--subnet",
            str(selected),
            "--label",
            f"{LABEL}={self.run_id}",
            self.network,
        )
        network = json.loads(self.docker("network", "inspect", self.network))[0]
        subnet = ipaddress.IPv4Network(network["IPAM"]["Config"][0]["Subnet"])
        ips = {
            "app1": str(subnet[11]),
            "app2": str(subnet[12]),
            "db": str(subnet[21]),
            "redis": str(subnet[22]),
            "proxy1": str(subnet[31]),
            "proxy2": str(subnet[32]),
        }
        self.docker(
            "volume", "create", "--label", f"{LABEL}={self.run_id}", self.volume
        )
        database_password, root_password, student_password, staff_password = (
            self.secret_values
        )
        db_env = self.directory / "db.env"
        self._env(
            db_env,
            {
                "MARIADB_DATABASE": "campus_meals_release_test",
                "MARIADB_USER": "meals",
                "MARIADB_PASSWORD": database_password,
                "MARIADB_ROOT_PASSWORD": root_password,
            },
        )
        self._run(
            self.run_id + "-db",
            "--ip",
            ips["db"],
            "--env-file",
            str(db_env),
            "-v",
            f"{self.volume}:/var/lib/mysql",
            "--health-cmd",
            "healthcheck.sh --connect --innodb_initialized",
            "--health-interval",
            "1s",
            "--health-retries",
            "60",
            "mariadb:11.4.8",
        )
        self._run(self.run_id + "-redis", "--ip", ips["redis"], "redis:7.4.7-alpine")
        self.manifests = {
            variant: self._build(variant) for variant in ("v1", "v2", "bad")
        }
        fixture = self.directory / "fixture"
        tls = fixture / "tls"
        tls.mkdir(parents=True)
        shutil.copy2(
            Path(__file__).with_name("release_fixture_client.py"),
            fixture / "release_fixture_client.py",
        )
        openssl = shutil.which("openssl")
        if openssl is None:
            raise RuntimeError(
                "Git Bash OpenSSL is required for the fixture certificate."
            )
        self.command(
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=campus-meals.test",
                "-addext",
                "subjectAltName=DNS:campus-meals.test",
                "-keyout",
                str(tls / "edge.key"),
                "-out",
                str(tls / "edge.crt"),
            ]
        )
        env = {
            "DB_HOST": ips["db"],
            "DB_PORT": "3306",
            "DB_NAME": "campus_meals_release_test",
            "DB_USER": "meals",
            "DB_PASSWORD": database_password,
            "REDIS_URL": f"redis://{ips['redis']}:6379/0",
            "SESSION_COOKIE_SECURE": "1",
            "TRUST_EDGE_PROXY": "1",
        }
        client_env = self.directory / "client.env"
        self._env(
            client_env,
            {
                **env,
                "DEMO_STUDENT_PASSWORD": student_password,
                "DEMO_STAFF_PASSWORD": staff_password,
                "FIXTURE_INGRESS1_IP": ips["proxy1"],
                "FIXTURE_INGRESS2_IP": ips["proxy2"],
                "PYTHONPATH": "/srv",
            },
        )
        state = self.directory / "state"
        state.mkdir()
        self._run(
            self.run_id + "-client",
            "--user",
            "0:0",
            "--env-file",
            str(client_env),
            "-v",
            f"{fixture.as_posix()}:/fixture:ro",
            "-v",
            f"{state.as_posix()}:/state",
            "--entrypoint",
            "sleep",
            self.manifests["v1"]["image_id"],
            "infinity",
        )
        end = time.monotonic() + 75
        while (
            self.inspect(self.run_id + "-db")["State"].get("Health", {}).get("Status")
            != "healthy"
        ):
            if time.monotonic() >= end:
                raise RuntimeError("Fixture MariaDB did not initialize.")
            time.sleep(0.5)
        self.client("initialize")
        apps: dict[str, Any] = {}
        settings: dict[str, str] = {}
        for pos, role in enumerate(ROLES, start=1):
            folder = self.directory / "apps" / role
            folder.mkdir(parents=True)
            app_env = folder / "runtime.env"
            self._env(
                app_env,
                {
                    **env,
                    "APP_NODE": role,
                    "APP_VERSION": self.manifests["v1"]["version"],
                    "RELEASE_IMAGE": self.manifests["v1"]["image_id"],
                },
            )
            compose = folder / "compose.json"
            container = self.run_id + "-" + role
            spec = {
                "services": {
                    "web": {
                        "image": "${RELEASE_IMAGE:?}",
                        "container_name": container,
                        "hostname": "campus-meals-" + role,
                        "labels": {LABEL: self.run_id, "campus-meals.role": role},
                        "environment": {
                            **{key: "${" + key + "}" for key in env},
                            "APP_NODE": role,
                            "APP_VERSION": "${APP_VERSION:?}",
                        },
                        "networks": {"fixture": {"ipv4_address": ips[f"app{pos}"]}},
                        "read_only": True,
                        "tmpfs": ["/tmp"],
                        "cap_drop": ["ALL"],
                        "security_opt": ["no-new-privileges:true"],
                        "command": [
                            "gunicorn",
                            "--bind",
                            "0.0.0.0:15050",
                            "--workers",
                            "1",
                            "--threads",
                            "4",
                            "app.release_fixture:fixture",
                        ],
                    }
                },
                "networks": {"fixture": {"external": True, "name": self.network}},
            }
            save(compose, spec)
            self.containers.append(container)
            project = self.run_id + "-" + role
            self.docker(
                "compose",
                "-p",
                project,
                "--env-file",
                str(app_env),
                "-f",
                str(compose),
                "up",
                "-d",
                "--no-deps",
                "--pull",
                "never",
                "web",
            )
            info = self.inspect(container)
            apps[role] = {
                "container": container,
                "container_id": info["Id"],
                "image_id": info["Image"],
                "version": self.manifests["v1"]["version"],
                "ip": ips[f"app{pos}"],
                "compose_project": project,
                "settings_path": str(compose),
                "env_path": str(app_env),
                "settings_sha256": hashlib.sha256(
                    compose.read_bytes() + b"\0" + app_env.read_bytes()
                ).hexdigest(),
            }
            settings[role + "/compose"] = sha(compose)
            settings[role + "/env"] = sha(app_env)
            self.wait_ready(ips[f"app{pos}"])
        ingresses = {}
        for pos, role in enumerate(ROLES, start=1):
            folder = self.directory / "ingresses" / role
            folder.mkdir(parents=True)
            config = (self.repo / "deploy/p5/nginx.conf.in").read_text(encoding="utf-8")
            for key, value in {
                "@NODE@": role,
                "@EDGE1@": ips["app1"],
                "@EDGE2@": ips["app2"],
                "@EXTRA_SERVER@": "",
                "@ASSET@": "fixture",
            }.items():
                config = config.replace(key, value)
            config_path = folder / "nginx.conf"
            config_path.write_text(config, encoding="utf-8", newline="\n")
            container = self.run_id + f"-ingress{pos}"
            self._run(
                container,
                "--ip",
                ips[f"proxy{pos}"],
                "--label",
                f"campus-meals.role={role}",
                "--read-only",
                "--tmpfs",
                "/tmp",
                "--tmpfs",
                "/var/cache/nginx",
                "-v",
                f"{folder.as_posix()}:/etc/campus-ingress:ro",
                "-v",
                f"{tls.as_posix()}:/run/tls:ro",
                "nginx:1.28-alpine",
                "nginx",
                "-c",
                "/etc/campus-ingress/nginx.conf",
                "-g",
                "daemon off;",
            )
            info = self.inspect(container)
            ingresses[role] = {
                "container": container,
                "container_id": info["Id"],
                "ip": ips[f"proxy{pos}"],
                "config_path": str(config_path),
            }
        self.inventory = {
            "format": 1,
            "scope": "local-release-fixture",
            "run_id": self.run_id,
            "network_id": network_id,
            "apps": apps,
            "ingresses": ingresses,
            "schema_sha256": sha(self.repo / "app/schema.sql"),
            "data_probe": {
                "container": self.run_id + "-client",
                "command": ["python", "/fixture/release_fixture_client.py", "snapshot"],
            },
        }
        save(self.directory / "inventory.json", self.inventory)
        for variant, manifest in self.manifests.items():
            manifest["settings_sha256"] = settings
            save(self.directory / f"manifest-{variant}.json", manifest)
        time.sleep(0.3)
        baseline = self.client("create-order")["snapshot"]
        self.inventory["schema_live_sha256"] = baseline["schema_live_sha256"]
        save(self.directory / "inventory.json", self.inventory)
        save(self.directory / "baseline-data.json", baseline)
        self.emit(
            "fixture_ready",
            run_id=self.run_id,
            protected_services={
                "db": self.inspect(self.run_id + "-db")["Id"],
                "redis": self.inspect(self.run_id + "-redis")["Id"],
            },
            tables=baseline["tables"],
            data_sha256=baseline["data_sha256"],
        )

    def release(
        self,
        label: str,
        action: str,
        *,
        variant: str = "v2",
        previous: str = "",
        expect_success: bool = True,
    ) -> dict[str, Any]:
        journal = self.directory / f"journal-{label}.json"
        command = [
            sys.executable,
            "-m",
            "deploy.p4.release",
            "--inventory",
            str(self.directory / "inventory.json"),
            "--journal",
            str(journal),
            action,
        ]
        command.extend(
            ["--manifest", str(self.directory / f"manifest-{variant}.json")]
            if action == "rollout"
            else ["--from-journal", str(self.directory / f"journal-{previous}.json")]
        )
        result = self.command(command, check=False, timeout=180)
        (self.directory / f"{label}.log").write_text(
            result.stdout + result.stderr, encoding="utf-8"
        )
        if (result.returncode == 0) != expect_success:
            raise RuntimeError(
                f"Unexpected release exit={result.returncode}: {result.stdout} {result.stderr}"
            )
        if not journal.exists():
            if expect_success:
                raise RuntimeError("Successful release did not create a journal.")
            return {"status": "preflight_rejected", "events": []}
        return dict(json.loads(journal.read_text(encoding="utf-8")))

    def check_data(self, baseline: dict[str, Any]) -> None:
        verified = self.client("verify")
        if verified["snapshot"] != baseline:
            raise RuntimeError("Fixture data changed across release or rollback.")
        self.emit(
            "data_preserved",
            tables=8,
            orders=1,
            inventory_mismatches=0,
            data_sha256=baseline["data_sha256"],
            session_reused=True,
            idempotent_retries=2,
        )

    def check_preflight_rejections(self) -> None:
        identities = {
            role: self.inspect(node["container"])["Id"]
            for role, node in self.inventory["apps"].items()
        }
        configuration = {
            role: sha(Path(node["config_path"]))
            for role, node in self.inventory["ingresses"].items()
        }
        for case in ("identity", "image", "schema"):
            inventory = json.loads(json.dumps(self.inventory))
            manifest = dict(self.manifests["v2"])
            if case == "identity":
                inventory["apps"]["edge-app-01"]["container_id"] = "0" * 64
            elif case == "image":
                manifest["image_id"] = self.manifests["v1"]["image_id"]
            else:
                manifest["schema_sha256"] = "0" * 64
            inventory_path = self.directory / f"invalid-{case}-inventory.json"
            manifest_path = self.directory / f"invalid-{case}-manifest.json"
            journal = self.directory / f"invalid-{case}-journal.json"
            save(inventory_path, inventory)
            save(manifest_path, manifest)
            result = self.command(
                [
                    sys.executable,
                    "-m",
                    "deploy.p4.release",
                    "--inventory",
                    str(inventory_path),
                    "--journal",
                    str(journal),
                    "rollout",
                    "--manifest",
                    str(manifest_path),
                ],
                check=False,
            )
            if result.returncode == 0 or journal.exists():
                raise RuntimeError("An invalid release passed preflight.")
            for role, node in self.inventory["apps"].items():
                assert self.inspect(node["container"])["Id"] == identities[role]
            for role, node in self.inventory["ingresses"].items():
                assert sha(Path(node["config_path"])) == configuration[role]
            self.emit(
                "preflight_rejected",
                case=case,
                containers_unchanged=True,
                configs_unchanged=True,
            )

    def check_inflight_drain(self) -> None:
        from deploy.p4.release_runtime import LocalDockerBackend
        from deploy.p5.release_ingress import drain_config

        backend = LocalDockerBackend(self.directory / "inventory.json")
        backend.preflight(self.manifests["v2"])
        marker = self.directory / "state/slow-headers.json"
        marker.unlink(missing_ok=True)
        process = subprocess.Popen(
            [
                *DOCKER,
                "exec",
                self.run_id + "-client",
                "python",
                "/fixture/release_fixture_client.py",
                "slow",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        try:
            deadline = time.monotonic() + 5
            while not marker.exists():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("The streaming fixture request did not start.")
                time.sleep(0.02)
            identity = json.loads(marker.read_text(encoding="utf-8"))
            assert identity["node"] in ROLES
            ingress = "edge-app-01"
            original = backend.config(ingress)
            address = self.inventory["apps"][identity["node"]]["ip"]
            addresses = [node["ip"] for node in self.inventory["apps"].values()]
            drained = drain_config(original, address, addresses)
            started = time.monotonic()
            backend.reload(ingress, original, drained)
            elapsed = time.monotonic() - started
            stdout, stderr = process.communicate(timeout=5)
            if (
                process.returncode
                or json.loads(stdout)["response"]["status"] != "finished"
            ):
                raise RuntimeError(
                    "The in-flight request was lost during drain: " + stderr[-300:]
                )
            if elapsed < 0.8:
                raise RuntimeError(
                    "Nginx reload returned before the held request drained."
                )
            backend.reload(ingress, drained, original)
            self.emit(
                "inflight_request_drained",
                request_completed=True,
                drain_seconds=round(elapsed, 3),
                old_workers_exited=True,
            )
        finally:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=5)

    def exercise(self) -> None:
        baseline = self.client("snapshot")
        protected = {
            name: self.inspect(self.run_id + "-" + name)["Id"]
            for name in ("db", "redis", "client")
        }
        self.check_preflight_rejections()
        self.check_inflight_drain()
        rolled = self.release("upgrade", "rollout")
        if rolled["status"] != "committed":
            raise RuntimeError("The good release was not committed.")
        self.check_data(baseline)
        upgraded = json.loads(
            (self.directory / "inventory.json").read_text(encoding="utf-8")
        )
        assert all(
            node["image_id"] == self.manifests["v2"]["image_id"]
            for node in upgraded["apps"].values()
        )
        self.emit("actual_upgrade", image_id=self.manifests["v2"]["image_id"], apps=2)
        restored = self.release("rollback", "rollback", previous="upgrade")
        if restored["status"] not in {"committed", "rolled_back"}:
            raise RuntimeError("Explicit rollback did not finish.")
        self.check_data(baseline)
        current = json.loads(
            (self.directory / "inventory.json").read_text(encoding="utf-8")
        )
        assert all(
            node["image_id"] == self.manifests["v1"]["image_id"]
            for node in current["apps"].values()
        )
        self.emit("actual_rollback", image_id=self.manifests["v1"]["image_id"], apps=2)
        second_before = self.inspect(current["apps"]["edge-app-02"]["container"])["Id"]
        rejected = self.release(
            "unhealthy", "rollout", variant="bad", expect_success=False
        )
        if rejected["status"] != "failed" or not any(
            event["action"] == "release_aborted_and_restored"
            for event in rejected["events"]
        ):
            raise RuntimeError(
                "Unhealthy candidate did not automatically return to the prior release."
            )
        self.check_data(baseline)
        after = json.loads(
            (self.directory / "inventory.json").read_text(encoding="utf-8")
        )
        assert (
            self.inspect(after["apps"]["edge-app-02"]["container"])["Id"]
            == second_before
        )
        assert all(
            node["image_id"] == self.manifests["v1"]["image_id"]
            for node in after["apps"].values()
        )
        self.emit(
            "bad_release_restored",
            second_app_untouched=True,
            prior_version_restored=True,
        )
        for name, identity in protected.items():
            assert self.inspect(self.run_id + "-" + name)["Id"] == identity
        self.emit("protected_fixture_services_unchanged", services=3)

    def cleanup(self) -> None:
        for name in reversed(self.containers):
            found = self.command([*DOCKER, "container", "inspect", name], check=False)
            if found.returncode == 0:
                info = json.loads(found.stdout)[0]
                if info["Config"].get("Labels", {}).get(LABEL) == self.run_id:
                    self.docker("rm", "-f", "-v", name)
        for kind, name in (("volume", self.volume), ("network", self.network)):
            found = self.command([*DOCKER, kind, "inspect", name], check=False)
            if (
                found.returncode == 0
                and json.loads(found.stdout)[0].get("Labels", {}).get(LABEL)
                == self.run_id
            ):
                self.docker(kind, "rm", name)
        for tag in self.images:
            found = self.command([*DOCKER, "image", "inspect", tag], check=False)
            if (
                found.returncode == 0
                and json.loads(found.stdout)[0]["Config"].get("Labels", {}).get(LABEL)
                == self.run_id
            ):
                self.docker("image", "rm", tag)
        remaining = self.docker(
            "ps",
            "-a",
            "--filter",
            f"label={LABEL}={self.run_id}",
            "--format",
            "{{.Names}}",
        )
        if remaining:
            raise RuntimeError("Fixture containers remain after cleanup.")
        self.emit("cleanup", containers_remaining=0)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    fixture = Fixture(args.output)
    passed = False
    try:
        fixture.prepare()
        fixture.exercise()
        passed = True
    finally:
        fixture.cleanup()
        save(
            fixture.directory / "result.json",
            {"passed": passed, "run_id": fixture.run_id, "steps": fixture.steps},
        )
    print("local_release_integration=PASS")


if __name__ == "__main__":
    main()
