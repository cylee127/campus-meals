"""Fixed Linux guest operations for an inactive VIP installation, never activation.

The root-private journal contains original public configuration/program bytes.
It stays on the guest. No credential, database, TLS key or environment is read.
The caller must hold the existing ops ingress lock before invoking the guest CLI.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import uuid4

from deploy.maintenance import helper_gate as gate
from deploy.maintenance.helper_update import production_observe
from deploy.p7.vip.ingress_patch import candidate
from deploy.p7.vip.lifecycle import Rejected, digest

NGINX = "/etc/campus-meals/ingress/nginx.conf"
CANDIDATE = "/etc/campus-meals/ingress/vip-candidate.conf"
KEEPALIVED = "/etc/keepalived/keepalived.conf"
CHECKER = "/usr/local/lib/campus-meals/check-ingress"
FILES = {"nginx": NGINX, "keepalived": KEEPALIVED, "checker": CHECKER}
AUTH = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow")
CONTAINER = "campus-meals-ingress"
Run = Callable[[list[str]], tuple[int, str]]


def execute(args: list[str]) -> tuple[int, str]:
    result = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
        env={
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            "LC_ALL": "C",
            "DEBIAN_FRONTEND": "noninteractive",
            "NEEDRESTART_MODE": "l",
        },
    )
    return result.returncode, result.stdout


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def apt_changes(text: str) -> tuple[dict[str, str], set[str]]:
    installs: dict[str, str] = {}
    removals: set[str] = set()
    for line in text.splitlines():
        if line.startswith("Inst "):
            match = re.fullmatch(r"Inst ([a-z0-9+.:_-]+) \(([^ ]+) .+\)", line)
            # [old-version] denotes an upgrade, which this tool never permits.
            if not match or match[1] in installs:
                raise Rejected("Unreviewed apt upgrade or installation result.")
            installs[match[1]] = match[2]
        elif line.startswith(("Remv ", "Purg ")):
            match = re.fullmatch(r"(?:Remv|Purg) ([a-z0-9+.:_-]+)(?: \[.+\])?", line)
            if not match or match[1] in removals:
                raise Rejected("Unreviewed apt removal result.")
            removals.add(match[1])
    return installs, removals


class LinuxBackend:
    """The root/runner injection is for isolated tests, never an exposed CLI flag."""

    def __init__(
        self,
        run_id: str,
        *,
        root: Path = Path("/"),
        run: Run = execute,
        observe: Callable[[Path], dict[str, Any]] = production_observe,
    ):
        if not re.fullmatch(r"vip-[a-z0-9-]{8,55}", run_id):
            raise Rejected("Invalid VIP run identifier.")
        self.root, self.run, self.observe = root, run, observe
        self.work = "/var/lib/campus-meals/vip/" + run_id

    def path(self, name: str) -> Path:
        return gate.location(self.root, name)

    def command(self, args: list[str], allowed: tuple[int, ...] = (0,)) -> str:
        code, output = self.run(args)
        if code not in allowed:
            raise Rejected("A fixed guest command failed; raw output withheld.")
        return output.strip()

    def record(self, name: str) -> dict[str, Any] | None:
        path = self.path(name)
        if not path.exists():
            return None
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise Rejected("Only unlinked regular managed files are allowed.")
        data = path.read_bytes()
        if len(data) > 131072:
            raise Rejected("Unexpected managed file size.")
        return {
            "sha256": sha(data),
            "bytes": base64.b64encode(data).decode(),
            "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid,
            "gid": info.st_gid,
        }

    def packages(self) -> dict[str, str]:
        output = self.command(
            [
                "dpkg-query",
                "-W",
                "-f=${binary:Package}\t${Version}\t${db:Status-Abbrev}\n",
            ]
        )
        installed = {}
        for line in output.splitlines():
            name, version, status = line.split("\t")
            # apt simulation uses the unqualified native name, whereas dpkg's
            # binary:Package adds :amd64 for Multi-Arch packages on these guests.
            name = name.removesuffix(":amd64")
            if status.rstrip() == "ii":
                if name in installed:
                    raise Rejected("Duplicate normalized installed package name.")
                installed[name] = version
            elif status.rstrip() not in ("rc", "un"):
                raise Rejected(
                    "Resolve incomplete package state before VIP maintenance."
                )
        return installed

    def inspect(self) -> dict[str, Any]:
        live = self.observe(self.root)
        identity = json.loads(
            self.path("/etc/campus-meals/remote/identity.json").read_bytes()
        )
        files = {key: self.record(path) for key, path in FILES.items()}
        unit = dict(
            line.split("=", 1)
            for line in self.command(
                [
                    "systemctl",
                    "show",
                    "keepalived.service",
                    "--property=LoadState,ActiveState,UnitFileState",
                ],
                (0, 1, 4),
            ).splitlines()
        )
        return {
            "identity": {
                key: identity[key] for key in ("vm_id", "network_id", "hostname", "ip")
            },
            "instance_id": live["instance_id"],
            "hostname": live["hostname"],
            "addresses": live["addresses"],
            "boot": digest(live["boot_id"]),
            "containers": digest(live["containers"]),
            "packages": self.packages(),
            "files": {
                key: None
                if row is None
                else {k: row[k] for k in ("sha256", "mode", "uid", "gid")}
                for key, row in files.items()
            },
            "auth": {key: sha(self.path(key).read_bytes()) for key in AUTH},
            "unit": unit,
        }

    def guard(self, packet: dict[str, Any], baseline: dict[str, Any]) -> None:
        live = self.inspect()
        if (
            live["identity"] != packet["identity"]
            or live["hostname"] != packet["identity"]["hostname"]
            or live["instance_id"] != packet["identity"]["vm_id"]
            or packet["identity"]["ip"] not in live["addresses"]
            or packet["outputs"]["candidate_vip"]["value"] in live["addresses"]
            or live["unit"].get("ActiveState") != "inactive"
            or any(
                live[k] != baseline["observation"][k]
                for k in ("boot", "containers", "auth")
            )
        ):
            raise Rejected(
                "Guest identity, boot, workload, authentication or inactive VIP state drifted."
            )
        baseline_packages = baseline["observation"]["packages"]
        if any(
            live["packages"].get(k) != v for k, v in baseline_packages.items()
        ) or any(
            k not in packet["packages"] or packet["packages"][k] != v
            for k, v in live["packages"].items()
            if k not in baseline_packages
        ):
            raise Rejected("Unrelated package drift; preserve the journal.")
        for key, path in FILES.items():
            current = self.record(path)
            if current not in (baseline["files"][key], baseline["desired"][key]):
                raise Rejected("Managed file drift; preserve the journal.")
        staged = self.record(CANDIDATE)
        if staged is not None and staged != baseline["desired"]["nginx"]:
            raise Rejected("Unrecognized Nginx candidate.")

    def snapshot(self, packet: dict[str, Any], configuration: str) -> dict[str, Any]:
        live = self.inspect()
        expected = {k: live[k] for k in ("boot", "containers")}
        expected["packages"] = digest(live["packages"])
        expected.update(
            {k: None if v is None else v["sha256"] for k, v in live["files"].items()}
        )
        if (
            packet["expected"] != expected
            or "keepalived" in live["packages"]
            or live["files"]["keepalived"] is not None
            or live["files"]["checker"] is not None
            or live["unit"]
            != {
                "LoadState": "not-found",
                "ActiveState": "inactive",
                "UnitFileState": "",
            }
            or any(k in live["packages"] for k in packet["packages"])
            or self.path(CANDIDATE).exists()
        ):
            raise Rejected(
                "Use the reviewed absent-Keepalived baseline and new dependency closure."
            )
        role = packet["role"]
        if (
            self.command(
                [
                    "docker",
                    "inspect",
                    "--format",
                    '{{index .Config.Labels "campus-meals.role"}}',
                    CONTAINER,
                ]
            )
            != role
        ):
            raise Rejected("Wrong project ingress container.")
        mounts = json.loads(
            self.command(
                ["docker", "inspect", "--format", "{{json .Mounts}}", CONTAINER]
            )
        )
        if not any(
            m.get("Source") == str(Path(NGINX).parent)
            and m.get("Destination") == "/etc/campus-ingress"
            and m.get("RW") is False
            for m in mounts
        ):
            raise Rejected(
                "The reviewed read-only ingress directory mount is required."
            )
        addresses = json.loads(
            self.command(
                [
                    "ip",
                    "-j",
                    "-4",
                    "address",
                    "show",
                    "dev",
                    packet["observations"][role]["interface"],
                ]
            )
        )
        if not any(
            a.get("local") == packet["identity"]["ip"] and a.get("prefixlen") == 24
            for row in addresses
            for a in row.get("addr_info", [])
        ):
            raise Rejected("The reviewed interface does not own the edge address.")
        original = {k: self.record(path) for k, path in FILES.items()}
        if original["nginx"] is None:
            raise Rejected("Existing project ingress is required.")
        contents = {
            "nginx": candidate(
                base64.b64decode(original["nginx"]["bytes"]).decode()
            ).encode(),
            "keepalived": configuration.encode(),
            "checker": Path(__file__).with_name("check-ingress.py").read_bytes(),
        }
        desired = {
            k: {
                "bytes": base64.b64encode(value).decode(),
                "sha256": sha(value),
                "mode": original["nginx"]["mode"]
                if k == "nginx"
                else (0o755 if k == "checker" else 0o644),
                "uid": 0,
                "gid": 0,
            }
            for k, value in contents.items()
        }
        before = {"observation": live, "files": original, "desired": desired}
        self.guard(packet, before)
        self.package_plan(packet["packages"], remove=False)
        return before

    def package_plan(self, packages: dict[str, str], *, remove: bool) -> list[str]:
        args = [
            "apt-get",
            "-y",
            "--no-install-recommends",
            "purge" if remove else "install",
        ]
        if not remove:
            args.insert(2, "--no-remove")
        args.extend(
            sorted(packages)
            if remove
            else [k + "=" + v for k, v in sorted(packages.items())]
        )
        installs, removals = apt_changes(
            self.command([args[0], "--simulate", *args[1:]])
        )
        if installs != ({} if remove else packages) or removals != (
            set(packages) if remove else set()
        ):
            raise Rejected(
                "Apt would affect packages outside the exact reviewed closure."
            )
        return args

    def put(self, name: str, record: dict[str, Any] | None) -> None:
        path = self.path(name)
        if record is None:
            path.unlink(missing_ok=True)
            return
        data = base64.b64decode(record["bytes"], validate=True)
        if sha(data) != record["sha256"]:
            raise Rejected("Saved file checksum differs.")
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        temporary = path.with_name(path.name + "." + uuid4().hex + ".part")
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name != "nt":
            os.chown(temporary, record["uid"], record["gid"])
        os.chmod(temporary, record["mode"])
        os.replace(temporary, path)
        gate.sync_directory(path.parent)

    def nginx(self, filename: str, option: str) -> None:
        self.command(
            [
                "docker",
                "exec",
                CONTAINER,
                "nginx",
                "-c",
                "/etc/campus-ingress/" + filename,
                option,
            ]
        )

    def effect(self, step: str, state: dict[str, Any]) -> None:
        before, packet = state["before"], state["packet"]
        if step == "mask-start":
            self.command(["systemctl", "mask", "--runtime", "keepalived.service"])
        elif step == "install-packages":
            self.command(self.package_plan(packet["packages"], remove=False))
        elif step == "disable-start":
            self.command(["systemctl", "disable", "keepalived.service"])
        elif step in ("write-checker", "write-keepalived"):
            key = step.removeprefix("write-")
            self.put(FILES[key], before["desired"][key])
        elif step == "test-keepalived":
            self.command(["keepalived", "--config-test", "--use-file=" + KEEPALIVED])
        elif step == "write-nginx-candidate":
            self.put(CANDIDATE, before["desired"]["nginx"])
        elif step == "test-nginx-candidate":
            self.nginx("vip-candidate.conf", "-t")
        elif step == "commit-nginx":
            self.put(NGINX, before["desired"]["nginx"])
            self.path(CANDIDATE).unlink()
        elif step == "reload-nginx":
            self.nginx("nginx.conf", "-t")
            self.command(
                [
                    "docker",
                    "exec",
                    CONTAINER,
                    "nginx",
                    "-c",
                    "/etc/campus-ingress/nginx.conf",
                    "-s",
                    "reload",
                ]
            )
        elif step == "unmask-start":
            self.command(["systemctl", "unmask", "--runtime", "keepalived.service"])
            self.command(["systemctl", "daemon-reload"])
        elif step == "purge-added-packages":
            installed = self.packages()
            added = {k: v for k, v in packet["packages"].items() if k in installed}
            if added:
                self.command(self.package_plan(added, remove=True))
        elif step == "restore-files":
            for key, path in FILES.items():
                self.put(path, before["files"][key])
            self.path(CANDIDATE).unlink(missing_ok=True)
        elif step == "test-original-nginx":
            self.nginx("nginx.conf", "-t")
        elif step in ("verify-inactive", "verify-original-start-state"):
            # guard requires inactive; there is no service start/restart/stop here.
            if self.inspect()["unit"]["ActiveState"] != "inactive":
                raise Rejected(
                    "Unexpected active service requires separate recovery review."
                )
        else:
            raise Rejected("Unknown VIP maintenance step.")

    def verify(self, state: dict[str, Any], *, restored: bool) -> dict[str, Any]:
        before, packet = state["before"], state["packet"]
        self.guard(packet, before)
        live = self.inspect()
        want_packages = before["observation"]["packages"] | (
            {} if restored else packet["packages"]
        )
        want_files = before["files"] if restored else before["desired"]
        want_unit = (
            before["observation"]["unit"]
            if restored
            else {
                "LoadState": "loaded",
                "ActiveState": "inactive",
                "UnitFileState": "disabled",
            }
        )
        if (
            live["packages"] != want_packages
            or live["unit"] != want_unit
            or any(self.record(path) != want_files[k] for k, path in FILES.items())
            or self.path(CANDIDATE).exists()
        ):
            raise Rejected("Installation or original-state comparison failed.")
        self.nginx("nginx.conf", "-t")
        if not restored:
            self.command(["runuser", "-u", "nobody", "--", CHECKER])
        return {
            "files_verified": True,
            "packages_verified": True,
            "boot_unchanged": True,
            "containers_unchanged": True,
            "auth_unchanged": True,
            "keepalived_inactive": True,
        }

    def persist(self, state: dict[str, Any]) -> None:
        directory = self.path(self.work)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        gate.persist(self.path(self.work + "/journal.json"), state)

    def load(self) -> dict[str, Any] | None:
        path = self.path(self.work + "/journal.json")
        if not path.exists():
            return None
        value = json.loads(
            gate.location(
                self.root, self.work + "/journal.json", private_file=True
            ).read_bytes()
        )
        if not isinstance(value, dict):
            raise Rejected("Invalid private journal.")
        return value

    def hold(self, binding: str) -> None:
        path = self.path(gate.MARKER)
        owner = {"kind": "vip-installation", "binding": binding, "run": self.work}
        if self.path(gate.OPERATION).exists():
            raise Rejected("Another guest operation is active.")
        if path.exists():
            if json.loads(path.read_bytes()) != owner:
                raise Rejected("A different maintenance hold exists.")
        else:
            gate.persist(path, owner)

    def release(self, binding: str) -> None:
        path = self.path(gate.MARKER)
        if json.loads(path.read_bytes()) != {
            "kind": "vip-installation",
            "binding": binding,
            "run": self.work,
        }:
            raise Rejected("Cannot release another maintenance hold.")
        path.unlink()
        gate.sync_directory(path.parent)
