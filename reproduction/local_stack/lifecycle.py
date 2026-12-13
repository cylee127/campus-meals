"""Guarded local Terraform lifecycle. The cloud root is never used."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import traceback
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HOME = Path(__file__).resolve().parent
REPO = HOME.parents[1]
BASE = REPO / ".local" / "rebuild"
LABEL = "campus.meals.rebuild"
ROLES = dict.fromkeys(("app1", "app2", "standby", "probe"), "app") | {
    "edge1": "nginx",
    "edge2": "nginx",
    "writer": "db",
    "follower": "db",
    "cache": "redis",
}
TAGS = {
    "app": os.getenv("LAB_APP_IMAGE", "campus-meals-app:p4-build"),
    "db": "mariadb:11.4.8",
    "redis": "redis:7.4.7-alpine",
    "nginx": "nginx:1.28-alpine",
}
TARGETS = {f'docker_container.node["{k}"]': k for k in ROLES} | {
    'docker_volume.data["writer"]': "writer",
    'docker_volume.data["follower"]': "follower",
    "docker_network.private": "",
}
TF = shutil.which("terraform") or str(REPO / ".local/p3-tools/bin/terraform.exe")
ENV = {
    k: v
    for k, v in os.environ.items()
    if not k.upper().startswith(
        ("TF_", "CLOUDSTACK_", "AWS_", "DOCKER_HOST", "DOCKER_TLS", "DOCKER_CERT")
    )
}
ENV.update(CHECKPOINT_DISABLE="1", TF_IN_AUTOMATION="1")
Record = dict[str, Any]


def utc() -> str:
    return datetime.now(UTC).isoformat()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def packed(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True).encode()


def save(p: Path, obj: Any) -> None:
    with p.open("xb") as f:
        f.write(packed(obj))


def read(p: Path) -> Record:
    return dict(json.loads(p.read_bytes()))


def invoke(
    *args: str, data: bytes = b"", cwd: Path = REPO, timeout: int = 120
) -> bytes:
    q = subprocess.run(
        args, cwd=cwd, input=data, capture_output=True, env=ENV, timeout=timeout
    )
    if q.returncode:
        msg = (q.stdout + q.stderr).decode(errors="replace")
        tags = [
            "timed out",
            "permission denied",
            "already in use",
            "not found",
            "invalid mount",
            "invalid volume",
            "invalid reference",
            "lock file",
            "failed to query",
            "unreachable",
            "inconsistent",
            "no such",
            "unknown flag",
            "access denied",
            "could not resolve",
            "invalid parameter",
            "unsupported",
            "connection error",
            "conflict",
            "still running",
            "not running",
            "no such host",
        ]
        print(
            "STOP",
            Path(args[0]).name,
            q.returncode,
            [t for t in tags if t in msg.lower()],
        )
        for line in msg.splitlines():
            if re.fullmatch(r"CHECK_FAILED [a-zA-Z0-9_. /,()\-]{1,240}", line):
                print(line)
        raise RuntimeError("command failed; output withheld")
    return q.stdout


def docker(*args: str, data: bytes = b"") -> bytes:
    return invoke("docker", *args, data=data)


def endpoint() -> str:
    assert not os.getenv("DOCKER_HOST")
    name = docker("context", "show").decode().strip()
    assert name in ("desktop-linux", "default")
    value = (
        docker("context", "inspect", name, "--format", "{{.Endpoints.docker.Host}}")
        .decode()
        .strip()
    )
    assert value in (
        "npipe:////./pipe/dockerDesktopLinuxEngine",
        "unix:///var/run/docker.sock",
    )
    return value


def before() -> Record:
    # No environment values or full inspect output in receipts.
    return {
        k: sorted(docker(k, "ls", *params).decode().splitlines())
        for k, params in {
            "container": ["-a", "--no-trunc", "--format", "{{.ID}} {{.State}}"],
            "network": ["--no-trunc", "--format", "{{.ID}}"],
            "volume": ["--format", "{{.Name}}"],
            "image": ["-q", "--no-trunc"],
        }.items()
    }


def protected(old: Record, new: Record, exact: bool) -> None:
    assert old.keys() == new.keys()
    for name, entries in old.items():
        assert set(entries) <= set(new[name])
        if exact:
            assert entries == new[name]


def bundle() -> dict[str, Path]:
    files = {n: HOME / n for n in ("main.tf", ".terraform.lock.hcl", "edge.conf")}
    files["check/promotion.py"] = HOME.parent / "promotion.py"
    for p in (REPO / "app").rglob("*"):
        if p.is_file() and p.suffix in (
            ".py",
            ".css",
            ".js",
            ".html",
            ".csv",
            ".json",
            ".sql",
            ".svg",
        ):
            assert p.resolve() == p
            files[p.relative_to(REPO).as_posix()] = p
    return files


def validate(
    change: Record, lab: str, expected: str, ids: Record, images: Record
) -> None:
    assert expected in ("create", "delete", "no-op") and not change.get(
        "resource_drift"
    )
    assert not change.get("errored") and change.get("complete", True)
    resources = change["resource_changes"]
    assert len(resources) == len(TARGETS) and {r["address"] for r in resources} == set(
        TARGETS
    )
    for r in resources:
        addr = r["address"]
        assert r["provider_name"] == "registry.terraform.io/kreuzwerker/docker"
        assert r["mode"] == "managed" and r["change"]["actions"] == [expected]
        assert not r.get("previous_address") and not r["change"].get("importing")
        role = TARGETS[addr]
        item = r["change"]["after" if expected == "create" else "before"]
        assert item["name"] == lab + ("-" + role if role else "")
        assert item["labels"] == [{"label": LABEL, "value": lab}]
        if expected != "create":
            assert item["id"] == ids[addr]
        if addr.startswith("docker_network"):
            assert item["internal"]
        if addr.startswith("docker_container"):
            assert item["image"] == images[ROLES[role]]
            assert not any(
                item.get(k)
                for k in ("privileged", "publish_all_ports", "ports", "devices")
            )
            assert [m["name"] for m in item["networks_advanced"]] == [lab]
            assert all(
                (
                    m["type"] == "bind"
                    and m["read_only"]
                    and "docker.sock" not in m["source"]
                )
                or (
                    role in ("writer", "follower")
                    and m["type"] == "volume"
                    and m["source"] == lab + "-" + role
                )
                for m in item["mounts"]
            )


def normalization(plan: Record) -> None:
    """Only empty collection typing and Docker Desktop's identical host path are allowed."""
    for item in plan.get("resource_drift", []):
        assert item["address"] in TARGETS and item["change"]["actions"] == ["update"]
        a, b = item["change"]["before"], item["change"]["after"]
        assert set(a) == set(b) and a["id"] == b["id"]
        for k in a:
            if a[k] == b[k]:
                continue
            if k == "mounts":
                orig = [dict(x) for x in a[k]]
                for m in orig:
                    src = m.get("source", "")
                    if m["type"] == "bind" and re.match("^[a-zA-Z]:/", src):
                        m["source"] = (
                            "/run/desktop/mnt/host/" + src[0].lower() + src[2:]
                        )
                    if m["type"] == "volume" and m["read_only"] is None:
                        m["read_only"] = False
                assert sorted(orig, key=packed) == sorted(b[k], key=packed)
            else:
                assert k in (
                    "dns",
                    "dns_opts",
                    "dns_search",
                    "group_add",
                    "log_opts",
                    "storage_opts",
                    "sysctls",
                    "tmpfs",
                    "ipam_options",
                    "driver_opts",
                )
                assert a[k] is None and b[k] in ([], {})


class Lab:
    def __init__(self, lab: str):
        if not __debug__ or not re.fullmatch(r"cm-rebuild-[0-9a-f]{16}", lab):
            raise ValueError("invalid sandbox")
        self.name = lab
        self.d = BASE / lab
        self.w = self.d / "run"
        assert self.w.resolve() == self.w and Path(TF).is_file()

    def tf(self, *args: str) -> bytes:
        return invoke(TF, *args, cwd=self.w, timeout=230)

    def prepare(self) -> None:
        host = endpoint()
        self.w.mkdir(parents=True, exist_ok=False)
        images = {
            k: docker("image", "inspect", "--format", "{{.Id}}", v).decode().strip()
            for k, v in TAGS.items()
        }
        baseline = before()
        for kind in ("container", "network", "volume"):
            assert (
                self.name
                not in docker(
                    kind,
                    "ls",
                    *(["-a"] if kind == "container" else []),
                    "--format",
                    "{{.Names}}" if kind == "container" else "{{.Name}}",
                ).decode()
            )
        manifest = {}
        for name, p in bundle().items():
            out = self.w / name
            out.parent.mkdir(parents=True, exist_ok=True)
            assert p.resolve() == p
            shutil.copyfile(p, out)
            manifest[name] = digest(p.read_bytes())
        for file in ("db/admin", "client/student", "client/staff", "web/db"):
            out = self.w / file
            out.parent.mkdir(exist_ok=True)
            out.write_bytes(secrets.token_hex(32).encode())
        (self.w / "db/options").write_bytes(
            b"[client]\nuser=root\npassword="
            + (self.w / "db/admin").read_bytes()
            + b"\n"
        )
        self.w.joinpath("client/keys").write_bytes(
            packed([secrets.token_hex(16) for _ in range(7)])
        )
        if os.name != "nt":
            for sub in ("db", "client", "web"):
                # Docker Desktop/Unix. Non-root guest needs access through a read-only bind.
                for p in (self.w / sub).iterdir():
                    p.chmod(0o444)
        args = {"images": images, "lab": self.name, "endpoint": host}
        save(self.w / "args.tfvars.json", args)
        save(
            self.d / "baseline.json",
            dict(
                before=baseline,
                files=manifest,
                inputs=args,
                tf=digest(Path(TF).read_bytes()),
            ),
        )
        print("local sandbox", self.name, flush=True)
        self.tf("init", "-no-color", "-input=false", "-lockfile=readonly")
        self.tf("validate", "-no-color")

    def check(self) -> Record:
        data = read(self.d / "baseline.json")
        assert self.d.resolve() == self.d and self.w.resolve() == self.w
        assert (
            endpoint() == data["inputs"]["endpoint"]
            and digest(Path(TF).read_bytes()) == data["tf"]
        )
        assert read(self.w / "args.tfvars.json") == data["inputs"]
        assert not (self.w / ".terraform/environment").exists()
        assert not list(self.w.glob("*.auto.tfvars*")) and not list(
            self.w.glob("terraform.tfvars*")
        )
        assert {
            p.name for p in self.w.iterdir() if p.name.endswith((".tf", ".tf.json"))
        } == {"main.tf"}
        assert (
            read(self.w / ".terraform/terraform.tfstate")["backend"]["config"]["path"]
            == "stack.tfstate"
        )
        assert data["files"] == {n: digest(p.read_bytes()) for n, p in bundle().items()}
        for n, h in data["files"].items():
            q = self.w / n
            assert q.resolve() == q and digest(q.read_bytes()) == h
        return data

    def ids(self) -> Record:
        state = self.w / "stack.tfstate"
        if not state.exists():
            return {}
        result = {}
        for r in read(state)["resources"]:
            for i in r["instances"]:
                a = r["type"] + "." + r["name"]
                if "index_key" in i:
                    a += f'["{i["index_key"]}"]'
                assert a in TARGETS and a not in result
                result[a] = i["attributes"]["id"]
        return result

    def inspect(self, role: str) -> Record:
        assert role in ROLES
        info = json.loads(docker("container", "inspect", self.name + "-" + role))[0]
        assert info["Id"] == self.ids()[f'docker_container.node["{role}"]']
        assert info["Config"]["Labels"][LABEL] == self.name
        assert (
            not info["HostConfig"]["Privileged"]
            and not info["HostConfig"]["PortBindings"]
        )
        assert set(info["NetworkSettings"]["Networks"]) == {self.name}
        assert not any(m["Type"] == "bind" and m["RW"] for m in info["Mounts"])
        return dict(info)

    def verify(self, live: bool) -> None:
        meta = self.check()
        protected(meta["before"], before(), not live)
        ids = self.ids()
        assert set(ids) == (set(TARGETS) if live else set())
        for kind, goal in [("network", 1), ("volume", 2), ("container", len(ROLES))]:
            options = ["-a"] if kind == "container" else []
            result = docker(
                kind, "ls", *options, "-q", "--filter", f"label={LABEL}={self.name}"
            )
            assert len(result.splitlines()) == (goal if live else 0)
        if live:
            net = json.loads(docker("network", "inspect", self.name))[0]
            assert net["Internal"] and net["Id"] == ids["docker_network.private"]
            assert set(net["Containers"]) == {
                ids[k] for k in ids if k.startswith("docker_container")
            }
            for role in ("writer", "follower"):
                vol = json.loads(docker("volume", "inspect", self.name + "-" + role))[0]
                assert (
                    vol["Labels"] == {LABEL: self.name}
                    and vol["Name"] == ids[f'docker_volume.data["{role}"]']
                )
            for role, typ in ROLES.items():
                node = self.inspect(role)
                assert (
                    node["State"]["Running"]
                    and node["Image"] == meta["inputs"]["images"][typ]
                )
                volumes = [a["Name"] for a in node["Mounts"] if a["Type"] == "volume"]
                assert volumes == ([self.name + "-" + role] if typ == "db" else [])

    def refresh(self, round_no: int) -> None:
        """Commit a validated, state-only refresh, never a resource change."""
        assert round_no in (1, 2)
        self.verify(True)
        name = f"{round_no}-normalize"
        f = self.d / (name + ".tfplan")
        assert not f.exists()
        self.tf(
            "plan",
            "-refresh-only",
            "-input=false",
            "-no-color",
            "-var-file=args.tfvars.json",
            "-out=" + str(f),
        )
        plan = json.loads(self.tf("show", "-json", str(f)))
        assert not plan.get("resource_changes") and not plan.get("errored")
        normalization(plan)
        source = digest(f.read_bytes())
        identities = self.ids()
        if plan.get("resource_drift"):
            assert source == digest(f.read_bytes())
            self.tf("apply", "-no-color", "-input=false", str(f))
        assert self.ids() == identities
        save(
            self.d / (name + ".json"),
            dict(
                state_only=True,
                objects=len(plan.get("resource_drift", [])),
                utc=utc(),
                sha256=source,
            ),
        )
        print(
            "refresh only", len(plan.get("resource_drift", [])), "identities unchanged"
        )

    def plan(self, round_no: int, kind: str) -> None:
        assert round_no in (1, 2) and kind in ("create", "no-op", "delete")
        label = f"{round_no}-{kind}"
        plan = self.d / (label + ".tfplan")
        assert not plan.exists()
        if round_no == 2:
            assert (self.d / "1-delete-done.json").is_file()
        if kind == "delete":
            assert (self.d / f"{round_no}-no-op.json").is_file()
            assert (self.d / f"{round_no}-verified.json").is_file()
        self.verify(kind != "create")
        data = self.check()
        ids = self.ids()
        self.tf(
            "plan",
            "-input=false",
            "-no-color",
            "-var-file=args.tfvars.json",
            "-out=" + str(plan),
            *(["-destroy"] if kind == "delete" else []),
        )
        validate(
            json.loads(self.tf("show", "-json", str(plan))),
            self.name,
            kind,
            ids,
            data["inputs"]["images"],
        )
        record = dict(
            action=kind,
            utc=utc(),
            sha256=digest(plan.read_bytes()),
            targets=sorted(TARGETS),
            identities=digest(packed(ids)),
            source=digest(packed(data["files"])),
            changes=0,
            replacements=0,
            drift=0,
        )
        save(self.d / (label + ".json"), record)
        print(packed(record).decode())

    def apply(self, round_no: int, kind: str, confirmation: str) -> None:
        assert round_no in (1, 2) and kind in ("create", "delete")
        label = f"{round_no}-{kind}"
        plan = self.d / (label + ".tfplan")
        receipt = read(self.d / (label + ".json"))
        assert (
            receipt["action"] == kind
            and receipt["sha256"] == digest(plan.read_bytes()) == confirmation
        )
        assert not (self.d / (label + "-started.json")).exists()
        self.verify(kind == "delete")
        if kind == "delete":
            assert (self.d / f"{round_no}-verified.json").is_file()
        data = self.check()
        assert receipt["identities"] == digest(packed(self.ids()))
        validate(
            json.loads(self.tf("show", "-json", str(plan))),
            self.name,
            kind,
            self.ids(),
            data["inputs"]["images"],
        )
        save(self.d / (label + "-started.json"), dict(utc=utc(), plan=confirmation))
        start = time.monotonic()
        self.tf("apply", "-no-color", "-input=false", str(plan))
        seconds = round(time.monotonic() - start, 3)
        self.verify(kind == "create")
        hashes = {k: digest(v.encode()) for k, v in self.ids().items()}
        if kind == "create" and round_no == 2:
            prev = read(self.d / "1-create-done.json")["ids"]
            assert all(
                prev[a] != h
                for a, h in hashes.items()
                if not a.startswith("docker_volume")
            )
        save(
            self.d / (label + "-done.json"),
            dict(utc=utc(), apply_s=seconds, plan=confirmation, ids=hashes),
        )
        print("verified", label, seconds, len(hashes), "managed")


def safe(task: Any) -> None:
    try:
        task()
    except Exception as exc:
        print(
            "STOP",
            type(exc).__name__,
            [
                (Path(f.filename).name, f.lineno)
                for f in traceback.extract_tb(exc.__traceback__)
            ][-6:],
        )
        sys.exit(1)


def clear_private(lab: Lab) -> None:
    """Only disposable lab inputs and the temporary synthetic backup are removed."""
    lab.verify(False)
    assert all(not read(lab.d / f"{n}-delete-done.json")["ids"] for n in (1, 2))
    assert (lab.d / "2-verified.json").exists() and (lab.d / "2-restore.json").exists()
    paths = [
        "db/admin",
        "db/options",
        "web/db",
        "client/student",
        "client/staff",
        "client/keys",
    ]
    items = [lab.w / n for n in paths] + [
        lab.d / n
        for n in [
            "keys/private.key",
            "keys/public.crt",
            "keys/integrity",
            "archive/snapshot.cms",
            "archive/tag",
        ]
    ]
    assert all(
        t.resolve() == t and t.is_relative_to(lab.d) and not t.is_symlink()
        for t in items
    )
    for target in items:
        if target.exists():
            assert target.is_file()
            target.unlink()
    assert not any(t.exists() for t in items)
    save(
        lab.d / "retired.json",
        dict(utc=utc(), managed=0, private_files_remaining=0, protected_equal=True),
    )
    print("disposable keys, client inputs and backup retired")


def main() -> None:
    cmd, *args = sys.argv[1:]
    if cmd == "prepare" and not args:
        Lab("cm-rebuild-" + secrets.token_hex(8)).prepare()
        return
    lab = Lab(args[0])
    if cmd == "retire" and len(args) == 1:
        clear_private(lab)
    elif cmd == "refresh" and len(args) == 2:
        lab.refresh(int(args[1]))
    elif cmd == "plan" and len(args) == 3:
        lab.plan(int(args[1]), args[2])
    elif cmd == "apply" and len(args) == 4:
        lab.apply(int(args[1]), args[2], args[3])
    else:
        raise ValueError("expected prepare, plan or apply")


if __name__ == "__main__":
    safe(main)
