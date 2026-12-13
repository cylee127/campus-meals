"""One approved ingress snapshot; cp -a restore check stays under a new directory."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
SOURCES = (
    Path("/etc/campus-meals/ingress"),
    Path("/etc/keepalived/keepalived.conf"),
    Path("/usr/local/lib/campus-meals/check-ingress"),
)


def run(args: list[str]) -> str:
    value = subprocess.run(args, capture_output=True, timeout=30, env=ENV)
    if value.returncode:
        raise ValueError("Command failed; output withheld.")
    return value.stdout.decode()


def trusted(path: Path) -> None:
    for item in (path, *path.parents):
        if item.is_symlink():
            raise ValueError("Symlink rejected.")
        if item.exists():
            mode = item.stat()
            if mode.st_uid != 0 or stat.S_IMODE(mode.st_mode) & 0o022:
                raise ValueError("Untrusted owner or write permission.")


def tree(path: Path) -> dict[str, Any]:
    trusted(path)
    if not path.exists():
        return {"exists": False}
    files = [path, *sorted(path.rglob("*"))] if path.is_dir() else [path]
    rows: dict[str, Any] = {}
    if len(files) > 200:
        raise ValueError("Unexpected source count.")
    for item in files:
        trusted(item)
        info = item.lstat()
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            raise ValueError("Special file rejected.")
        if stat.S_ISREG(info.st_mode) and info.st_size > 2_000_000:
            raise ValueError("Unexpected source size.")
        rows[str(item.relative_to(path))] = {
            "uid": info.st_uid,
            "gid": info.st_gid,
            "mode": stat.S_IMODE(info.st_mode),
            "directory": item.is_dir(),
            "bytes": info.st_size if item.is_file() else None,
            "sha256": hashlib.sha256(item.read_bytes()).hexdigest()
            if item.is_file()
            else None,
        }
    return {"exists": True, "entries": rows}


def copy_restore(sources: tuple[Path, ...], destination: Path) -> dict[str, Any]:
    trusted(destination.parent)
    if (
        not destination.parent.is_dir()
        or destination.exists()
        or destination.is_symlink()
    ):
        raise ValueError("Destination must be new and have a trusted parent.")
    if any(
        destination == p or p in destination.parents or destination in p.parents
        for p in sources
    ):
        raise ValueError("Source and destination must be separate.")
    before = {str(p): tree(p) for p in sources}
    destination.mkdir(mode=0o700)
    for name in ("saved", "restore-check"):
        (destination / name).mkdir(mode=0o700)
    for index, source in enumerate(sources):
        if not before[str(source)]["exists"]:
            continue
        saved = destination / "saved" / str(index)
        restored = destination / "restore-check" / str(index)
        run(["cp", "-a", "--", str(source), str(saved)])
        run(["cp", "-a", "--", str(saved), str(restored)])
        if not (tree(source) == tree(saved) == tree(restored) == before[str(source)]):
            raise ValueError(
                "Copy/restore or live source mismatch; preserve failed snapshot."
            )
    if before != {str(p): tree(p) for p in sources}:
        raise ValueError("Live source changed.")
    return before


def system_state() -> dict[str, Any]:
    units = {}
    for unit in ("docker.service", "ssh.socket", "ssh.service", "keepalived.service"):
        text = run(
            [
                "systemctl",
                "show",
                unit,
                "-p",
                "ActiveState",
                "-p",
                "SubState",
                "-p",
                "UnitFileState",
                "-p",
                "LoadState",
                "-p",
                "FragmentPath",
            ]
        )
        units[unit] = dict(line.split("=", 1) for line in text.splitlines())
    containers = []
    for name in ("campus-meals-ingress", "campus-meals-web", "campus-meals-redis"):
        value = json.loads(run(["docker", "inspect", name]))[0]
        assert value["State"]["Running"]
        containers.append(
            {
                "name": name,
                "id": value["Id"],
                "image": value["Image"],
                "started_at": value["State"]["StartedAt"],
                "restarts": value["RestartCount"],
            }
        )
    packages = run(
        [
            "dpkg-query",
            "-W",
            "-f",
            "${binary:Package}\t${Version}\t${db:Status-Abbrev}\n",
        ]
    )
    return {
        "units": units,
        "containers": containers,
        "packages": packages,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    }


def main(request: dict[str, Any]) -> dict[str, Any]:
    assert os.geteuid() == 0 and request["role"] in {"edge-app-01", "edge-app-02"}
    assert request["name"] == "campus-meals-" + request["role"]
    assert run(["hostname", "-s"]).strip() == request["name"]
    assert Path("/var/lib/cloud/data/instance-id").read_text().strip() == request["id"]
    addresses = json.loads(run(["ip", "-j", "-4", "address", "show"]))
    own = [a["local"] for n in addresses for a in n.get("addr_info", [])]
    assert request["self_ip"] in own and "172.23.97.200" not in own
    assert all(
        not Path("/var/lib/campus-meals/remote/" + name).exists()
        for name in ("operation.lock", "helper-maintenance.json")
    )
    before = system_state()
    assert before["units"]["keepalived.service"]["ActiveState"] == "inactive"
    assert before["units"]["keepalived.service"]["LoadState"] == "not-found"
    assert SOURCES[0].is_dir() and not any(p.exists() for p in SOURCES[1:])
    ingress = json.loads(run(["docker", "inspect", "campus-meals-ingress"]))[0]
    assert ingress["Config"]["Labels"]["campus-meals.role"] == request["role"]
    assert not ingress["Config"]["Labels"].get(
        "com.docker.compose.project.config_files"
    )
    run(
        [
            "docker",
            "exec",
            "campus-meals-ingress",
            "nginx",
            "-c",
            "/etc/campus-ingress/nginx.conf",
            "-t",
        ]
    )
    os.umask(0o077)
    parent = Path("/var/lib/campus-meals/vip-preinstall")
    trusted(parent)
    parent.mkdir(mode=0o700, exist_ok=True)
    assert stat.S_IMODE(parent.stat().st_mode) == 0o700
    destination = parent / "day-prep-20261211"
    files = copy_restore(SOURCES, destination)
    after = system_state()
    assert before == after
    manifest = {
        "sources": files,
        "state": before,
        "ingress": {
            "command": ingress["Config"]["Cmd"],
            "image": ingress["Image"],
            "mounts": ingress["Mounts"],
            "restart_policy": ingress["HostConfig"]["RestartPolicy"],
        },
    }
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2))
    count = sum(
        not row["directory"]
        for item in files.values()
        for row in item.get("entries", {}).values()
    )
    return {
        "status": "PASS",
        "role": request["role"],
        "identity_verified": True,
        "observed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "destination": str(destination),
        "copied_regular_files": count,
        "saved_and_restore_match_source": True,
        "owner_mode_and_content_preserved": True,
        "active_sources_unchanged": True,
        "packages_units_containers_boot_unchanged": True,
        "nginx_syntax_valid": True,
        "original_keepalived_and_checker_absent": True,
        "backup_directory_mode": "0700",
        "manifest_mode": oct(
            stat.S_IMODE((destination / "manifest.json").stat().st_mode)
        ),
        "sensitive_contents_or_digests_exported": False,
        "restored_into_active_paths": False,
        "read_only": False,
        "mutation_scope": "new server-internal ingress backup and separate restore-check directory only",
        "reboot_performed": False,
        "service_restart_performed": False,
        "vip_activated": False,
    }


if __name__ == "__main__":
    print(json.dumps(main(globals()["REQUEST"])))
