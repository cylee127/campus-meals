"""Validate root-backed ops storage; initialize only the two owned Docker volumes."""

import argparse
import json
import os
import socket
import stat
import subprocess
from pathlib import Path
from typing import Any

HOSTNAME = "campus-meals-ops-01"
PROJECT = "campus-meals-observe"
DATA = Path("/srv/campus-meals-data")
MIN_FREE_BYTES = 4 * 1024**3
MIN_FREE_RATIO = 0.15
VOLUMES = {
    "campus-meals-observe-prometheus": ("prometheus_data", 65534, 65534),
    "campus-meals-observe-grafana": ("grafana_data", 472, 472),
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def command(arguments: list[str]) -> str:
    environment = os.environ.copy()
    if arguments[0] == "docker":
        arguments = ["docker", "--host=unix:///var/run/docker.sock", *arguments[1:]]
        for key in (
            "DOCKER_CONTEXT",
            "DOCKER_HOST",
            "DOCKER_TLS",
            "DOCKER_TLS_VERIFY",
            "DOCKER_CERT_PATH",
        ):
            environment.pop(key, None)
    return subprocess.run(
        arguments,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
        env=environment,
    ).stdout.strip()


def capacity(available: int, total: int) -> None:
    require(
        type(available) is int
        and type(total) is int
        and total > 0
        and MIN_FREE_BYTES <= available <= total
        and available / total >= MIN_FREE_RATIO,
        "Ops root storage requires at least 4 GiB and 15% available space.",
    )


def plain_path(path: Path) -> Path:
    """Check every component before following it; return the nearest existing path."""
    require(path.is_absolute(), "Storage paths must be absolute.")
    for component in (*reversed(path.parents), path):
        require(not component.is_symlink(), "Storage paths cannot contain symlinks.")
        if component.exists():
            require(component.is_dir(), "Storage paths must contain only directories.")
    existing = path
    while not existing.exists():
        existing = existing.parent
    return existing


def root_backed(path: Path) -> Path:
    existing = plain_path(path)
    mount = json.loads(
        command(["findmnt", "--json", "--target", str(existing), "--output", "TARGET"])
    )
    require(
        mount["filesystems"] == [{"target": "/"}]
        and existing.stat().st_dev == Path("/").stat().st_dev,
        "Ops storage must use the root filesystem, without an additional mount.",
    )
    return existing


def root_storage() -> None:
    require(os.geteuid() == 0, "Storage checks require root to verify private paths.")
    require(
        socket.gethostname().split(".", 1)[0] == HOSTNAME, "Wrong ops storage host."
    )
    paths = (
        DATA,
        DATA / "backups",
        DATA / "backups/work",
        DATA / "backups/benchmark",
        DATA / "ingress",
    )
    for path in paths:
        root_backed(path)
        if path.exists():
            info = path.stat()
            require(
                info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
                "Ops archive directories must be root-owned with mode 0700.",
            )
    for name in ("prometheus", "grafana"):
        legacy = DATA / name
        root_backed(legacy)
        require(
            not legacy.exists() or not any(legacy.iterdir()),
            "Existing monitoring data requires a separately reviewed migration.",
        )
    usage = os.statvfs("/")
    require(not usage.f_flag & os.ST_RDONLY, "Ops root storage is read-only.")
    capacity(usage.f_bavail * usage.f_frsize, usage.f_blocks * usage.f_frsize)


def validate_volume(observation: dict[str, Any], name: str, docker_root: Path) -> Path:
    require(name in VOLUMES, "Unrecognized monitoring volume.")
    key = VOLUMES[name][0]
    labels = observation.get("Labels") or {}
    expected = docker_root / "volumes" / name / "_data"
    require(
        observation.get("Name") == name
        and observation.get("Driver") == "local"
        and observation.get("Scope") == "local"
        and observation.get("Options") in (None, {})
        and isinstance(labels, dict)
        and labels.get("com.docker.compose.project") == PROJECT
        and labels.get("com.docker.compose.volume") == key
        and observation.get("Mountpoint") == str(expected),
        "Named volume identity, ownership labels, or storage driver is unexpected.",
    )
    return expected


def docker_root_path() -> Path:
    root = Path(
        json.loads(command(["docker", "info", "--format", "{{json .DockerRootDir}}"]))
    )
    root_backed(root)
    return root


def inspect_volume(name: str, docker_root: Path, *, permissions: bool) -> Path:
    records = json.loads(command(["docker", "volume", "inspect", name]))
    require(
        isinstance(records, list) and len(records) == 1, "Ambiguous volume inspection."
    )
    path = validate_volume(records[0], name, docker_root)
    root_backed(path)
    require(path.is_dir(), "Named volume data directory is absent.")
    if permissions:
        require(
            volume_permissions(path, name),
            "Named volume permissions do not match its service account.",
        )
    return path


def volume_permissions(path: Path, name: str) -> bool:
    _, uid, gid = VOLUMES[name]
    info = path.stat()
    return (
        info.st_uid == uid
        and info.st_gid == gid
        and stat.S_IMODE(info.st_mode) == 0o750
    )


def ready_storage() -> None:
    root_storage()
    require(DATA.is_dir(), "Ops archive directory is not initialized.")
    docker_root = docker_root_path()
    for name in VOLUMES:
        inspect_volume(name, docker_root, permissions=True)


def initialize_storage() -> None:
    """Called by the explicit installer only; never delete or recursively chown data."""
    root_storage()
    docker_root = docker_root_path()
    existing = set(
        command(["docker", "volume", "ls", "--format", "{{.Name}}"]).splitlines()
    )
    interrupted: set[str] = set()
    # Reject collisions before the first creation or directory write.
    for name in VOLUMES:
        if name in existing:
            path = inspect_volume(name, docker_root, permissions=False)
            if not volume_permissions(path, name):
                info = path.stat()
                require(
                    info.st_uid == 0
                    and info.st_gid == 0
                    and not any(path.iterdir())
                    and not command(
                        [
                            "docker",
                            "ps",
                            "--all",
                            "--filter",
                            f"volume={name}",
                            "--format",
                            "{{.ID}}",
                        ]
                    ),
                    "Only an unused, empty, root-owned project volume may finish initialization.",
                )
                interrupted.add(name)
    for name, (key, uid, gid) in VOLUMES.items():
        if name in existing and name not in interrupted:
            continue
        if name not in existing:
            command(
                [
                    "docker",
                    "volume",
                    "create",
                    "--driver",
                    "local",
                    "--label",
                    f"com.docker.compose.project={PROJECT}",
                    "--label",
                    f"com.docker.compose.volume={key}",
                    name,
                ]
            )
        path = inspect_volume(name, docker_root, permissions=False)
        require(not any(path.iterdir()), "A new volume unexpectedly contains data.")
        path.chmod(0o750)
        os.chown(path, uid, gid)
    DATA.mkdir(mode=0o700, exist_ok=True)
    ready_storage()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("root", "ready", "initialize"))
    mode = parser.parse_args().mode
    {"root": root_storage, "ready": ready_storage, "initialize": initialize_storage}[
        mode
    ]()
    print(f"ops_storage_{mode}=PASS")


if __name__ == "__main__":
    main()
