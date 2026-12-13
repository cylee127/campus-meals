"""Stage validated public monitoring configuration and atomically restore files."""

import argparse
import base64
import importlib
import json
import os
import re
import shutil
import stat
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from deploy.p6.dashboard_contract import load_dashboard
else:
    load_dashboard = importlib.import_module(
        "deploy.p6.dashboard_contract" if __package__ else "dashboard_contract"
    ).load_dashboard

FILES = {
    "alerts.yml": "config/prometheus/alerts.yml",
    "prometheus.yml": "config/prometheus/prometheus.yml",
    "datasource.yml": "config/grafana/provisioning/datasources/campus.yml",
    "dashboards.yml": "config/grafana/provisioning/dashboards/campus.yml",
    "dashboard.json": "config/grafana/dashboards/campus.json",
    "compose.yml": "compose.yml",
    "check-volume.sh": "check-volume.sh",
    "storage.py": "storage.py",
}


def safe_path(root: Path, relative: str) -> Path:
    if relative not in FILES.values():
        raise ValueError("Unrecognized monitoring configuration path.")
    result = root / relative
    for path in (root, result, *result.parents):
        if path.is_symlink():
            raise ValueError("Configuration paths cannot use symbolic links.")
    return result


def replace(path: Path, content: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".campus-config-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def prepare(source: Path, candidate: Path) -> None:
    load_dashboard(source / "dashboard.json")
    candidate.mkdir(parents=True, exist_ok=True)
    for original, relative in FILES.items():
        path = safe_path(candidate, relative)
        replace(
            path,
            (source / original).read_bytes(),
            0o755 if relative.endswith(".sh") else 0o644,
        )
    # Containers may traverse only these public subdirectories, not the private root.
    for path in (candidate / "config").rglob("*"):
        if path.is_dir():
            path.chmod(0o755)
    (candidate / "config").chmod(0o755)


def restore(backup: Path, active: Path) -> None:
    manifest: dict[str, int | None] = json.loads((backup / "manifest.json").read_text())
    for relative, mode in manifest.items():
        path = safe_path(active, relative)
        if mode is None:
            path.unlink(missing_ok=True)
        else:
            replace(path, safe_path(backup, relative).read_bytes(), mode)


def activate(candidate: Path, active: Path, backup: Path) -> None:
    manifest: dict[str, int | None] = {}
    backup.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Snapshot every allowed file before the first active write; never copy secrets/data.
    for relative in FILES.values():
        previous = safe_path(active, relative)
        safe_path(candidate, relative).read_bytes()
        if previous.exists():
            manifest[relative] = stat.S_IMODE(previous.stat().st_mode)
            destination = safe_path(backup, relative)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(previous, destination)
        else:
            manifest[relative] = None
    (backup / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    try:
        for relative in FILES.values():
            source = safe_path(candidate, relative)
            replace(
                safe_path(active, relative),
                source.read_bytes(),
                stat.S_IMODE(source.stat().st_mode),
            )
        for directory in (active / "config", *(active / "config").rglob("*")):
            if directory.is_dir():
                directory.chmod(0o755)
    except BaseException:
        restore(backup, active)
        raise


def api(url: str, password: str = "", *, method: str = "GET") -> Any:
    headers = {}
    if password:
        headers["Authorization"] = (
            "Basic " + base64.b64encode(("admin:" + password).encode()).decode()
        )
    request = urllib.request.Request(url, method=method, headers=headers)
    with urllib.request.urlopen(request, timeout=3) as response:
        return json.load(response)


def verify(active: Path, *, reload_grafana: bool, previous_reload: str = "") -> None:
    password = (active / "admin-password").read_text().strip()
    expected = load_dashboard(active / FILES["dashboard.json"])
    rule_text = (active / FILES["alerts.yml"]).read_text()
    expected_rules = set(
        re.findall(r"^\s+- (?:record|alert):\s+(\S+)", rule_text, re.MULTILINE)
    )
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            runtime = api("http://127.0.0.1:9090/api/v1/status/runtimeinfo")["data"]
            groups = api("http://127.0.0.1:9090/api/v1/rules")["data"]["groups"]
            if (
                not runtime["reloadConfigSuccess"]
                or {rule["name"] for group in groups for rule in group["rules"]}
                != expected_rules
            ):
                raise ValueError("Prometheus has not loaded the reviewed rules.")
            if previous_reload and runtime["lastConfigTime"] == previous_reload:
                raise ValueError("Prometheus has not completed the requested reload.")
            if reload_grafana:
                for kind in ("datasources", "dashboards"):
                    api(
                        f"http://127.0.0.1:3000/api/admin/provisioning/{kind}/reload",
                        password,
                        method="POST",
                    )
            actual = api(
                "http://127.0.0.1:3000/api/dashboards/uid/campus-meals", password
            )["dashboard"]

            def panels(value: dict[str, Any]) -> dict[int, Any]:
                return {
                    panel["id"]: (
                        panel["title"],
                        [
                            (target["refId"], target["expr"])
                            for target in panel["targets"]
                        ],
                    )
                    for panel in value["panels"]
                }

            if actual["title"] != expected["title"] or panels(actual) != panels(
                expected
            ):
                raise ValueError("Grafana has not loaded the reviewed dashboard.")
            print("observability_configuration_verified")
            return
        except (OSError, ValueError, KeyError, urllib.error.URLError):
            time.sleep(1)
    raise RuntimeError(
        "Monitoring configuration verification timed out; restore the previous configuration."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=("prepare", "activate", "restore", "verify", "reload", "stamp"),
    )
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--previous-reload", default="")
    args = parser.parse_args()
    if args.action == "prepare":
        prepare(*args.paths)
    elif args.action == "activate":
        activate(*args.paths)
    elif args.action == "restore":
        restore(*args.paths)
    elif args.action == "stamp":
        print(
            api("http://127.0.0.1:9090/api/v1/status/runtimeinfo")["data"][
                "lastConfigTime"
            ]
        )
    else:
        verify(
            args.paths[0],
            reload_grafana=args.action == "reload",
            previous_reload=args.previous_reload,
        )


if __name__ == "__main__":
    main()
