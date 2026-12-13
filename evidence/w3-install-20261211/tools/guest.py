"""W3 step 3 only: one edge, inactive Keepalived, bounded Nginx health change."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import http.client
import json
import os
import re
import stat
import subprocess
import time
import types
from pathlib import Path
from typing import Any

ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
    "DEBIAN_FRONTEND": "noninteractive",
    "NEEDRESTART_MODE": "l",
}
EXPECTED = {
    "keepalived": "1:2.2.8-1build2",
    "libsnmp-base": "5.9.4+dfsg-1.1ubuntu3.1",
    "libsnmp40t64": "5.9.4+dfsg-1.1ubuntu3.1",
}
BACKUP = Path("/var/lib/campus-meals/vip-preinstall/day-prep-20261211")
STAGE = Path("/var/lib/campus-meals/vip-preinstall/w3-install-20261211")


def run(args: list[str], timeout: int = 30) -> str:
    result = subprocess.run(args, capture_output=True, timeout=timeout, env=ENV)
    if result.returncode:
        raise ValueError("Command failed; raw details withheld.")
    return result.stdout.decode()


def modules(sources: dict[str, str]) -> dict[str, Any]:
    result = {}
    for name, source in sources.items():
        module = types.ModuleType(name)
        exec(compile(source, "reviewed-" + name, "exec"), module.__dict__)
        result[name] = module
    return result


def identity(r: dict[str, Any]) -> None:
    assert os.geteuid() == 0 and r["role"] in {"edge-app-01", "edge-app-02"}
    assert r["name"] == "campus-meals-" + r["role"]
    assert run(["hostname", "-s"]).strip() == r["name"]
    assert Path("/var/lib/cloud/data/instance-id").read_text().strip() == r["id"]
    rows = json.loads(run(["ip", "-j", "-4", "address", "show"]))
    own = [a["local"] for row in rows for a in row.get("addr_info", [])]
    assert r["self_ip"] in own and "172.23.97.200" not in own
    assert any(
        row["ifname"] == "ens3"
        and any(a.get("local") == r["self_ip"] for a in row.get("addr_info", []))
        for row in rows
    )
    for name in ("operation.lock", "helper-maintenance.json"):
        assert not Path("/var/lib/campus-meals/remote", name).exists()
    assert r["approval_scope"] == "user-approved-W3-step3-inactive-install"


def package_set(text: str) -> dict[str, str]:
    selected = {}
    for line in text.splitlines():
        if line.startswith(("Remv ", "Purg ")):
            raise ValueError("Removal outside scope.")
        if line.startswith("Inst "):
            match = re.fullmatch(r"Inst (\S+)(?: \[([^]]+)\])? \((\S+) .+\)", line)
            if not match or match[2] or match[1] in selected:
                raise ValueError("Upgrade or ambiguous installation outside scope.")
            selected[match[1]] = match[3]
    if selected != EXPECTED:
        raise ValueError("Package/version scope differs from reviewed simulation.")
    return selected


def baseline(m: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    b = m["backup"]
    b.trusted(BACKUP)
    manifest = json.loads((BACKUP / "manifest.json").read_text())
    for index, source in enumerate(b.SOURCES):
        expected = manifest["sources"][str(source)]
        assert b.tree(source) == expected
        if expected["exists"]:
            assert b.tree(BACKUP / "saved" / str(index)) == expected
            assert b.tree(BACKUP / "restore-check" / str(index)) == expected
    state = b.system_state()
    assert state == manifest["state"]
    assert state["units"]["keepalived.service"]["LoadState"] == "not-found"
    return manifest, state


def preflight(r: dict[str, Any], m: dict[str, Any]) -> dict[str, Any]:
    manifest, state = baseline(m)
    assert not STAGE.exists() and not STAGE.is_symlink()
    assert not Path("/run/systemd/system/keepalived.service").exists()
    assert not Path("/run/systemd/system/keepalived.service").is_symlink()
    assert not Path("/etc/systemd/system/keepalived.service").exists()
    assert not Path("/etc/systemd/system/keepalived.service").is_symlink()
    assert not run(["dpkg", "--audit"]).strip()
    simulation = run(
        ["apt-get", "--simulate", "--no-install-recommends", "install", "keepalived"]
    )
    packages = package_set(simulation)
    metadata = {}
    for package, version in packages.items():
        text = run(["apt-cache", "show", "--no-all-versions", package + "=" + version])
        fields = dict(re.findall(r"^(Version|Size|Filename|SHA256): (.+)$", text, re.M))
        assert fields["Version"] == version and re.fullmatch(
            r"[a-f0-9]{64}", fields["SHA256"]
        )
        metadata[package] = fields
    uris = run(
        [
            "apt-get",
            "--print-uris",
            "--yes",
            "--download-only",
            "--no-install-recommends",
            "install",
            *[k + "=" + v for k, v in packages.items()],
        ]
    )
    downloads = []
    for line in uris.splitlines():
        if line.startswith("'"):
            match = re.fullmatch(r"'([^']+)' (\S+) (\d+) (\S+)", line)
            assert match
            downloads.append(
                {"url": match[1], "file": match[2], "bytes": int(match[3])}
            )
    assert len(downloads) == 3
    candidate = m["patch"].candidate(
        Path("/etc/campus-meals/ingress/nginx.conf").read_text()
    )
    return {
        "status": "PASS",
        "role": r["role"],
        "identity_verified": True,
        "read_only": True,
        "backup_live_saved_restore_and_system_state_match": True,
        "simulated_packages": packages,
        "package_metadata": metadata,
        "downloads": downloads,
        "candidate_nginx_sha256": hashlib.sha256(candidate.encode()).hexdigest(),
        "original_nginx_sha256": manifest["sources"]["/etc/campus-meals/ingress"][
            "entries"
        ]["nginx.conf"]["sha256"],
        "observed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "vip_present": False,
    }


def apt_command(download_only: bool) -> list[str]:
    return [
        "apt-get",
        "--yes",
        "--no-install-recommends",
        "--no-upgrade",
        *(["--download-only"] if download_only else ["--no-download"]),
        "-o",
        "Acquire::http::Timeout=10",
        "-o",
        "Acquire::Retries=0",
        "install",
        *[name + "=" + version for name, version in EXPECTED.items()],
    ]


def downloaded_archives(metadata: dict[str, Any]) -> dict[str, Any]:
    result = {}
    for package, version in EXPECTED.items():
        candidates = []
        for file in Path("/var/cache/apt/archives").glob(package + "_*.deb"):
            assert not file.is_symlink() and file.is_file()
            if (
                hashlib.sha256(file.read_bytes()).hexdigest()
                == metadata[package]["SHA256"]
            ):
                candidates.append(file)
        assert len(candidates) == 1
        file = candidates[0]
        assert run(["dpkg-deb", "--field", str(file), "Package"]).strip() == package
        assert run(["dpkg-deb", "--field", str(file), "Version"]).strip() == version
        result[package] = {
            "path": str(file),
            "version": version,
            "bytes": file.stat().st_size,
            "sha256": metadata[package]["SHA256"],
        }
    return result


def download(r: dict[str, Any], m: dict[str, Any]) -> dict[str, Any]:
    checked = preflight(r, m)
    os.umask(0o077)
    STAGE.mkdir(mode=0o700)
    (STAGE / "preflight.json").write_text(json.dumps(checked, indent=2))
    result = subprocess.run(apt_command(True), capture_output=True, timeout=90, env=ENV)
    (STAGE / "download.log").write_bytes(result.stdout + result.stderr)
    output = {
        "status": "STOPPED",
        "role": r["role"],
        "identity_verified": True,
        "download_exit": result.returncode,
        "packages_installed": False,
        "service_changes": False,
        "private_log": str(STAGE / "download.log"),
    }
    if result.returncode == 0:
        archives = downloaded_archives(checked["package_metadata"])
        (STAGE / "downloaded.json").write_text(json.dumps(archives, indent=2))
        output.update(
            status="PASS", archive_checksums_match=True, packages=list(archives)
        )
    return output


def receive(r: dict[str, Any], m: dict[str, Any]) -> dict[str, Any]:
    baseline(m)
    os.umask(0o077)
    if not STAGE.exists():
        checked = preflight(r, m)
        STAGE.mkdir(mode=0o700)
        (STAGE / "preflight.json").write_text(json.dumps(checked, indent=2))
    m["backup"].trusted(STAGE)
    checked = json.loads((STAGE / "preflight.json").read_text())
    assert checked["role"] == r["role"] and set(r["packages"]) == set(EXPECTED)
    decoded = {}
    for name, encoded in r["packages"].items():
        blob = base64.b64decode(encoded, validate=True)
        metadata = checked["package_metadata"][name]
        assert len(blob) == int(metadata["Size"])
        assert hashlib.sha256(blob).hexdigest() == metadata["SHA256"]
        decoded[name] = blob
    destination = STAGE / "packages"
    destination.mkdir(mode=0o700)
    archives = {}
    for name, blob in decoded.items():
        file = destination / (name + ".deb")
        with file.open("xb") as stream:
            stream.write(blob)
        assert run(["dpkg-deb", "--field", str(file), "Package"]).strip() == name
        assert (
            run(["dpkg-deb", "--field", str(file), "Version"]).strip() == EXPECTED[name]
        )
        archives[name] = {
            "path": str(file),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "version": EXPECTED[name],
        }
    (STAGE / "downloaded.json").write_text(json.dumps(archives, indent=2))
    return {
        "status": "PASS",
        "role": r["role"],
        "identity_verified": True,
        "public_archives_received": 3,
        "server_apt_checksums_match": True,
        "packages_installed": False,
        "service_changes": False,
    }


def unit() -> dict[str, str]:
    text = run(
        [
            "systemctl",
            "show",
            "keepalived.service",
            "-p",
            "ActiveState",
            "-p",
            "UnitFileState",
            "-p",
            "ExecMainStartTimestampMonotonic",
            "-p",
            "NRestarts",
        ]
    )
    return dict(line.split("=", 1) for line in text.splitlines())


def protected_unchanged(before: dict[str, Any], after: dict[str, Any]) -> None:
    assert (
        before["boot_id"] == after["boot_id"]
        and before["containers"] == after["containers"]
    )
    for name, values in before["units"].items():
        if name != "keepalived.service":
            assert values == after["units"][name]


def package_delta(before: str, after: str) -> dict[str, str]:
    old = {line.split("\t")[0]: line for line in before.splitlines()}
    new = {line.split("\t")[0]: line for line in after.splitlines()}
    changes = {}
    for key in old.keys() | new.keys():
        if old.get(key) == new.get(key):
            continue
        name = key.split(":")[0]
        assert name in EXPECTED and key in new and name not in changes
        fields = new[key].split("\t")
        assert (
            len(fields) == 3
            and fields[1] == EXPECTED[name]
            and fields[2].strip() == "ii"
        )
        changes[name] = fields[1]
    assert changes == EXPECTED
    return changes


def install(r: dict[str, Any], m: dict[str, Any]) -> dict[str, Any]:
    b = m["backup"]
    b.trusted(STAGE)
    assert not (STAGE / "installed.json").exists()
    retry = (STAGE / "install.log").exists()
    if retry:
        before = json.loads((STAGE / "state-before.json").read_text())
        current = b.system_state()
        protected_unchanged(before, current)
        assert current["packages"] == before["packages"]
        manifest = json.loads((BACKUP / "manifest.json").read_text())
        assert all(
            b.tree(source) == manifest["sources"][str(source)] for source in b.SOURCES
        )
        assert (
            unit()["ActiveState"] == "inactive"
            and unit()["ExecMainStartTimestampMonotonic"] == "0"
        )
        assert not (STAGE / "install-attempt-1.log").exists()
    else:
        _, before = baseline(m)
    archives = json.loads((STAGE / "downloaded.json").read_text())
    checked = json.loads((STAGE / "preflight.json").read_text())
    assert set(archives) == set(EXPECTED)
    paths = []
    for name in EXPECTED:
        file = STAGE / "packages" / (name + ".deb")
        b.trusted(file)
        assert archives[name]["path"] == str(file)
        assert hashlib.sha256(file.read_bytes()).hexdigest() == archives[name]["sha256"]
        paths.append(str(file))
    cache = STAGE / "apt-cache"
    assert not cache.exists()
    cache.mkdir(mode=0o700)
    (cache / "partial").mkdir(mode=0o700)
    for file in map(Path, paths):
        name = file.stem
        rows = [
            row for row in checked["downloads"] if row["file"].startswith(name + "_")
        ]
        assert len(rows) == 1 and Path(rows[0]["file"]).name == rows[0]["file"]
        with (cache / rows[0]["file"]).open("xb") as stream:
            stream.write(file.read_bytes())
    cache_option = "Dir::Cache::archives=" + str(cache)
    command = apt_command(False)
    command[1:1] = ["-o", cache_option]
    simulation = run(
        [
            "apt-get",
            "--simulate",
            "--no-install-recommends",
            "--no-upgrade",
            "install",
            *[k + "=" + v for k, v in EXPECTED.items()],
        ]
    )
    package_set(simulation)
    os.umask(0o077)
    if not retry:
        (STAGE / "state-before.json").write_text(json.dumps(before, indent=2))
    else:
        os.rename(STAGE / "install.log", STAGE / "install-attempt-1.log")
    mask = Path("/run/systemd/system/keepalived.service")
    if not retry:
        assert not mask.exists() and not mask.is_symlink()
        run(["systemctl", "mask", "--runtime", "keepalived.service"])
    assert mask.is_symlink() and os.readlink(mask) == "/dev/null"
    assert unit()["ActiveState"] == "inactive"
    result = subprocess.run(command, capture_output=True, timeout=120, env=ENV)
    (STAGE / "install.log").write_bytes(result.stdout + result.stderr)
    if result.returncode:
        return {
            "status": "STOPPED",
            "role": r["role"],
            "identity_verified": True,
            "install_exit": result.returncode,
            "runtime_mask_retained": True,
        }
    run(["systemctl", "disable", "keepalived.service"])
    state = unit()
    assert (
        state["ActiveState"] == "inactive"
        and state["ExecMainStartTimestampMonotonic"] == "0"
    )
    assert state["UnitFileState"] == "masked-runtime"
    assert not any(any(Path(f"/etc/rc{i}.d").glob("S*keepalived")) for i in range(7))
    assert not Path(
        "/etc/systemd/system/multi-user.target.wants/keepalived.service"
    ).is_symlink()
    after = b.system_state()
    protected_unchanged(before, after)
    changes = package_delta(before["packages"], after["packages"])
    assert not run(["dpkg", "--audit"]).strip()
    (STAGE / "installed.json").write_text(
        json.dumps({"packages": changes, "unit": state}, indent=2)
    )
    return {
        "status": "PASS",
        "role": r["role"],
        "identity_verified": True,
        "installed_packages": changes,
        "package_changes_outside_scope": 0,
        "runtime_mask_retained_until_configuration": True,
        "keepalived": state,
        "protected_units_containers_and_boot_unchanged": True,
        "vip_present": False,
    }


def atomic(path: Path, content: bytes, mode: int) -> None:
    temporary = path.with_name(path.name + ".w3-new")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def health() -> bool:
    connection = http.client.HTTPConnection("127.0.0.1", 18081, timeout=2)
    try:
        connection.request("GET", "/ingress-healthz")
        response = connection.getresponse()
        return response.status == 200 and json.loads(response.read(513)) == {
            "status": "ok",
            "component": "nginx",
        }
    except (OSError, ValueError):
        return False
    finally:
        connection.close()


def configure(r: dict[str, Any], m: dict[str, Any]) -> dict[str, Any]:
    b = m["backup"]
    b.trusted(STAGE)
    assert (STAGE / "installed.json").is_file() and not (
        STAGE / "configured.json"
    ).exists()
    before = json.loads((STAGE / "state-before.json").read_text())
    current = b.system_state()
    protected_unchanged(before, current)
    package_delta(before["packages"], current["packages"])
    assert (
        unit()["UnitFileState"] == "masked-runtime"
        and unit()["ActiveState"] == "inactive"
    )
    original = (BACKUP / "saved/0/nginx.conf").read_bytes()
    nginx = Path("/etc/campus-meals/ingress/nginx.conf")
    assert nginx.read_bytes() == original
    changed = m["patch"].candidate(original.decode()).encode()
    assert hashlib.sha256(changed).hexdigest() == r["candidate_nginx_sha256"]
    check_path = Path("/usr/local/lib/campus-meals/check-ingress")
    keep_path = Path("/etc/keepalived/keepalived.conf")
    for parent in (check_path.parent, keep_path.parent):
        b.trusted(parent)
        parent.mkdir(mode=0o755, exist_ok=True)
        assert all(p.stat().st_mode & 0o001 for p in (parent, *parent.parents))
    assert not check_path.exists() and not check_path.is_symlink()
    if keep_path.exists():
        b.trusted(keep_path)
        run(
            [
                "cp",
                "-a",
                "--",
                str(keep_path),
                str(STAGE / "package-original-keepalived.conf"),
            ]
        )
    checker = r["checker"].encode()
    improved, basic = r["improved"].encode(), r["baseline"].encode()
    assert improved.count(b"172.23.97.200/24 dev ens3") == 1
    assert b"track_script" in improved and b"track_script" not in basic
    os.umask(0o077)
    (STAGE / "keepalived.baseline.conf").write_bytes(basic)
    (STAGE / "keepalived.improved.conf").write_bytes(improved)
    candidate = nginx.with_name("nginx.candidate-w3-20261211.conf")
    assert not candidate.exists() and not candidate.is_symlink()
    reload_attempted = False
    try:
        atomic(check_path, checker, 0o755)
        atomic(keep_path, improved, 0o644)
        run(["/usr/sbin/keepalived", "--config-test", "--use-file", str(keep_path)])
        run(
            [
                "/usr/sbin/keepalived",
                "--config-test",
                "--use-file",
                str(STAGE / "keepalived.baseline.conf"),
            ]
        )
        atomic(candidate, changed, stat.S_IMODE(nginx.stat().st_mode))
        run(
            [
                "docker",
                "exec",
                "campus-meals-ingress",
                "nginx",
                "-c",
                "/etc/campus-ingress/" + candidate.name,
                "-t",
            ]
        )
        os.replace(candidate, nginx)
        reload_attempted = True
        run(
            [
                "docker",
                "exec",
                "campus-meals-ingress",
                "nginx",
                "-c",
                "/etc/campus-ingress/nginx.conf",
                "-s",
                "reload",
            ]
        )
        for _ in range(10):
            if health():
                break
            time.sleep(0.5)
        assert health()
        run(["runuser", "-u", "nobody", "--", str(check_path)])
        assert (
            unit()["ActiveState"] == "inactive"
            and unit()["ExecMainStartTimestampMonotonic"] == "0"
        )
        run(["systemctl", "unmask", "--runtime", "keepalived.service"])
        state = unit()
        assert (
            state["UnitFileState"] == "disabled" and state["ActiveState"] == "inactive"
        )
        protected_unchanged(before, b.system_state())
        identity(r)
        result = {
            "status": "PASS",
            "role": r["role"],
            "identity_verified": True,
            "keepalived": state,
            "both_keepalived_configs_parse": True,
            "nginx_candidate_parse": True,
            "local_health_status": 200,
            "checker_as_nobody_exit": 0,
            "nginx_reload_performed": True,
            "container_restart_performed": False,
            "reboot_performed": False,
            "protected_units_containers_and_boot_unchanged": True,
            "vip_present": False,
            "files": {
                str(p): {
                    "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                    "mode": oct(stat.S_IMODE(p.stat().st_mode)),
                    "uid": p.stat().st_uid,
                    "gid": p.stat().st_gid,
                }
                for p in (nginx, check_path, keep_path)
            },
        }
        (STAGE / "configured.json").write_text(json.dumps(result, indent=2))
        return result
    except Exception:
        assert nginx.read_bytes() in (original, changed)
        atomic(nginx, original, 0o644)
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
        if reload_attempted:
            run(
                [
                    "docker",
                    "exec",
                    "campus-meals-ingress",
                    "nginx",
                    "-c",
                    "/etc/campus-ingress/nginx.conf",
                    "-s",
                    "reload",
                ]
            )
        for path, blob in (
            (check_path, checker),
            (keep_path, improved),
            (candidate, changed),
        ):
            if path.exists():
                assert not path.is_symlink() and path.read_bytes() == blob
                path.unlink()
        saved = STAGE / "package-original-keepalived.conf"
        if saved.exists():
            run(["cp", "-a", "--", str(saved), str(keep_path)])
        run(["systemctl", "disable", "keepalived.service"])
        assert unit()["ActiveState"] == "inactive"
        result = {
            "status": "ROLLED_BACK",
            "role": r["role"],
            "identity_verified": True,
            "original_nginx_restored": True,
            "new_checker_removed": True,
            "packages_retained_inactive": True,
            "vip_present": False,
        }
        (STAGE / "configuration-failure.json").write_text(json.dumps(result, indent=2))
        return result


def diagnose(r: dict[str, Any], m: dict[str, Any]) -> dict[str, Any]:
    b = m["backup"]
    b.trusted(STAGE)
    before = json.loads((STAGE / "state-before.json").read_text())
    current = b.system_state()
    protected_unchanged(before, current)
    return {
        "status": "PASS",
        "role": r["role"],
        "identity_verified": True,
        "read_only": True,
        "keepalived": unit(),
        "package_list_unchanged": before["packages"] == current["packages"],
        "protected_units_containers_and_boot_unchanged": True,
        "apt_errors": [
            line[:500]
            for line in (STAGE / "install.log").read_text().splitlines()
            if line.startswith(("E:", "W:", "N:"))
        ],
    }


def verify(r: dict[str, Any], m: dict[str, Any]) -> dict[str, Any]:
    b = m["backup"]
    b.trusted(STAGE)
    before = json.loads((STAGE / "state-before.json").read_text())
    after = b.system_state()
    protected_unchanged(before, after)
    changes = package_delta(before["packages"], after["packages"])
    manifest = json.loads((BACKUP / "manifest.json").read_text())
    original_tree = manifest["sources"][str(b.SOURCES[0])]
    assert b.tree(BACKUP / "saved/0") == original_tree
    assert b.tree(BACKUP / "restore-check/0") == original_tree
    expected = json.loads(json.dumps(original_tree))
    changed = m["patch"].candidate((BACKUP / "saved/0/nginx.conf").read_text()).encode()
    expected["entries"]["nginx.conf"].update(
        bytes=len(changed), sha256=hashlib.sha256(changed).hexdigest()
    )
    assert b.tree(b.SOURCES[0]) == expected
    installed = json.loads((STAGE / "configured.json").read_text())
    for name, value in installed["files"].items():
        file = Path(name)
        b.trusted(file)
        assert hashlib.sha256(file.read_bytes()).hexdigest() == value["sha256"]
        assert oct(stat.S_IMODE(file.stat().st_mode)) == value["mode"]
        assert (
            file.stat().st_uid == value["uid"] == 0
            and file.stat().st_gid == value["gid"] == 0
        )
    state = unit()
    assert state["ActiveState"] == "inactive" and state["UnitFileState"] == "disabled"
    assert state["ExecMainStartTimestampMonotonic"] == "0" and state["NRestarts"] == "0"
    assert not Path("/run/systemd/system/keepalived.service").is_symlink()
    assert not any(any(Path(f"/etc/rc{i}.d").glob("S*keepalived")) for i in range(7))
    run(
        [
            "/usr/sbin/keepalived",
            "--config-test",
            "--use-file",
            "/etc/keepalived/keepalived.conf",
        ]
    )
    run(
        [
            "/usr/sbin/keepalived",
            "--config-test",
            "--use-file",
            str(STAGE / "keepalived.baseline.conf"),
        ]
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
    run(["runuser", "-u", "nobody", "--", "/usr/local/lib/campus-meals/check-ingress"])
    assert health() and not run(["dpkg", "--audit"]).strip()
    return {
        "status": "PASS",
        "role": r["role"],
        "identity_verified": True,
        "read_only": True,
        "keepalived": state,
        "packages": changes,
        "package_changes_outside_scope": 0,
        "ingress_only_exact_health_patch_changed": True,
        "other_ingress_content_modes_owners_unchanged": True,
        "original_saved_and_restore_copy_unchanged": True,
        "installed_files_match": True,
        "both_keepalived_configs_parse": True,
        "nginx_config_parse": True,
        "checker_as_nobody_exit": 0,
        "local_health_status": 200,
        "protected_units_containers_and_boot_unchanged": True,
        "vip_present": False,
        "observed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def main(r: dict[str, Any], sources: dict[str, str]) -> dict[str, Any]:
    identity(r)
    m = modules(sources)
    actions = {
        "preflight": preflight,
        "download": download,
        "receive": receive,
        "install": install,
        "configure": configure,
        "diagnose": diagnose,
        "verify": verify,
    }
    assert r["action"] in actions
    return actions[r["action"]](r, m)


if __name__ == "__main__":
    try:
        print(json.dumps(main(globals()["REQUEST"], globals()["COMPONENTS"])))
    except Exception as error:
        print(
            json.dumps(
                {
                    "status": "STOPPED",
                    "error_type": type(error).__name__,
                    "raw_details_withheld": True,
                }
            )
        )
        raise SystemExit(1) from None
