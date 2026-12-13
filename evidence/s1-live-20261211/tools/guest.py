"""Bounded S1 preparation and controls; installed helpers are never replaced."""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any

EDGES = {"edge-app-01", "edge-app-02"}
VIP = "172.23.97.200"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


def run(args: list[str], body: bytes | None = None, timeout: int = 120) -> bytes:
    p = subprocess.run(args, input=body, capture_output=True, timeout=timeout, env=ENV)
    if p.returncode:
        raise ValueError("Fixed command failed; private details withheld")
    return p.stdout


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def trusted(path: Path) -> None:
    for p in (path, *path.parents):
        assert not p.is_symlink()
        if p.exists():
            assert p.stat().st_uid == 0 and not stat.S_IMODE(p.stat().st_mode) & 0o022


def atomic(path: Path, data: bytes, mode: int = 0o600) -> None:
    trusted(path)
    temporary = path.with_name(path.name + ".s1-new")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def trusted_ssh_key(path: Path) -> None:
    import pwd

    assert str(path) == "/home/mealsops/.ssh/authorized_keys"
    owner = pwd.getpwnam("mealsops").pw_uid
    for p in (path, *path.parents):
        metadata = p.lstat()
        assert not stat.S_ISLNK(metadata.st_mode)
        assert metadata.st_uid in {0, owner} and not metadata.st_mode & 0o022
    assert path.is_file()


def trusted_backup_source(path: Path) -> None:
    if str(path) == "/home/mealsops/.ssh/authorized_keys":
        trusted_ssh_key(path)
    elif str(path) in {
        "/etc/campus-meals/p4/runtime-db",
        "/etc/campus-meals/benchmark/db-password",
    }:
        trusted(path.parent)
        metadata = path.lstat()
        assert stat.S_ISREG(metadata.st_mode)
        assert metadata.st_uid == 65534 and stat.S_IMODE(metadata.st_mode) == 0o400
    else:
        trusted(path)


def alert_states() -> list[dict[str, Any]]:
    with urllib.request.urlopen(
        "http://127.0.0.1:9090/api/v1/alerts", timeout=4
    ) as response:
        data = json.loads(response.read(1_000_000))
    assert data["status"] == "success"
    return [
        {
            "name": row["labels"].get("alertname"),
            "instance": row["labels"].get("instance"),
            "state": row["state"],
            "activeAt": row["activeAt"],
            "value": row["value"],
        }
        for row in data["data"]["alerts"]
    ]


def validate_request(r: dict[str, Any]) -> None:
    assert r["scope"] == "user-approved-w3-s1-step4"
    assert r["role"] in {*EDGES, "ops-01", "db-primary", "db-replica"}
    assert re.fullmatch(r"s1-20261211-[a-z0-9-]+", r["base_run"])
    assert time.time() < r["expires_epoch"]
    assert (
        dt.datetime.now(dt.timezone(dt.timedelta(hours=9))).date().isoformat()
        == r["service_date"]
        == "2026-12-11"
    )


def identity(r: dict[str, Any]) -> None:
    validate_request(r)
    assert os.geteuid() == 0
    expected = r["identity"]
    assert (
        json.loads(Path("/etc/campus-meals/remote/identity.json").read_text())
        == expected
    )
    assert (
        Path("/var/lib/cloud/data/instance-id").read_text().strip()
        == expected["instance_id"]
    )
    assert run(["hostname", "-s"]).decode().strip() == expected["hostname"]
    manifest = Path("/opt/campus-meals/remote/bundle-manifest.json")
    assert digest(manifest.read_bytes()) == expected["bundle_sha256"]
    assert all(
        digest((manifest.parent / n).read_bytes()) == h
        for n, h in json.loads(manifest.read_text())["files"].items()
    )
    assert (
        run(["timedatectl", "show", "-p", "NTPSynchronized"]).decode().strip()
        == "NTPSynchronized=yes"
    )
    assert not Path("/var/lib/campus-meals/remote/helper-maintenance.json").exists()
    if "token" in r and r["role"] == "ops-01":
        owner = json.loads(
            Path("/var/lib/campus-meals/remote/operation.lock/owner.json").read_text()
        )
        assert owner == {
            "run_id": r["run_id"],
            "operation": "profile",
            "token": r["token"],
        }


def adapter(r: dict[str, Any]) -> Any:
    sys.path.insert(0, "/opt/campus-meals/remote")
    from deploy.p8.alignment_guest import LinuxActions

    a: Any = object.__new__(LinuxActions)
    a.root, a.role, a.runner = Path("/"), r["role"], subprocess.run
    a.context = SimpleNamespace(
        root=Path("/"),
        role=r["role"],
        run_id=r["run_id"],
        inventory_identity=r["identity"],
    )
    a.state_path = (
        Path("/var/lib/campus-meals/s1") / r["base_run"] / "unused-reader-state.json"
    )
    a.config = json.loads(Path("/etc/campus-meals/remote/e-approved.json").read_text())
    return a


def profile_data(a: Any) -> dict[str, Any]:
    from deploy.p8.alignment_guest import TABLES

    return {
        p: {
            "rows_sha256": a.data_digest(p),
            "counts": {
                t: int(a.sql("SELECT COUNT(*) FROM " + db + "." + t + ";"))
                for t in TABLES
            },
        }
        for p, db in (("work", "campus_meals"), ("benchmark", "campus_meals_bench"))
    }


def containers(role: str) -> dict[str, Any]:
    if role in EDGES:
        names = ["campus-meals-web", "campus-meals-redis", "campus-meals-ingress"]
    elif role in {"db-primary", "db-replica"}:
        names = [
            "campus-meals-primary" if role == "db-primary" else "campus-meals-replica"
        ]
    else:
        names = run(["docker", "ps", "-q"]).decode().split()
        assert len(names) == 2
    values = json.loads(run(["docker", "inspect", *names]))
    return {
        v["Name"]: {
            "id": v["Id"],
            "image": v["Image"],
            "started": v["State"]["StartedAt"],
            "running": v["State"]["Running"],
            "restarts": v["RestartCount"],
        }
        for v in values
    }


def vip_status() -> dict[str, Any]:
    text = run(
        ["systemctl", "show", "keepalived", "-p", "ActiveState", "-p", "UnitFileState"]
    ).decode()
    state: dict[str, Any] = dict(line.split("=", 1) for line in text.splitlines())
    rows = json.loads(run(["ip", "-j", "-4", "address", "show", "dev", "ens3"]))
    state["vip_present"] = any(
        v.get("local") == VIP for row in rows for v in row.get("addr_info", [])
    )
    return state


def check_config_pair(improved: str, baseline: str) -> None:
    assert (
        improved.count("172.23.97.200/24 dev ens3")
        == baseline.count("172.23.97.200/24 dev ens3")
        == 1
    )
    assert "track_script" in improved and "track_script" not in baseline
    assert "virtual_router_id 51" in improved and "virtual_router_id 51" in baseline
    assert "unicast" not in improved and "unicast" not in baseline


def main(r: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any]
    identity(r)
    os.umask(0o077)
    role, action = r["role"], r["action"]
    base = Path("/var/lib/campus-meals/s1") / r["base_run"]
    a = adapter(r)
    if action == "inspect-edge":
        assert role in EDGES
        old_opened = Path("/etc/campus-meals/remote/e-ingress-open.conf").read_text()
        live = Path("/etc/campus-meals/ingress/nginx.conf").read_text()
        assert digest(old_opened.encode()) == a.config["ingress_sha256"]
        return {
            "read_only": True,
            "profile": a.snapshot()["profile"],
            "vip": vip_status(),
            "live_nginx_sha256": digest(live.encode()),
            "e_ingress_matches_live": old_opened == live,
            "w3_health_present": "/ingress-healthz" in live,
        }
    if action == "vrrp-listen":
        assert role in EDGES
        observations: list[dict[str, Any]] = []
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, 112) as listener:
            listener.setsockopt(
                socket.IPPROTO_IP,
                socket.IP_ADD_MEMBERSHIP,
                socket.inet_aton("224.0.0.18") + socket.inet_aton(r["identity"]["ip"]),
            )
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and len(observations) < 20:
                listener.settimeout(max(0.01, deadline - time.monotonic()))
                try:
                    packet, address = listener.recvfrom(2048)
                except TimeoutError:
                    break
                length = (packet[0] & 15) * 4
                if len(packet) >= length + 4:
                    observations.append(
                        {
                            "source": address[0],
                            "vrid": packet[length + 1],
                            "priority": packet[length + 2],
                            "ttl": packet[8],
                            "observed_utc": dt.datetime.now(
                                dt.timezone.utc
                            ).isoformat(),
                        }
                    )
        assert all(
            row["source"] in r["edge_ips"] for row in observations if row["vrid"] == 51
        )
        return {
            "read_only": True,
            "packets": observations,
            "unexpected_vrid51_sources": 0,
        }
    if action == "stage":
        assert "token" in r
        trusted(base)
        base.parent.mkdir(mode=0o700, exist_ok=True)
        if base.exists():
            assert role == "edge-app-01" and r.get("resume_partial") is True
            assert {p.name for p in base.iterdir()} == {
                "file-" + str(i) for i in range(6)
            }
        else:
            base.mkdir(mode=0o700)
        protected = [
            Path("/etc/campus-meals/remote/e-approved.json"),
            Path("/home/mealsops/.ssh/authorized_keys"),
        ]
        if role in EDGES:
            assert vip_status() == {
                "ActiveState": "inactive",
                "UnitFileState": "disabled",
                "vip_present": False,
            }
            protected += [
                Path(p)
                for p in (
                    "/etc/campus-meals/remote/e-ingress-open.conf",
                    "/etc/campus-meals/ingress/nginx.conf",
                    "/etc/keepalived/keepalived.conf",
                    "/usr/local/lib/campus-meals/check-ingress",
                    "/etc/campus-meals/p4/runtime-db",
                    "/etc/campus-meals/benchmark/db-password",
                )
            ]
        before: dict[str, Any] = {
            "boot": digest(Path("/proc/sys/kernel/random/boot_id").read_bytes()),
            "containers": containers(role),
            "files": {str(p): digest(p.read_bytes()) for p in protected},
        }
        assert all(v["running"] for v in before["containers"].values())
        for i, p in enumerate(protected):
            trusted_backup_source(p)
            backup = base / ("file-" + str(i))
            if backup.exists():
                assert r.get("resume_partial") is True and not backup.is_symlink()
                assert digest(backup.read_bytes()) == digest(p.read_bytes())
                assert (backup.stat().st_uid, backup.stat().st_mode) == (
                    p.stat().st_uid,
                    p.stat().st_mode,
                )
            else:
                run(["cp", "-a", "--", str(p), str(backup)])
        if role in EDGES:
            config_file = protected[0]
            opened_file = Path("/etc/campus-meals/remote/e-ingress-open.conf")
            opened = opened_file.read_text()
            assert digest(opened.encode()) == a.config["ingress_sha256"]
            namespace: dict[str, Any] = {}
            exec(
                compile(r["patch_source"], "reviewed-ingress-patch", "exec"), namespace
            )
            current_nginx = Path("/etc/campus-meals/ingress/nginx.conf").read_text()
            assert namespace["candidate"](opened) == current_nginx
            assert digest(current_nginx.encode()) == r["w3_nginx_sha256"]
            original_config = config_file.read_bytes()
            candidate = dict(a.config, ingress_sha256=digest(current_nginx.encode()))
            try:
                atomic(opened_file, current_nginx.encode())
                atomic(config_file, json.dumps(candidate, indent=2).encode())
                a.config = candidate
                a.preflight({"profile": "work"})
                a.verify("work")
            except Exception:
                atomic(opened_file, opened.encode())
                atomic(config_file, original_config)
                raise
            before["final_files"] = {
                **before["files"],
                str(config_file): digest(config_file.read_bytes()),
                str(opened_file): digest(opened_file.read_bytes()),
            }
            atomic(base / "e-staged.json", config_file.read_bytes())
            atomic(base / "nginx-work.conf", current_nginx.encode(), 0o644)
            for variant in ("baseline", "improved"):
                atomic(base / (variant + ".conf"), r[variant].encode())
            check_config_pair(r["improved"], r["baseline"])
        else:
            a.preflight(
                {
                    "profile": "work",
                    **(
                        {"baseline": r["baseline_descriptor"]}
                        if role == "db-primary"
                        else {}
                    ),
                }
            )
            before["final_files"] = before["files"]
        if role in {"db-primary", "db-replica"}:
            before["profiles"] = profile_data(a)
        if role == "db-primary":
            before["grants"] = {
                u + "@" + h: a.sql(f"SHOW GRANTS FOR '{u}'@'{h}';").splitlines()
                for u, h, _ in a.writers()
            }
        atomic(base / "before.json", json.dumps(before).encode())
        return {
            "server_local_backup": True,
            "w3_e_reference_aligned": role in EDGES,
            "helper_changed": False,
            "profiles": before.get("profiles"),
            "boot_sha256": before["boot"],
        }
    trusted(base)
    before = json.loads((base / "before.json").read_text())
    assert (
        digest(Path("/proc/sys/kernel/random/boot_id").read_bytes()) == before["boot"]
    )
    if action == "database":
        assert role in {"db-primary", "db-replica"}
        result = {"profiles": profile_data(a)}
        if role == "db-primary":
            result["stock"] = a.sql(
                "SELECT id,service_date,supply,remaining FROM campus_meals_bench.daily_inventory WHERE id=200;"
            )
        return result
    if action == "ledger":
        assert role == "db-primary" and re.fullmatch("s1-[a-z0-9-]+", r["trial_id"])
        prefix = "s1-" + r["trial_id"] + "-%"
        rows = a.sql(
            "SELECT i.request_key,i.order_id,o.quantity,o.inventory_id,o.status,(SELECT COUNT(*) FROM campus_meals_bench.order_events e WHERE e.order_id=o.id) FROM campus_meals_bench.idempotency_requests i JOIN campus_meals_bench.orders o ON o.id=i.order_id WHERE i.request_key LIKE '"
            + prefix
            + "' ORDER BY i.request_key;"
        )
        return {
            "rows": [line.split("\t") for line in rows.splitlines()],
            "profiles": profile_data(a),
            "stock": a.sql(
                "SELECT id,service_date,supply,remaining FROM campus_meals_bench.daily_inventory WHERE id=200;"
            ),
        }
    if action == "status":
        assert role in EDGES
        if "sample_at_epoch" in r:
            assert time.time() <= r["sample_at_epoch"] <= time.time() + 10
            while time.time() < r["sample_at_epoch"]:
                time.sleep(min(0.05, r["sample_at_epoch"] - time.time()))
        started = time.time()
        vip = vip_status()
        ended = time.time()
        return {
            "vip": vip,
            "vip_observation_start_epoch": started,
            "vip_observation_end_epoch": ended,
            "containers": containers(role),
            "profile": a.snapshot()["profile"],
            "guest_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        }
    if action == "cancel-observer":
        assert role == "ops-01" and "token" in r
        assert re.fullmatch("s1-[a-z0-9-]+", r["trial_id"])
        path = base / (r["trial_id"] + ".cancel.json")
        assert (base / (r["trial_id"] + ".ready.json")).exists()
        if not path.exists():
            atomic(
                path,
                json.dumps(
                    {"cancelled_utc": dt.datetime.now(dt.timezone.utc).isoformat()}
                ).encode(),
            )
        return {"cancellation_requested": True, "trial_id": r["trial_id"]}
    if action == "probe-status":
        assert role == "ops-01" and re.fullmatch("[a-z0-9-]+", r["trial_id"])
        ready = base / (r["trial_id"] + ".ready.json")
        result = {"ready": ready.exists(), "alerts": alert_states()}
        if ready.exists():
            result["metadata"] = json.loads(ready.read_text())
            rows = base / (r["trial_id"] + ".jsonl")
            result["samples"] = [
                json.loads(line)
                for line in rows.read_text().splitlines()
                if line.strip()
            ]
        return result
    if action in {"configure", "start", "stop", "fault", "recover"}:
        assert role in EDGES and "token" in r
        # Cleanup is allowed after the trial deadline; no new activation/fault is.
        if action in {"configure", "start", "fault"}:
            assert time.time() < r["window_end_epoch"] <= r["window_start_epoch"] + 1800
            assert 0 <= time.time() - r["address_observed_epoch"] <= 900
        if action == "configure":
            assert (
                vip_status()["ActiveState"] == "inactive"
                and not vip_status()["vip_present"]
            )
            assert r["variant"] in {"baseline", "improved"}
            data = (base / (r["variant"] + ".conf")).read_bytes()
            atomic(Path("/etc/keepalived/keepalived.conf"), data, 0o644)
            run(
                [
                    "keepalived",
                    "--config-test",
                    "--use-file",
                    "/etc/keepalived/keepalived.conf",
                ]
            )
        elif action == "start":
            assert vip_status()["UnitFileState"] == "disabled"
            run(["systemctl", "start", "keepalived"])
        elif action == "stop":
            run(["systemctl", "stop", "keepalived"])
            assert (
                vip_status()["ActiveState"] == "inactive"
                and not vip_status()["vip_present"]
            )
        else:
            name = r["container"]
            assert name in {"campus-meals-web", "campus-meals-ingress"}
            assert role == "edge-app-01"
            previous = containers(role)["/" + name]
            assert previous["image"] == before["containers"]["/" + name]["image"]
            if action == "fault" and "fault_at_epoch" in r:
                assert time.time() <= r["fault_at_epoch"] <= time.time() + 10
                while time.time() < r["fault_at_epoch"]:
                    time.sleep(min(0.1, r["fault_at_epoch"] - time.time()))
            stamp = dt.datetime.now(dt.timezone.utc).isoformat()
            if action == "fault":
                assert previous["running"] and a.snapshot()["profile"] == "benchmark"
                if name == "campus-meals-ingress":
                    assert vip_status()["vip_present"] is (
                        r.get("external_path") is not True
                    )
                run(["docker", "stop", "--time", "10", name], timeout=30)
            else:
                assert not previous["running"]
                run(["docker", "start", name], timeout=30)
            return {
                "container": name,
                "command_utc": stamp,
                "confirmed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                "running": containers(role)["/" + name]["running"],
            }
        return {"vip": vip_status()}
    if action == "source":
        assert role in EDGES and "token" in r
        assert (
            vip_status()["ActiveState"] == "inactive"
            and not vip_status()["vip_present"]
        )
        assert a.snapshot()["profile"] == "benchmark"
        from deploy.p8.prepare import validate_tester_address

        address = validate_tester_address(r["tester_ip"])
        assert ipaddress.IPv4Address(address).is_private
        live, _, _ = a.ingress_config()
        assert live.read_text() == a.benchmark_ingress()
        config_file = Path("/etc/campus-meals/remote/e-approved.json")
        old = dict(a.config)
        a.config = dict(old, benchmark_source_ip=address)
        desired = a.benchmark_ingress()
        atomic(config_file, json.dumps(a.config, indent=2).encode())
        try:
            a.reload(desired)
        except Exception:
            atomic(config_file, json.dumps(old, indent=2).encode())
            a.config = old
            a.reload(a.benchmark_ingress())
            raise
        return {"single_tester_ip": address, "nginx_reloaded": True}
    if action == "final":
        assert not Path("/var/lib/campus-meals/remote/operation.lock").exists()
        assert all(
            digest(Path(p).read_bytes()) == h for p, h in before["final_files"].items()
        )
        current = containers(role)
        for name, old in before["containers"].items():
            value = current[name]
            assert value["running"] and value["image"] == old["image"]
            if name == "/campus-meals-web":
                continue
            assert value["id"] == old["id"]
            if name != "/campus-meals-ingress":
                assert value == old
        a.preflight({"profile": "work"})
        if role in EDGES:
            a.verify("work")
            assert vip_status() == {
                "ActiveState": "inactive",
                "UnitFileState": "disabled",
                "vip_present": False,
            }
        if role == "db-primary":
            assert {
                u + "@" + h: a.sql(f"SHOW GRANTS FOR '{u}'@'{h}';").splitlines()
                for u, h, _ in a.writers()
            } == before["grants"]
        result = {
            "boot_preserved": True,
            "protected_files_preserved": True,
            "protected_containers_preserved": True,
            "work_ready": True,
        }
        if role in {"db-primary", "db-replica"}:
            result["profiles"] = profile_data(a)
            assert result["profiles"] == before["profiles"]
        return result
    raise ValueError("Unknown S1 action")


if __name__ == "__main__":
    r = globals()["REQUEST"]
    try:
        print(
            json.dumps(
                {"status": "PASS", "role": r["role"], "action": r["action"], **main(r)}
            )
        )
    except Exception as error:
        print(
            json.dumps(
                {
                    "status": "STOPPED",
                    "role": r["role"],
                    "action": r["action"],
                    "error_type": type(error).__name__,
                    "details_withheld": True,
                }
            )
        )
        raise SystemExit(2) from None
