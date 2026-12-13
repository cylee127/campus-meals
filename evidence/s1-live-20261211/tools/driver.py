"""Pinned transport and fresh per-operation review for the approved S1 scope."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

WORK = Path(__file__).resolve().parent
ROOT = WORK.parents[1]
OUT = ROOT / "evidence/s1-live-20261211"
sys.path.insert(0, str(ROOT))
from deploy.remote.core import (  # noqa: E402
    Gateway,
    expected_identity,
    validate_inventory,
)
from deploy.remote.execute import (  # noqa: E402
    ReviewedETransport,
    digest,
    dispatch,
    validate_review,
)
from deploy.remote.transport import SshTransport, ssh_runtime  # noqa: E402

ROLES = ("ops-01", "edge-app-01", "edge-app-02", "db-primary", "db-replica")
GATEWAY_MUTEX = threading.RLock()


def extra_trial_approved() -> bool:
    path = WORK / "additional-approval.json"
    return path.is_file() and read(path).get("approved_extra_s1_a_trials") == 1


def improved_retry_approved() -> bool:
    path = WORK / "additional-improved-approval.json"
    return path.is_file() and read(path).get("approved_extra_improved_trials") == 1


def guard_order_budget() -> None:
    count = len(list((WORK / "intents").glob("*-observe.json")))
    if (WORK / "intents/external-orders.json").exists():
        count += 1
    limit = 900 if improved_retry_approved() else 750 if extra_trial_approved() else 600
    assert (count + 1) * 150 <= limit


def read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def save(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def bound() -> dict[str, Any]:
    b: dict[str, Any] = read(WORK / "binding.json")
    assert time.time() < b["expires_epoch"]
    assert (
        dt.datetime.now(dt.timezone(dt.timedelta(hours=9))).date().isoformat()
        == b["service_date"]
    )
    assert all(
        hashlib.sha256((ROOT / n).read_bytes()).hexdigest() == h
        for n, h in b["sources"].items()
    )
    return b


def inventory() -> dict[str, Any]:
    value: dict[str, Any] = validate_inventory(read(WORK / "inventory.json"))
    return value


def gateway(
    label: str, operation: str = "profile", payload: dict[str, Any] | None = None
) -> tuple[Gateway, Path]:
    b, inv = bound(), inventory()
    payload = payload or {"profile": "benchmark"}
    assert re.fullmatch("[a-z0-9-]+", label)
    run_id = b["base_run"] + "-" + label
    review = {
        "format": 1,
        "operation": operation,
        "run_id": run_id,
        "inventory_sha256": digest(inv),
        "payload_sha256": digest(payload),
        "bundle_sha256": inv["bundle_sha256"],
        "reviewed_at": b["reviewed_at"],
        "expires_at": b["expires_at"],
        "targets": sorted(v["vm_id"] for v in inv["hosts"].values()),
        "operator_reviewed": True,
    }
    validate_review(
        review, inv, operation, payload, run_id, now=dt.datetime.now(dt.timezone.utc)
    )
    directory = WORK / "executions" / label
    directory.mkdir(parents=True, exist_ok=False)
    save(directory / "input.json", payload)
    save(directory / "review.json", review)
    transport = SshTransport(
        WORK / "connection/ssh.conf", inventory=inv, enabled=True, timeout=600
    )
    files = [
        WORK / "binding.json",
        WORK / "inventory.json",
        directory / "input.json",
        directory / "review.json",
        WORK / "connection/ssh.conf",
        *[ROOT / n for n in b["sources"]],
    ]
    return Gateway(
        inv,
        ReviewedETransport(transport, review, inv, operation, payload, run_id, files),
        directory / "transport.json",
        run_id,
    ), directory


def call(
    role: str,
    action: str,
    label: str,
    *,
    g: Gateway | None = None,
    extra: dict[str, Any] | None = None,
    source: str = "guest.py",
    timeout: int = 240,
) -> dict[str, Any]:
    b, inv = bound(), inventory()
    assert role in ROLES and re.fullmatch("[a-z0-9-]+", label)
    assert source in {"guest.py", "observer_guest.py", "access_guest.py"}
    assert action in {
        "inspect-edge",
        "vrrp-listen",
        "stage",
        "database",
        "ledger",
        "status",
        "probe-status",
        "cancel-observer",
        "configure",
        "start",
        "stop",
        "fault",
        "recover",
        "source",
        "final",
        "observe",
        "tls",
        "access",
    }
    request: dict[str, Any] = {
        "role": role,
        "action": action,
        "scope": "user-approved-w3-s1-step4",
        "identity": expected_identity(inv, role),
        "base_run": b["base_run"],
        "run_id": g.run_id if g else b["base_run"] + "-" + label,
        "expires_epoch": b["expires_epoch"],
        "service_date": b["service_date"],
        "baseline_descriptor": b["baseline"],
    }
    if g:
        with GATEWAY_MUTEX:
            g.ensure_identity("ops-01")
            g._send("ops-01", "lock.assert", {"operation": "profile"}, False)
        assert g.token
        request["token"] = g.token
    if action in {
        "stage",
        "configure",
        "start",
        "stop",
        "fault",
        "recover",
        "source",
        "observe",
        "cancel-observer",
    }:
        assert g
    if action == "stage" and role.startswith("edge-"):
        reviewed = read(ROOT / "evidence/w3-install-20261211/comparison.json")
        request.update(
            patch_source=(ROOT / "deploy/p7/vip/ingress_patch.py").read_text(),
            baseline=reviewed["baseline_configurations"][role],
            improved=reviewed["configurations"][role],
            w3_nginx_sha256=read(
                ROOT / ("evidence/w3-install-20261211/configure-" + role + ".json")
            )["files"]["/etc/campus-meals/ingress/nginx.conf"]["sha256"],
        )
    if extra:
        assert not set(extra) & set(request)
        request.update(extra)
    code = (WORK / source).read_text()
    script = (
        "exec(compile("
        + repr(code)
        + ",'reviewed-s1','exec'),{'__name__':'__main__','REQUEST':"
        + repr(request)
        + "})\n"
    )
    SshTransport(
        WORK / "connection/ssh.conf", inventory=inv, enabled=True
    ).verify_settings()
    save(
        WORK / "intents" / (label + ".json"),
        {
            "role": role,
            "action": action,
            "started_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "source_sha256": hashlib.sha256(code.encode()).hexdigest(),
        },
    )
    ssh, env = ssh_runtime()
    p = subprocess.run(
        [
            ssh,
            "-F",
            "ssh.conf",
            "-T",
            role,
            "sudo",
            "-n",
            "/usr/bin/python3",
            "-I",
            "-B",
            "-",
        ],
        cwd=WORK / "connection",
        env=env,
        input=script.encode(),
        capture_output=True,
        timeout=timeout,
    )
    try:
        value: dict[str, Any] = json.loads(p.stdout)
        assert value["role"] == role and value["action"] == action
    except Exception:
        value = {
            "status": "STOPPED",
            "role": role,
            "action": action,
            "execution_uncertain": True,
            "raw_details_withheld": True,
        }
    value.update(
        exit_code=p.returncode,
        observed_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
        source_sha256=hashlib.sha256(code.encode()).hexdigest(),
    )
    save(WORK / "results" / (label + ".json"), value)
    save(OUT / "operations" / (label + ".json"), value)
    print(
        json.dumps(
            {k: value.get(k) for k in ("status", "role", "action", "error_type")}
        ),
        flush=True,
    )
    assert p.returncode == 0 and value["status"] == "PASS", (
        "Action stopped; reconcile before retry"
    )
    return value


def operation(label: str, operation: str, payload: dict[str, Any]) -> dict[str, Any]:
    assert operation in {"profile", "reset"}
    if operation == "reset":
        limit = 7 if improved_retry_approved() else 6 if extra_trial_approved() else 5
        assert len(list((WORK / "results").glob("reset-*.json"))) < limit
    g, directory = gateway(label, operation, payload)
    save(
        WORK / "intents" / (label + ".json"),
        {
            "operation": operation,
            "started_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        },
    )
    try:
        result = dispatch(g, operation, directory, payload)
        save(directory / "result.json", result)
        assert result["status"] == "committed"
        value = {
            "status": "PASS",
            "operation": operation,
            "profile": payload.get("profile"),
            "run_id": g.run_id,
        }
    except Exception as error:
        value = {
            "status": "STOPPED",
            "operation": operation,
            "error_type": type(error).__name__,
            "reconciliation_required": True,
        }
    value["observed_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    save(WORK / "results" / (label + ".json"), value)
    save(OUT / "operations" / (label + ".json"), value)
    print(json.dumps(value), flush=True)
    assert value["status"] == "PASS", "E operation stopped; preserve journal"
    return value
