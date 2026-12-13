"""Use existing S1 request/deadline code with an explicit pinned VIP, in ops only."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import ssl
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

FILES = {
    "scenarios/__init__.py",
    "scenarios/load.py",
    "scenarios/endpoint.py",
    "scenarios/http_deadline.py",
    "scenarios/probe.py",
    "app/data/active-corners.json",
}


def cancellable_schedule(
    student: Any, stock: int, trial_id: str, cancel: Path
) -> Iterator[Any]:
    from scenarios.load import Scheduled

    for i in range(150):
        if cancel.exists():
            return
        yield Scheduled(
            i, float(i), student, "order", stock, "s1-" + trial_id + "-" + str(i)
        )


def main(r: dict[str, Any]) -> dict[str, Any]:
    guard: dict[str, Any] = {"__name__": "s1_guard"}
    exec(compile(r["guard_source"], "reviewed-s1-guard", "exec"), guard)
    guard["identity"](r)
    assert r["role"] == "ops-01" and r["action"] in {"observe", "tls"}
    assert r["address"] == "172.23.97.200" and set(r["files"]) == FILES
    base = Path("/var/lib/campus-meals/s1") / r["base_run"]
    guard["trusted"](base)
    assert (base / "before.json").is_file()
    code = base / "observer-code"
    os.umask(0o077)
    code.mkdir(mode=0o700, exist_ok=True)
    for name, contents in r["files"].items():
        path = code / name
        guard["trusted"](path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.exists():
            assert path.read_text() == contents
        else:
            with path.open("x", encoding="utf-8") as stream:
                stream.write(contents)
    sys.path.insert(0, str(code))
    from scenarios.load import Target, login, run_schedule, unsent

    context = ssl.create_default_context(cadata=r["ca_pem"])
    target = Target(443, context, address=r["address"])
    if r["action"] == "tls":
        checks = []
        for path in ("/healthz", "/readyz", "/api/menus"):
            status, data, _ = target.request("GET", path)
            assert status == 200
            checks.append(
                {
                    "path": path,
                    "http_status": status,
                    "status": data.get("status"),
                    "menu_count": len(data.get("menus", []))
                    if path == "/api/menus"
                    else None,
                }
            )
        return {
            "checks": checks,
            "tls_ca_and_hostname_verified": True,
            "business_writes": 0,
        }
    assert "token" in r and r["stock"] == 200 and r["user"] == "load-0000"
    assert r["seconds"] == 150 and re.fullmatch("s1-[a-z0-9-]+", r["trial_id"])
    assert re.fullmatch("[0-9a-f]{64}", r["password"])
    assert time.time() + 165 < r["window_end_epoch"] <= r["expires_epoch"]
    student = login(target, r["user"], r["password"])
    # Same small menu warm-up before every trial; orders start only in the schedule.
    for _ in range(2):
        assert target.request("GET", "/api/menus")[0] == 200
    output = base / (r["trial_id"] + ".jsonl")
    ready = base / (r["trial_id"] + ".ready.json")
    cancel = base / (r["trial_id"] + ".cancel.json")
    assert not output.exists() and not ready.exists()
    zero = time.monotonic() + 1.0
    absolute = time.time() + (zero - time.monotonic())
    metadata = {
        "trial_id": r["trial_id"],
        "zero_epoch": absolute,
        "seconds": 150,
        "rps": 1,
        "stock": 200,
        "address": r["address"],
        "port": 443,
        "maximum_orders": 150,
        "tls_ca_and_hostname_verified": True,
    }
    with output.open("x", encoding="utf-8") as stream:
        guard["atomic"](ready, json.dumps(metadata).encode())

        def write(row: dict[str, Any]) -> None:
            guard["identity"](r)
            scheduled = absolute + row["scheduled"]
            row.update(
                scheduled_utc=scheduled,
                request_utc=absolute + row["start"] if row["started"] else None,
                response_utc=absolute + row["end"] if row["completed"] else None,
                ended_utc=absolute + row["end"] if row["end"] is not None else None,
                timestamp=dt.datetime.fromtimestamp(
                    scheduled, dt.timezone.utc
                ).isoformat(),
                idempotency_key="s1-" + r["trial_id"] + "-" + str(row["request_index"]),
            )
            stream.write(json.dumps(row, allow_nan=False) + "\n")
            stream.flush()

        completed = run_schedule(
            target,
            cancellable_schedule(student, r["stock"], r["trial_id"], cancel),
            zero,
            150,
            write,
            max_workers=8,
            max_lateness=1.0,
        )
        if cancel.exists():
            seen = {row["request_index"] for row in completed}
            for i in range(150):
                if i not in seen:
                    write(unsent(student, "order", float(i), i, "controller_cancelled"))
    rows = [json.loads(line) for line in output.read_text().splitlines()]
    assert len(rows) == 150 and {row["request_index"] for row in rows} == set(
        range(150)
    )
    return {
        "metadata": metadata,
        "samples": rows,
        "sample_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
        "cookies_or_passwords_exported": False,
        "scheduled_orders": 150,
        "successful_order_responses": sum(row["ok"] for row in rows),
        "failed_samples": sum(not row["ok"] for row in rows),
        "cancelled": cancel.exists(),
    }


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
