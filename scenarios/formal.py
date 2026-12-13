"""One reserved baseline or growth trial: one login cohort, warmup, then measurement.

The controller verifies the cloud inventory and DB baseline before invoking this
module. This module never switches profiles, restores a DB or retries HTTP.
"""

import hashlib
import json
import math
import os
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, cast

from scenarios import load

KST = timezone(timedelta(hours=9))
TRIALS = {
    "r10-1": (10, 30),
    "r10-2": (10, 10),
    "r10-3": (10, 10),
    "r100-1": (100, 10),
    "r100-2": (100, 10),
    "r100-3": (100, 10),
}
GROWTH_TRIALS = {"growth-1": (100, 10), "growth-2": (100, 10), "growth-3": (100, 30)}
PRELIMINARY_TRIALS = {"p100-1": (100, 5)}
PEAK_RATES = (10, 25, 50, 100)
PEAK_TRIALS = {
    **{f"peak-{rate}": (rate, 5) for rate in PEAK_RATES},
    **{f"confirm-{rate}": (rate, 10) for rate in PEAK_RATES},
}
SEED = 731
WARMUP_MINUTES = 2


def limits(trial: str) -> dict[str, int]:
    rps, minutes = (TRIALS | PRELIMINARY_TRIALS | GROWTH_TRIALS)[trial]
    return _limits(rps, minutes)


def peak_limits(trial: str) -> dict[str, int]:
    if trial not in PEAK_TRIALS:
        raise ValueError("Unknown peak stage.")
    return _limits(*PEAK_TRIALS[trial])


def _limits(rps: int, minutes: int) -> dict[str, int]:
    mixed = rps * (minutes + WARMUP_MINUTES) * 60
    return {
        "rps": rps,
        "minutes": minutes,
        "users": rps * 10,
        "mixed_requests": mixed,
        "orders": mixed // 5,
        "http": mixed + rps * 10 + 1,
    }


def growth_budget() -> dict[str, int]:
    """Three independent baselines followed by one final benchmark restoration."""
    bounds = [limits(trial) for trial in GROWTH_TRIALS]
    return {
        "trials": len(bounds),
        "warmup_seconds": len(bounds) * WARMUP_MINUTES * 60,
        "measurement_seconds": sum(row["minutes"] * 60 for row in bounds),
        "mixed_requests": sum(row["mixed_requests"] for row in bounds),
        "http": sum(row["http"] for row in bounds),
        "orders": sum(row["orders"] for row in bounds),
        "benchmark_resets": len(bounds) + 1,
        "automatic_retries": 0,
    }


def persist(path: Path, value: dict[str, Any], *, exclusive: bool = False) -> None:
    destination = path if exclusive else path.with_suffix(".pending")
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(value, stream, allow_nan=False, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    if not exclusive:
        os.replace(destination, path)


class BoundedClient:
    """Count uncertain requests before transmission; never refund their budget."""

    def __init__(
        self, target: load.Target, bound: dict[str, int], guard: Callable[[], None]
    ) -> None:
        self.target = target
        self.bound = bound
        self.guard = guard
        self.lock = threading.Lock()
        self.count = 0
        self.orders = 0
        self.phase = "preparation"
        self.phase_count = 0
        self.phase_orders = 0
        self.phase_limit = bound["users"] + 1
        self.phase_order_limit = 0
        self.request_timeout = target.request_timeout

    def set_phase(self, name: str, requests: int) -> None:
        with self.lock:
            self.phase = name
            self.phase_count = self.phase_orders = 0
            self.phase_limit = requests
            self.phase_order_limit = requests // 5

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        *,
        deadline: float | None = None,
    ) -> tuple[int, Any, str]:
        self.guard()
        order = method == "POST" and path == "/api/orders"
        allowed = (
            {("GET", "/api/inventory"), ("POST", "/api/session")}
            if self.phase == "preparation"
            else {
                ("GET", "/api/menus"),
                ("GET", "/api/orders"),
                ("POST", "/api/orders"),
            }
        )
        with self.lock:
            if (
                (method, path) not in allowed
                or self.count >= self.bound["http"]
                or self.phase_count >= self.phase_limit
                or (
                    order
                    and (
                        self.orders >= self.bound["orders"]
                        or self.phase_orders >= self.phase_order_limit
                    )
                )
            ):
                raise ValueError("Request outside the reserved trial budget.")
            self.count += 1
            self.phase_count += 1
            self.orders += int(order)
            self.phase_orders += int(order)
        return self.target.request(method, path, body, headers, deadline=deadline)


def select_stock(value: Any, service_date: str, needed: int) -> list[int]:
    if not isinstance(value, dict) or not isinstance(value.get("inventory"), list):
        raise ValueError("Missing inventory.")
    buckets: dict[str, list[int]] = {name: [] for name in load.CORNERS}
    for row in value["inventory"]:
        if (
            row.get("restaurant_name") in buckets
            and row.get("service_date") == service_date
            and type(row.get("is_available")) in (bool, int)
            and row["is_available"] == 1
            and row.get("price_won", 0) > 0
            and type(row.get("remaining")) is int
            and row["remaining"] >= needed
            and row.get("opens_at") == "00:00:00"
            and row.get("closes_at") == "24:00:00"
            and type(row.get("id")) is int
            and row["id"] > 0
        ):
            buckets[row["restaurant_name"]].append(row["id"])
    if any(len(rows) != 1 for rows in buckets.values()):
        raise ValueError("Require one reviewed, ample all-day item per corner.")
    stock = [buckets[name][0] for name in sorted(buckets)]
    if len(set(stock)) != 5:
        raise ValueError("Require five distinct inventory rows.")
    return stock


def _validate_growth_row(
    row: dict[str, Any], user: int, verb: str, due: float, rps: int
) -> None:
    """Require a matching dispatched slot. Explicit timeouts remain failures."""

    def timing(key: str) -> float:
        value = row.get(key, math.nan)
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError("Expected finite sample timing.")
        return float(value)

    start, end, ms = timing("start"), timing("end"), timing("ms")
    if (
        timing("scheduled") != due
        or row.get("user") != f"load-{user:04}"
        or row.get("verb") != verb
        or row.get("started") is not True
        or type(row.get("completed")) is not bool
        or type(row.get("ok")) is not bool
        or type(row.get("status")) is not int
        or not due - 1e-9 <= start < due + 1 / rps
        or end < start
        or not math.isclose(ms, (end - start) * 1000, abs_tol=1e-5)
        or row.get("outcome")
        not in (
            "success",
            "timeout",
            "http_error",
            "transport_error",
            "invalid_response",
        )
        or row["ok"] != (row["outcome"] == "success")
        or (
            row["ok"]
            and (
                not row["completed"]
                or ms >= 4000
                or row["status"] != (201 if verb == "order" else 200)
            )
        )
    ):
        raise ValueError("Invalid growth sample or undispatched request.")


def verify_growth_samples(
    directory: Path, *, trial: str, phase: str = "measurement"
) -> dict[str, Any]:
    """Read closed files, independently verify the schedule and recompute both windows."""
    if trial not in GROWTH_TRIALS or phase not in ("warmup", "measurement"):
        raise ValueError("Unexpected growth trial or phase.")
    return _verify_samples(directory, trial, phase, GROWTH_TRIALS[trial])


def verify_peak_samples(
    directory: Path, *, trial: str, phase: str = "measurement"
) -> dict[str, Any]:
    if trial not in PEAK_TRIALS or phase not in ("warmup", "measurement"):
        raise ValueError("Unexpected peak trial or phase.")
    return _verify_samples(directory, trial, phase, PEAK_TRIALS[trial])


def _verify_samples(
    directory: Path, trial: str, phase: str, schedule_spec: tuple[int, int]
) -> dict[str, Any]:
    rps, minutes = schedule_spec
    if phase == "warmup":
        minutes = WARMUP_MINUTES
    users = rps * 10
    folder = directory / phase
    run = json.loads((folder / "run.json").read_bytes())
    summary = json.loads((folder / "summary.json").read_bytes())
    if (
        run["seed"] != SEED
        or run["minutes"] != minutes
        or run["users"] != users
        or run["rps"] != rps
        or run["run_id"] != summary["run_id"]
        or run["max_in_flight"] != load.worker_capacity(rps, 4)
        or run["max_in_flight"] != summary["max_in_flight"]
        or run["started_utc"] != summary["started_utc"]
        or summary["seed"] != SEED
        or summary["request_timeout_seconds"] != 4
        or summary["collection_grace_seconds"] != 10
        or summary["endpoint"]["application_count"] != 3
        or summary["endpoint"]["kind"] != "fixed-ingress"
        or summary["endpoint"]["address"] != "172.23.97.11"
    ):
        raise ValueError("Growth sample manifest does not match the reserved trial.")
    # The writer receives completions out of order. Never infer slots from line numbers.
    size = minutes * 60 * rps
    seen = bytearray(size)
    rows = []
    schedule = [load.actions(users, SEED + minute) for minute in range(minutes)]
    digest = hashlib.sha256()
    with (folder / "samples.jsonl").open("rb") as source:
        for line in source:
            digest.update(line)
            row = json.loads(line)
            index = row.get("request_index") if isinstance(row, dict) else None
            if type(index) is not int or not 0 <= index < size or seen[index]:
                raise ValueError("Duplicate or out-of-range growth slot.")
            seen[index] = 1
            minute, slot = divmod(index, rps * 60)
            user, verb = schedule[minute][slot]
            _validate_growth_row(row, user, verb, index / rps, rps)
            rows.append(row)
    if len(rows) != size:
        raise ValueError("Incomplete growth samples.")
    full = load.summarize(rows, users, minutes, rps)
    common = load.summarize(rows, users, 10, rps) if minutes >= 10 else None
    # JSON object keys for HTTP status codes are strings after serialization.
    computed = json.loads(
        json.dumps({**full, "first_ten_minutes": common}, allow_nan=False)
    )
    if not full["valid_offered_load"] or any(
        k not in summary
        or json.dumps(summary[k], sort_keys=True) != json.dumps(v, sort_keys=True)
        for k, v in computed.items()
    ):
        raise ValueError(
            "Growth summary disagrees with the samples or the load is invalid."
        )
    return {
        "trial": trial,
        "phase": phase,
        "run_id": run["run_id"],
        "raw_samples_sha256": digest.hexdigest(),
        "raw_rows": size,
        "full_window": full,
        "common_ten_minutes": common,
        "recomputed_matches": True,
    }


def run_trial(
    target: load.Target,
    *,
    trial: str,
    password: str,
    service_date: str,
    expires_epoch: float,
    directory: Path,
    endpoint: dict[str, Any],
    baseline_sha256: str,
    measure: Callable[..., dict[str, Any]] = load.measure,
    guard: Callable[[], None] = lambda: None,
    align_backup: bool = False,
) -> dict[str, Any]:
    if trial not in (TRIALS | PRELIMINARY_TRIALS | GROWTH_TRIALS):
        raise ValueError("Invalid reviewed trial scope.")
    return _run_reserved(
        target,
        trial=trial,
        password=password,
        service_date=service_date,
        expires_epoch=expires_epoch,
        directory=directory,
        endpoint=endpoint,
        baseline_sha256=baseline_sha256,
        measure=measure,
        guard=guard,
        align_backup=align_backup,
        peak=False,
    )


def _run_reserved(
    target: load.Target,
    *,
    trial: str,
    peak: bool,
    password: str,
    service_date: str,
    expires_epoch: float,
    directory: Path,
    endpoint: dict[str, Any],
    baseline_sha256: str,
    measure: Callable[..., dict[str, Any]] = load.measure,
    guard: Callable[[], None],
    align_backup: bool = False,
) -> dict[str, Any]:
    """Reserve before any HTTP; retain failures and never reuse an output folder."""
    series = PEAK_TRIALS if peak else (TRIALS | PRELIMINARY_TRIALS | GROWTH_TRIALS)
    three_apps = peak or trial in GROWTH_TRIALS
    if (
        trial not in series
        or type(endpoint.get("application_count", 2)) is not int
        or endpoint.get("application_count", 2) != (3 if three_apps else 2)
        or (
            three_apps
            and (
                align_backup is not True
                or target.request_timeout != 4
                or target.address != endpoint.get("address")
                or target.port != 443
            )
        )
        or not password
        or not math.isfinite(expires_epoch)
        or not time.time() < expires_epoch <= time.time() + 3600
        or service_date != datetime.now(KST).date().isoformat()
        or len(baseline_sha256) != 64
        or any(c not in "0123456789abcdef" for c in baseline_sha256)
        or endpoint.get("kind") != "fixed-ingress"
        or endpoint.get("address") != "172.23.97.11"
    ):
        raise ValueError("Invalid reviewed trial scope.")
    bound = peak_limits(trial) if peak else limits(trial)

    def aligned_start() -> int:
        now = time.time()
        start = math.ceil((now - 180) / 300) * 300 + 180
        deadline = start + (bound["minutes"] + WARMUP_MINUTES) * 60 + 20
        if deadline >= expires_epoch or (
            three_apps
            and datetime.fromtimestamp(deadline, KST).date().isoformat() != service_date
        ):
            raise ValueError("Insufficient reviewed window for the full trial.")
        return start

    if three_apps:
        # Recheck after logging in. The first check rejects impossible slots before HTTP.
        aligned_start()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest = {
        "trial": trial,
        "service_date": service_date,
        "expires_epoch": expires_epoch,
        "limits": bound,
        "baseline_sha256": baseline_sha256,
        "endpoint": endpoint,
        "seed": SEED,
        "warmup_seconds": 120,
        "automatic_retries": 0,
        "measurement_kind": "peak"
        if peak
        else "preliminary"
        if trial in PRELIMINARY_TRIALS
        else "formal",
    }
    if peak:
        manifest["image_id"] = endpoint["candidate_image_id"]
    persist(directory / "manifest.json", manifest, exclusive=True)
    for phase in ("warmup", "measurement"):
        (directory / phase).mkdir(mode=0o700)

    def check() -> None:
        if (
            time.time() >= expires_epoch
            or datetime.now(KST).date().isoformat() != service_date
            or (directory / "STOP").exists()
        ):
            raise ValueError("Trial stopped, expired or crossed the service date.")
        guard()

    client = BoundedClient(target, bound, check)
    interface = cast(load.Target, client)
    result: dict[str, Any] = {"status": "STARTED", **manifest}

    def checkpoint() -> None:
        result["http_attempts"] = client.count
        result["order_attempts"] = client.orders
        result["observed_utc"] = datetime.now(timezone.utc).isoformat()
        persist(directory / "progress.json", result)

    try:
        check()
        checkpoint()
        status, inventory, _ = client.request("GET", "/api/inventory")
        if status != 200:
            raise ValueError("Inventory request failed.")
        stock = select_stock(inventory, service_date, bound["orders"])
        result["inventory_ids"] = stock
        students = [
            load.login(interface, f"load-{index:04}", password)
            for index in range(bound["users"])
        ]
        result["login_requests"] = bound["users"]
        checkpoint()
        if align_backup:
            # Start the 120-second warmup at phase 180 of the existing UTC
            # five-minute backup cadence. Preserve actual measurement phase;
            # request-tail collection is never hidden or cut short to align it.
            warmup_epoch = aligned_start()
            result["planned_warmup_epoch"] = warmup_epoch
            result["planned_measurement_epoch"] = warmup_epoch + 120
            checkpoint()
            while time.time() < warmup_epoch:
                check()
                time.sleep(min(0.5, max(0, warmup_epoch - time.time())))
        for phase, minutes in (
            ("warmup", WARMUP_MINUTES),
            ("measurement", bound["minutes"]),
        ):
            check()
            client.set_phase(phase, bound["rps"] * minutes * 60)
            report = measure(
                interface,
                students,
                stock,
                minutes,
                bound["rps"],
                SEED,
                directory / phase,
            )
            report["endpoint"] = endpoint
            if "started_utc" in report:
                report["backup_phase_seconds"] = round(
                    datetime.fromisoformat(report["started_utc"]).timestamp() % 300,
                    3,
                )
            persist(directory / phase / "summary.json", report, exclusive=True)
            result[phase] = report
            checkpoint()
            if not report["valid_offered_load"]:
                raise ValueError("Offered load invalid; no automatic repeat.")
        check()
        if three_apps:
            # Review only after the two windows, outside their timing boundary.
            for phase in ("warmup", "measurement"):
                verify = verify_peak_samples if peak else verify_growth_samples
                verification = verify(directory, trial=trial, phase=phase)
                persist(
                    directory / phase / "verified.json", verification, exclusive=True
                )
            check()
        result["status"] = "COMPLETE"
        result["same_sessions_for_warmup_and_measurement"] = True
        checkpoint()
        persist(directory / "result.json", result, exclusive=True)
        return result
    except BaseException as error:
        result["status"] = "STOPPED"
        result["error_type"] = type(error).__name__
        checkpoint()
        persist(directory / "result.json", result, exclusive=True)
        raise
