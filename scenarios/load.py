"""Bounded, open-loop class-project load on the internal TLS endpoint."""

import argparse
import gc
import hashlib
import http.client
import ipaddress
import json
import math
import os
import random
import socket
import ssl
import threading
import time
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import UTC, datetime
from http.cookies import SimpleCookie
from pathlib import Path
from queue import Empty, SimpleQueue
from typing import Any

from .endpoint import verify_endpoint
from .http_deadline import InvalidResponse, RequestDeadline, request_json

CORNERS = set(
    json.loads(
        (
            Path(__file__).resolve().parents[1] / "app/data/active-corners.json"
        ).read_text(encoding="utf-8")
    )["active_corners"]
)


@dataclass(frozen=True)
class Student:
    name: str
    cookie: str
    csrf: str


@dataclass(frozen=True)
class Target:
    port: int
    tls: ssl.SSLContext
    address: str = ""
    request_timeout: float = 4.0

    def __post_init__(self) -> None:
        if not math.isfinite(self.request_timeout) or self.request_timeout <= 0:
            raise ValueError("Request timeout must be finite and positive.")
        addresses = (
            {self.address}
            if self.address
            else {
                r[4][0]
                for r in socket.getaddrinfo(
                    "campus-meals.test", self.port, socket.AF_INET
                )
            }
        )
        if len(addresses) != 1:
            raise ValueError("Resolve the service to exactly one IPv4 before sampling.")
        address = ipaddress.IPv4Address(next(iter(addresses)))
        if not address.is_private:
            raise ValueError("Only the private project endpoint is allowed.")
        object.__setattr__(self, "address", str(address))

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        *,
        deadline: float | None = None,
    ) -> tuple[int, Any, str]:
        end = time.monotonic() + self.request_timeout
        return request_json(
            "campus-meals.test",
            self.address,
            self.port,
            self.tls,
            method,
            path,
            body,
            headers,
            min(end, deadline) if deadline is not None else end,
        )


def login(target: Target, username: str, password: str) -> Student:
    status, data, header = target.request(
        "POST", "/api/session", {"username": username, "password": password}
    )
    jar: SimpleCookie = SimpleCookie()
    jar.load(header.split(", meal_login_csrf=")[0])
    if (
        status != 200
        or data["user"]["username"] != username
        or "meal_session" not in jar
    ):
        raise ValueError("Synthetic student login failed")
    return Student(
        username, "meal_session=" + jar["meal_session"].value, data["csrf_token"]
    )


def actions(users: int, seed: int) -> list[tuple[int, str]]:
    """Each user places at least one order; six requests per user per minute."""
    if users < 10 or users % 10:
        raise ValueError("The cohort must be a positive multiple of ten.")
    rows: list[tuple[int, str]] = []
    for user in range(users):
        extra = (
            "order"
            if user % 5 == 0
            else "history"
            if user % 10 in (1, 2, 3, 4, 6, 7)
            else "menu"
        )
        rows.extend(
            (user, verb) for verb in ("menu", "menu", "menu", "menu", "order", extra)
        )
    random.Random(seed).shuffle(rows)
    return rows


def percentile(samples: Sequence[float]) -> float | None:
    return (
        round(sorted(samples)[math.ceil(len(samples) * 0.95) - 1], 2)
        if samples
        else None
    )


def perform(
    target: Target,
    student: Student,
    verb: str,
    stock: int,
    key: str,
    zero: float,
    *,
    deadline: float | None = None,
    start_deadline: float | None = None,
    dispatch_deadline: float | None = None,
    scheduled: float = 0.0,
    request_index: int = 0,
) -> dict[str, Any]:
    start = time.monotonic()
    if start_deadline is not None and start >= start_deadline:
        return unsent(student, verb, scheduled, request_index, "window_closed")
    if dispatch_deadline is not None and start >= dispatch_deadline:
        return unsent(student, verb, scheduled, request_index, "late_worker_start")
    deadline = (
        min(start + target.request_timeout, deadline)
        if deadline is not None
        else start + target.request_timeout
    )
    ok = False
    completed = False
    outcome = "invalid_response"
    order_id = None
    status = 0
    try:
        headers = {"Cookie": student.cookie, "X-CSRF-Token": student.csrf}
        if verb == "order":
            status, data, _ = target.request(
                "POST",
                "/api/orders",
                {"quantity": 1, "inventory_id": stock},
                {**headers, "Idempotency-Key": key},
                deadline=deadline,
            )
            completed = True
            order = data.get("order", {})
            ok = (
                status == 201
                and order.get("status") == "PLACED"
                and order.get("inventory_id") == stock
            )
            if ok:
                order_id = int(order["id"])
        elif verb == "history":
            status, data, _ = target.request(
                "GET", "/api/orders", headers=headers, deadline=deadline
            )
            completed = True
            ok = status == 200 and isinstance(data.get("orders"), list)
        else:
            status, data, _ = target.request(
                "GET", "/api/menus", headers=headers, deadline=deadline
            )
            completed = True
            ok = (
                status == 200
                and {r["restaurant_name"] for r in data.get("menus", [])} == CORNERS
            )
        outcome = (
            "success" if ok else "http_error" if status >= 400 else "invalid_response"
        )
    except (RequestDeadline, TimeoutError):
        outcome = "timeout"
    except InvalidResponse as error:
        status, completed = error.status, error.completed
        outcome = "invalid_response"
    except (OSError, http.client.HTTPException):
        outcome = "transport_error"
    except (ValueError, KeyError, TypeError, AttributeError):
        ok = False
    end = time.monotonic()
    if end >= deadline:
        ok, outcome = False, "timeout"
    return dict(
        user=student.name,
        verb=verb,
        start=start - zero,
        end=end - zero,
        ms=(end - start) * 1000,
        ok=ok,
        status=status,
        order_id=order_id,
        scheduled=scheduled,
        request_index=request_index,
        started=True,
        completed=completed,
        outcome=outcome,
    )


def unsent(
    student: Student, verb: str, scheduled: float, index: int, reason: str
) -> dict[str, Any]:
    return dict(
        user=student.name,
        verb=verb,
        scheduled=scheduled,
        request_index=index,
        start=None,
        end=None,
        ms=None,
        ok=False,
        status=0,
        order_id=None,
        started=False,
        completed=False,
        outcome="unsent",
        reason=reason,
    )


@dataclass(frozen=True)
class Scheduled:
    index: int
    at: float
    student: Student
    verb: str
    stock: int
    key: str


def run_schedule(
    target: Target,
    schedule: Iterable[Scheduled],
    zero: float,
    duration: float,
    write: Callable[[dict[str, Any]], None],
    *,
    max_workers: int = 128,
    max_lateness: float = 0.1,
    drain_seconds: float = 10.0,
    executor: ThreadPoolExecutor | None = None,
) -> list[dict[str, Any]]:
    """No catch-up bursts or post-window sends; every scheduled slot is recorded."""
    if duration <= 0 or drain_seconds <= 0 or max_lateness <= 0:
        raise ValueError("Sampling durations must be positive.")
    work_end = zero + duration
    hard_end = work_end + drain_seconds
    # Reserve part of the collection budget for watchdog and worker cleanup.
    request_end = hard_end - min(0.25, drain_seconds / 2)
    pending: set[Future[dict[str, Any]]] = set()
    completed_queue: SimpleQueue[Future[dict[str, Any]]] = SimpleQueue()
    output_queue: SimpleQueue[dict[str, Any] | None] = SimpleQueue()
    output_errors: list[BaseException] = []
    rows: list[dict[str, Any]] = []

    def output() -> None:
        while (row := output_queue.get()) is not None:
            if not output_errors:
                try:
                    write(row)
                except BaseException as error:
                    output_errors.append(error)

    def record(row: dict[str, Any]) -> None:
        rows.append(row)
        output_queue.put(row)

    def collect(done: set[Future[dict[str, Any]]]) -> None:
        for future in done:
            record(future.result())  # Only already-completed futures reach here.
        pending.difference_update(done)

    def _dispatch(pool: ThreadPoolExecutor) -> None:
        for request in schedule:
            if output_errors:
                raise RuntimeError(
                    "Result writer failed; measurement is invalid."
                ) from output_errors[0]
            due = zero + request.at
            time.sleep(max(0, min(due, work_end) - time.monotonic()))
            done = set()
            while True:
                try:
                    done.add(completed_queue.get_nowait())
                except Empty:
                    break
            collect(done)
            now = time.monotonic()
            reason = (
                "window_closed"
                if now >= work_end
                else "capacity"
                if len(pending) >= max_workers
                else "late_schedule"
                if now - due >= max_lateness
                else ""
            )
            if reason:
                record(
                    unsent(
                        request.student, request.verb, request.at, request.index, reason
                    )
                )
                continue
            future = pool.submit(
                perform,
                target,
                request.student,
                request.verb,
                request.stock,
                request.key,
                zero,
                deadline=request_end,
                start_deadline=work_end,
                dispatch_deadline=due + max_lateness,
                scheduled=request.at,
                request_index=request.index,
            )
            pending.add(future)
            future.add_done_callback(completed_queue.put)
        while pending:
            done, _ = wait(
                pending,
                timeout=max(0, hard_end - time.monotonic()),
                return_when=FIRST_COMPLETED,
            )
            if not done:
                # Every active HTTP call has a socket watchdog at or before hard_end.
                # Fail the run instead of reporting an unverified successful shutdown.
                raise RuntimeError("Request workers exceeded the collection deadline.")
            collect(done)

    writer = threading.Thread(target=output, name="meals-result-writer", daemon=True)
    writer.start()
    try:
        with executor or ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="meals-sample"
        ) as pool:
            _dispatch(pool)
    finally:
        output_queue.put(None)
        writer.join(timeout=max(0, hard_end - time.monotonic()))
    if writer.is_alive():
        raise RuntimeError("Result writer exceeded the collection deadline.")
    if output_errors:
        raise RuntimeError(
            "Result writer failed; measurement is invalid."
        ) from output_errors[0]
    return rows


def warm_workers(pool: ThreadPoolExecutor, workers: int) -> None:
    """Create every worker before the measurement clock; never send HTTP here."""
    ready: SimpleQueue[bool] = SimpleQueue()
    release = threading.Event()

    def occupy() -> None:
        ready.put(True)
        release.wait()

    futures = []
    end = time.monotonic() + 10
    try:
        for _ in range(workers):
            futures.append(pool.submit(occupy))
        for _ in range(workers):
            ready.get(timeout=max(0, end - time.monotonic()))
    finally:
        release.set()
    for future in futures:
        future.result(timeout=max(0, end - time.monotonic()))


def summarize(
    rows: list[dict[str, Any]], users: int, minutes: int, rps: int
) -> dict[str, Any]:
    seconds = minutes * 60
    started = [
        r
        for r in rows
        if r.get("started", True)
        and r["start"] is not None
        and 0 <= r["start"] < seconds
    ]
    completed = [
        r for r in started if r.get("completed", True) and r["end"] is not None
    ]
    success = [
        r
        for r in completed
        if r["ok"]
        and r.get("outcome", "success") == "success"
        and r["end"] <= seconds + 10
    ]
    cohorts = [
        len(
            {
                r["user"]
                for r in started
                if r["verb"] == "order" and m * 60 <= r["start"] < (m + 1) * 60
            }
        )
        for m in range(minutes)
    ]
    missing = seconds * rps - len(started)
    success_ratio = len(success) / len(started) if started else 0.0
    p95 = {
        v: percentile([r["ms"] for r in success if r["verb"] == v])
        for v in ("menu", "order", "history")
    }
    valid = missing == 0 and all(n == users for n in cohorts)
    return dict(
        scheduled=seconds * rps,
        started=len(started),
        successful=len(success),
        unsent_in_window=missing,
        completed=len(completed),
        incomplete=len(started) - len(completed),
        failed=len(started) - len(success),
        timeouts=sum(r.get("outcome") == "timeout" for r in started),
        outcome_counts=dict(
            Counter(
                r.get("outcome", "success" if r["ok"] else "failed") for r in started
            )
        ),
        authenticated_order_users_per_minute=cohorts,
        started_rps=len(started) / seconds,
        completed_in_window_rps=sum(r["end"] <= seconds for r in completed) / seconds,
        successful_order_tps=sum(r["verb"] == "order" for r in success) / seconds,
        observed_success_ratio=success_ratio,
        status_counts=dict(Counter(r["status"] for r in started)),
        successful_p95_ms=p95,
        valid_offered_load=valid,
        latency_error_targets_met=bool(
            valid
            and p95["menu"] is not None
            and p95["menu"] <= 300
            and p95["order"] is not None
            and p95["order"] <= 700
            and 1 - success_ratio < 0.01
        ),
        slo_30min=(valid and success_ratio >= 0.99) if minutes == 30 else None,
    )


def generator_counters() -> dict[str, int]:
    fields = Path("/proc/stat").read_text().splitlines()[0].split()[1:9]
    ticks = list(map(int, fields))
    interfaces = [
        line.split(":", 1)[1].split()
        for line in Path("/proc/net/dev").read_text().splitlines()
        if ":" in line and line.split(":", 1)[0].strip() != "lo"
    ]
    return {
        "cpu_ticks": sum(ticks),
        "idle_ticks": ticks[3] + ticks[4],
        "rx_bytes": sum(int(v[0]) for v in interfaces),
        "tx_bytes": sum(int(v[8]) for v in interfaces),
        "rx_drops": sum(int(v[3]) for v in interfaces),
        "tx_drops": sum(int(v[11]) for v in interfaces),
    }


def measure(
    target: Target,
    students: list[Student],
    stock: list[int],
    minutes: int,
    rps: int,
    seed: int,
    folder: Path,
) -> dict[str, Any]:
    workers = worker_capacity(rps, target.request_timeout)
    if type(minutes) is not int or minutes not in {1, 2, 5, 10, 30}:
        raise ValueError("Sampling duration must be a bounded supported window.")
    with ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="meals-sample"
    ) as pool:
        warm_workers(pool, workers)
        enabled = gc.isenabled()
        # Only cyclic GC is deferred; ordinary reference counting stays active.
        # The isolated loadgen process has a bounded window and always restores
        # its previous GC state, including on dispatch or output failure.
        gc.collect()
        gc.disable()
        try:
            return _measure(target, students, stock, minutes, rps, seed, folder, pool)
        finally:
            if enabled:
                gc.enable()
            else:
                gc.disable()
            gc.collect()


def _measure(
    target: Target,
    students: list[Student],
    stock: list[int],
    minutes: int,
    rps: int,
    seed: int,
    folder: Path,
    pool: ThreadPoolExecutor,
) -> dict[str, Any]:
    workers = worker_capacity(rps, target.request_timeout)
    run = uuid.uuid4().hex
    prepared_schedule = []
    for minute in range(minutes):
        for i, (u, verb) in enumerate(actions(len(students), seed + minute)):
            tick = minute * 60 * rps + i
            prepared_schedule.append(
                Scheduled(
                    tick,
                    tick / rps,
                    students[u],
                    verb,
                    stock[tick % len(stock)],
                    f"load-{run}-{tick}",
                )
            )
    counters = generator_counters()
    started_at = datetime.now(UTC).isoformat()
    # Preserve the idempotency-key prefix even if the process exits before the
    # summary is produced. Recovery can then reconcile uncertain DB commits.
    with (folder / "run.json").open("x", encoding="utf-8") as identity:
        json.dump(
            {
                "run_id": run,
                "started_utc": started_at,
                "rps": rps,
                "minutes": minutes,
                "seed": seed,
                "inventory_ids": stock,
                "users": len(students),
                "max_in_flight": workers,
            },
            identity,
        )
        identity.flush()
        os.fsync(identity.fileno())
    zero = time.monotonic() + 0.25

    with (folder / "samples.jsonl").open("x", encoding="utf-8") as raw:

        def write(row: dict[str, Any]) -> None:
            raw.write(json.dumps(row, allow_nan=False) + "\n")

        rows = run_schedule(
            target,
            prepared_schedule,
            zero,
            minutes * 60,
            write,
            max_workers=workers,
            max_lateness=1 / rps,
            executor=pool,
        )
    finished_after_window = time.monotonic() - (zero + minutes * 60)
    end_counters = generator_counters()
    delta = {k: end_counters[k] - v for k, v in counters.items()}
    return {
        "generator": {
            **delta,
            "mean_cpu_busy_pct": round(
                100 * (1 - delta["idle_ticks"] / max(1, delta["cpu_ticks"])), 2
            ),
        },
        "first_ten_minutes": summarize(rows, len(students), 10, rps)
        if minutes >= 10
        else None,
        "run_id": run,
        "started_utc": started_at,
        "seed": seed,
        "request_timeout_seconds": target.request_timeout,
        "max_in_flight": workers,
        "cyclic_gc_policy": "deferred_until_after_bounded_sampling",
        "collection_grace_seconds": 10,
        "finished_after_window_seconds": round(finished_after_window, 3),
        **summarize(rows, len(students), minutes, rps),
    }


def worker_capacity(rps: int, request_timeout: float) -> int:
    """Cover deadline-bound overlap plus one second of dispatch headroom.

    This changes only generator capacity, never arrival rate, request deadlines,
    the no-catch-up policy or validity/SLO criteria. Reject unbounded inputs.
    """
    if (
        type(rps) is not int
        or not 1 <= rps <= 100
        or not math.isfinite(request_timeout)
        or not 0 < request_timeout <= 4
    ):
        raise ValueError("Capacity requires 1..100 RPS and a deadline up to 4 seconds.")
    return max(128, math.ceil(rps * (request_timeout + 1)))


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--rps", type=int, choices=(10, 25, 50, 100), required=True)
    cli.add_argument("--minutes", type=int, choices=(1, 2, 5, 10, 30), required=True)
    cli.add_argument("--seed", type=int, default=731)
    endpoints = cli.add_mutually_exclusive_group(required=True)
    endpoints.add_argument("--vip", type=ipaddress.IPv4Address)
    endpoints.add_argument("--ingress-ip", type=ipaddress.IPv4Address)
    cli.add_argument("--project-inventory", type=Path, required=True)
    cli.add_argument("--ca", type=Path, required=True)
    cli.add_argument("--password-file", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    if socket.gethostname().split(".")[0] not in {
        "campus-meals-loadgen-01",
        "loadgen-01",
    }:
        cli.error("Run the measured workload only on the project loadgen-01 VM.")
    resolved = {
        str(r[4][0])
        for r in socket.getaddrinfo("campus-meals.test", 443, socket.AF_INET)
    }
    try:
        raw_inventory = args.project_inventory.read_bytes()
        if len(raw_inventory) > 65536:
            raise ValueError("Inventory is too large.")
        endpoint = verify_endpoint(
            json.loads(raw_inventory),
            kind="vip" if args.vip is not None else "fixed-ingress",
            address=str(args.vip if args.vip is not None else args.ingress_ip),
            hostname=socket.gethostname(),
            instance_id=Path("/var/lib/cloud/data/instance-id").read_text().strip(),
            resolved=resolved,
            now=datetime.now(UTC),
        )
        endpoint["inventory_sha256"] = hashlib.sha256(raw_inventory).hexdigest()
    except (OSError, ValueError, TypeError):
        cli.error("Project endpoint verification failed; no workload requests sent.")
    tls = ssl.create_default_context(cafile=str(args.ca))
    target = Target(443, tls, endpoint["address"])
    password = args.password_file.read_text().strip()
    if not password:
        cli.error("Empty synthetic-cohort password.")
    users = args.rps * 10
    students = [login(target, f"load-{i:04}", password) for i in range(users)]
    status, inventory, _ = target.request("GET", "/api/inventory")
    needed = math.ceil(args.rps * args.minutes * 60 * 0.2)
    buckets: dict[str, list[int]] = defaultdict(list)
    for row in inventory["inventory"]:
        if row["is_available"] and row["price_won"] > 0 and row["remaining"] >= needed:
            buckets[row["restaurant_name"]].append(row["id"])
    if status != 200 or set(buckets) != CORNERS:
        cli.error("Seed ample test stock in all five active corners before measuring.")
    stock = [buckets[k][0] for k in sorted(buckets)]
    args.output.mkdir(parents=True, exist_ok=False)
    result = measure(
        target, students, stock, args.minutes, args.rps, args.seed, args.output
    )
    result["endpoint"] = endpoint
    (args.output / "summary.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8"
    )
    print(json.dumps(result))
    if not result["valid_offered_load"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
