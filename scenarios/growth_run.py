"""S2 controller-side inputs and receipt checks. No transport or runtime credentials."""

import json
import math
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from deploy.p8.conditions import build_conditions, compare_conditions, digest
from deploy.p8.growth import APPS, EDGES
from scenarios import formal, load

ORDER = tuple(formal.GROWTH_TRIALS)
COMMON_SECONDS = 600
Record = dict[str, Any]


def trial_bounds(trial: str) -> dict[str, int]:
    if trial not in ORDER:
        raise ValueError("Unknown growth trial")
    return formal.limits(trial)


def prepare(
    references: Sequence[Record], baseline: Record, image_ids: Mapping[str, str]
) -> Record:
    """Build an inert plan from real two-app conditions, before session creation."""
    if (
        len(references) != 3
        or set(image_ids) != set(APPS)
        or len(set(image_ids.values())) != 1
    ):
        raise ValueError("Need three baselines and the same image on all three apps")
    common = build_conditions(
        baseline,
        image_id=image_ids[APPS[0]],
        cache_ttl_ms=2000,
        app_count=3,
        seed=formal.SEED,
        target_rps=100,
        active_students=1000,
        measurement_seconds=COMMON_SECONDS,
    )
    rows = []
    for trial, reference in zip(ORDER, references, strict=True):
        diff = compare_conditions(
            reference, common, allowed_changes=frozenset({"app_count"})
        )
        if diff != ["app_count"] or reference["app_count"] != 2:
            raise ValueError("Expected a two-app reference")
        bound = trial_bounds(trial)
        rows.append(
            dict(
                trial=trial,
                limits=bound,
                measurement_seconds=bound["minutes"] * 60,
                common_seconds=COMMON_SECONDS,
                warmup_seconds=formal.WARMUP_MINUTES * 60,
                slo_seconds=1800 if bound["minutes"] == 30 else None,
                reset="reset-" + trial,
                differences=diff,
            )
        )
    return dict(
        execution_enabled=False,
        fresh_inventory_required=True,
        comparison_conditions=common,
        trials=rows,
        limits=formal.growth_budget(),
        ingress=EDGES[0],
        backends=list(APPS),
        generator="loadgen-01",
        timeout_seconds=4,
        collection_seconds=10,
        max_in_flight=load.worker_capacity(100, 4),
        reset_database=common["database"],
        final_reset="reset-final",
        return_profile="work",
    )


def check_window(
    trial: str, observed: datetime, now: datetime, expires: datetime, service_date: str
) -> None:
    """Apply to each new run. Keep collection, verification and recovery time out of load."""
    _check_window(trial_bounds(trial), observed, now, expires, service_date)


def _check_window(
    bound: dict[str, int],
    observed: datetime,
    now: datetime,
    expires: datetime,
    service_date: str,
) -> None:
    if any(t.utcoffset() is None for t in (observed, now, expires)):
        raise ValueError("Use time-zone aware timestamps")
    if not timedelta(0) <= now - observed <= timedelta(minutes=15):
        raise ValueError("Refresh the reviewed inventory")
    # Reserve one backup period for alignment and time for login and safe shutdown.
    required = timedelta(
        minutes=bound["minutes"] + formal.WARMUP_MINUTES + 5 + 10, seconds=20
    )
    if not required <= expires - now <= timedelta(hours=1) or any(
        t.astimezone(formal.KST).date().isoformat() != service_date
        for t in (now, expires)
    ):
        raise ValueError("Insufficient time, expired review or business day boundary")


def require_sequence(trial: str, completed: Sequence[Record], reset: Record) -> None:
    """Fail closed on a replay, missing prior evidence or wrong reset."""
    trial_bounds(trial)
    if [r.get("trial") for r in completed] != list(ORDER[: ORDER.index(trial)]):
        raise ValueError("Missing or unordered trials")
    if any(
        r.get("status") != "VERIFIED"
        or not all(
            r.get(key) is True
            for key in ("ledger_match", "work_preserved", "valid_load", "raw_verified")
        )
        for r in completed
    ):
        raise ValueError("Earlier trial is unresolved")
    _check_reset(trial, reset)


def _check_reset(trial: str, reset: Record) -> None:
    if (
        reset.get("name") != "reset-" + trial
        or reset.get("database") != "campus_meals_bench"
        or reset.get("result") != "committed"
        or reset.get("cleared_apps") != list(APPS)
        or not all(
            reset.get(k) is True
            for k in (
                "baseline_match",
                "work_preserved",
                "replica_match",
                "backup_active",
            )
        )
    ):
        raise ValueError("Unverified restore or cache state")


def validate_receipt(trial: str, result: Record, snapshot: str) -> None:
    _validate_receipt(trial, result, snapshot, trial_bounds(trial), "formal")


def _validate_receipt(
    trial: str, result: Record, snapshot: str, bound: dict[str, int], kind: str
) -> None:
    endpoint = result.get("endpoint", {})
    expected = dict(
        status="COMPLETE",
        trial=trial,
        seed=formal.SEED,
        limits=bound,
        baseline_sha256=digest(snapshot),
        warmup_seconds=120,
        automatic_retries=0,
        http_attempts=bound["http"],
        order_attempts=bound["orders"],
        login_requests=bound["users"],
        same_sessions_for_warmup_and_measurement=True,
        measurement_kind=kind,
    )
    if (
        any(
            type(result.get(k)) is not type(v) or result.get(k) != v
            for k, v in expected.items()
        )
        or endpoint.get("application_count") != 3
        or endpoint.get("kind") != "fixed-ingress"
        or endpoint.get("target_role") != EDGES[0]
        or endpoint.get("tls_server_name") != "campus-meals.test"
        or endpoint.get("automatic_failover_measured") is not False
    ):
        raise ValueError("Unverified growth receipt")
    stocks = result.get("inventory_ids", [])
    if (
        len(stocks) != 5
        or any(type(n) is not int or n <= 0 for n in stocks)
        or len(set(stocks)) != 5
    ):
        raise ValueError("Require five distinct menu inventories")


def read_json(path: Path) -> Record:
    value = json.loads(path.read_bytes())
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def closed_trial(directory: Path, trial: str, snapshot: str) -> Record:
    """Independently match both raw sample files and rebuild the two ledger key ranges."""
    return _closed_trial(directory, trial, snapshot, peak=False)


def _collection_closed(
    directory: Path, phase: str, report: Record, result: Record, rate: int
) -> bool:
    """Separate a signed writer offset from the nonnegative overrun budget.

    The last request is due one interval before the right boundary. If all
    replies arrived in that interval, require both a complete slot proof and
    an independent checkpoint at or after the end. Never edit the raw time.
    """
    offset = report.get("finished_after_window_seconds")
    if (
        isinstance(offset, bool)
        or not isinstance(offset, (int, float))
        or not -1 <= offset <= 10
        or not math.isfinite(offset)
    ):
        return False
    if offset >= 0:
        return True
    if result.get("measurement_kind") != "peak" or rate <= 0 or offset < -1 / rate:
        return False
    try:
        seconds = 120 if phase == "warmup" else result["limits"]["minutes"] * 60
        count = rate * seconds
        if (
            report["scheduled"] != count
            or report["started"] != count
            or report["completed"] != count
            or report["unsent_in_window"] != 0
            or report["incomplete"] != 0
            or report["collection_grace_seconds"] != 10
        ):
            return False
        mark = (
            result["measurement"]["started_utc"]
            if phase == "warmup"
            else result["observed_utc"]
        )
        start, finish = map(datetime.fromisoformat, (report["started_utc"], mark))
        if start.utcoffset() is None or finish.utcoffset() is None:
            return False
        elapsed = (finish - start).total_seconds()
        if not seconds + 0.25 <= elapsed <= seconds + 0.25 + 10:
            return False
        seen = bytearray(count)
        with (directory / phase / "samples.jsonl").open("rb") as source:
            for line in source:
                row = json.loads(line)
                i = row["request_index"]
                if type(i) is not int or not 0 <= i < count or seen[i]:
                    return False
                seen[i] = 1
                if (
                    row["started"] is not True
                    or row["completed"] is not True
                    or not i / rate <= row["start"] < (i + 1) / rate
                    or not row["start"] <= row["end"] <= seconds + offset + 0.0005
                ):
                    return False
        # The regular verifier also recomputes the request identities, response
        # counts, hashes and all latency ratios from these unmodified samples.
        return all(seen)
    except (KeyError, OSError, ValueError, TypeError, OverflowError):
        return False


def _closed_trial(directory: Path, trial: str, snapshot: str, *, peak: bool) -> Record:
    bound = formal.peak_limits(trial) if peak else trial_bounds(trial)
    result = read_json(directory / "result.json")
    _validate_receipt(trial, result, snapshot, bound, "peak" if peak else "formal")
    verify = formal.verify_peak_samples if peak else formal.verify_growth_samples
    phases = {}
    ids = []
    for phase in ("warmup", "measurement"):
        folder = directory / phase
        run = read_json(folder / "run.json")
        report = read_json(folder / "summary.json")
        if (
            run["inventory_ids"] != result["inventory_ids"]
            or report != result[phase]
            or report["endpoint"] != result["endpoint"]
            or run["run_id"] in ids
            or not re.fullmatch("[0-9a-f]{32}", run["run_id"])
            or not _collection_closed(directory, phase, report, result, bound["rps"])
        ):
            raise ValueError("Run identity, collection or phase mismatch")
        ids.append(run["run_id"])
        check = verify(directory, trial=trial, phase=phase)
        if json.loads(json.dumps(check, allow_nan=False)) != read_json(
            folder / "verified.json"
        ):
            raise ValueError("Generator and controller evidence disagree")
        phases[phase] = check
    full = phases["measurement"]["full_window"]
    common = phases["measurement"]["common_ten_minutes"]
    windows = [full, phases["warmup"]["full_window"]]
    if bound["minutes"] >= 10:
        windows.append(common)
    rate = bound["rps"]
    if any(
        not window["valid_offered_load"]
        or not rate * 0.99 <= window["started_rps"] <= rate * 1.01
        for window in windows
    ):
        raise ValueError("Invalid offered load")
    return dict(
        trial=trial,
        run_ids=ids,
        phases=phases,
        raw_verified=True,
        valid_load=True,
        slo_30min=full["slo_30min"],
        order_ceiling=bound["orders"],
    )


def reconcile(
    raw: Record, primary: Record, replica: Record, work_digest: str
) -> Record:
    """Never count a late commit as a successful client response."""
    return _reconcile(raw, primary, replica, work_digest, trial_bounds(raw["trial"]))


def _reconcile(
    raw: Record,
    primary: Record,
    replica: Record,
    work_digest: str,
    bound: dict[str, int],
) -> Record:
    trial = raw["trial"]
    ceiling = bound["orders"]
    if (
        raw["order_ceiling"] != ceiling
        or raw["raw_verified"] is not True
        or raw["valid_load"] is not True
        or len(raw["run_ids"]) != 2
        or len(set(raw["run_ids"])) != 2
    ):
        raise ValueError("Missing verified samples")
    acknowledgments = 0
    for phase, seconds in [
        ("warmup", 120),
        ("measurement", bound["minutes"] * 60),
    ]:
        window = raw["phases"][phase]["full_window"]
        count = window["successful_order_tps"] * seconds
        if not math.isfinite(count) or not math.isclose(
            count, round(count), abs_tol=1e-7
        ):
            raise ValueError("Invalid order rate")
        acknowledgments += round(count)
    for field in (
        "benchmark_rows_sha256",
        "benchmark_counts",
        "stock",
        "committed_orders",
        "acknowledged_orders",
        "committed_without_success_response",
    ):
        if primary[field] != replica[field]:
            raise ValueError("Replication mismatch")
    digest(primary["benchmark_rows_sha256"])
    for role, side in (("db-primary", primary), ("db-replica", replica)):
        if (
            side["work_sha256"] != digest(work_digest)
            or side["run_ids"] != raw["run_ids"]
            or side["trial"] != trial
            or side["order_ceiling"] != ceiling
            or side["role"] != role
            or side["status"] != "PASS"
            or side["stock_violations"] != 0
            or side["duplicate_orders"] != 0
        ):
            raise ValueError("Unverified work or benchmark ledger")
    committed = primary["committed_orders"]
    if (
        type(committed) is not int
        or not 0 <= acknowledgments <= committed <= ceiling
        or primary["acknowledged_orders"] != acknowledgments
        or primary["committed_without_success_response"] != committed - acknowledgments
        or primary["benchmark_counts"]["orders"] != 100000 + committed
    ):
        raise ValueError("Order reconciliation failed")
    return dict(
        trial=trial,
        status="VERIFIED",
        raw_verified=True,
        valid_load=True,
        ledger_match=True,
        work_preserved=True,
        committed=committed,
        acknowledged=acknowledgments,
        late_or_unconfirmed=committed - acknowledgments,
        not_committed=ceiling - committed,
    )
