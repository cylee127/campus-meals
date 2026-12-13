"""Four bounded three-app probes and one confirmation. No CLI or cloud transport.

The controller must provide a fresh reviewed inventory, its live identity checks,
a committed reset receipt and a revocable per-trial guard. Never infer approval
from the existence of previous results or from the local Docker comparison.
"""

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from deploy.p8.conditions import digest, validate_baseline
from deploy.p8.growth import APPS, EDGES
from scenarios import formal, growth_run, load
from scenarios.endpoint import verify_endpoint

Record = dict[str, Any]
PROBES = tuple(f"peak-{rate}" for rate in formal.PEAK_RATES)


def budget() -> Record:
    bounds = [formal.peak_limits(name) for name in (*PROBES, "confirm-100")]
    return {
        "execution_enabled": False,
        "probes": list(PROBES),
        "confirmation": "highest passing probe only",
        "maximum_trials": len(bounds),
        "benchmark_resets": len(bounds) + 1,
        "automatic_retries": 0,
        "warmup_seconds": len(bounds) * 120,
        "measurement_seconds": sum(b["minutes"] * 60 for b in bounds),
        **{k: sum(b[k] for b in bounds) for k in ("mixed_requests", "orders", "http")},
    }


def _validate_result(
    result: Record, trial: str, snapshot: str, image: str, seen: set[str]
) -> None:
    ids = result.get("run_ids")
    if (
        result.get("trial") != trial
        or result.get("status") != "VERIFIED"
        or result.get("snapshot_sha256") != snapshot
        or result.get("image_id") != image
        or type(result.get("met")) is not bool
        or type(result.get("late_or_unconfirmed")) is not int
        or result.get("late_or_unconfirmed") != 0
        or not all(
            result.get(k) is True
            for k in ("work_preserved", "ledger_match", "raw_verified", "valid_load")
        )
        or not isinstance(ids, list)
        or len(ids) != 2
        or len(set(ids)) != 2
        or any(not isinstance(v, str) or not v or v in seen for v in ids)
    ):
        raise ValueError("Unresolved, inconsistent or reordered peak trial")
    seen.update(ids)


def next_stage(completed: Sequence[Record], snapshot: str, image: str) -> str | None:
    """Invalid evidence stops the series. A valid latency miss remains evidence."""
    digest(snapshot)
    if not image.startswith("sha256:"):
        raise ValueError("Image must be pinned")
    digest(image[7:])
    seen: set[str] = set()
    highest = None
    if len(completed) > len(PROBES):
        raise ValueError("No replay after confirmation")
    for trial, result in zip(PROBES, completed, strict=False):
        _validate_result(result, trial, snapshot, image, seen)
        if result["met"]:
            highest = formal.peak_limits(trial)["rps"]
    if len(completed) < len(PROBES):
        return PROBES[len(completed)]
    return f"confirm-{highest}" if highest is not None else None


def run_approved(
    target: load.Target,
    *,
    trial: str,
    directory: Path,
    password: str,
    baseline: Record,
    image_ids: Mapping[str, str],
    completed: Sequence[Record],
    reset: Record,
    inventory: Record,
    hostname: str,
    instance_id: str,
    resolved: set[str],
    expires: datetime,
    guard: Callable[[str], None],
) -> Record:
    """Run exactly the explicitly reviewed next trial. The caller owns recovery."""
    validate_baseline(baseline)
    bound = formal.peak_limits(trial)
    if set(image_ids) != set(APPS) or len(set(image_ids.values())) != 1:
        raise ValueError("Three identical app images required")
    image = image_ids[APPS[0]]
    snapshot = baseline["snapshot_sha256"]
    if (
        trial != next_stage(completed, snapshot, image)
        or reset.get("snapshot_sha256") != snapshot
        or reset.get("image_id") != image
        or reset.get("measurement_enabled") is not False
        or reset.get("service_date") != baseline["service_date"]
    ):
        raise ValueError("Missing or inconsistent peak reset")
    growth_run._check_reset(trial, reset)
    now = datetime.now(formal.KST)
    endpoint = verify_endpoint(
        inventory,
        kind="fixed-ingress",
        address=target.address,
        hostname=hostname,
        instance_id=instance_id,
        resolved=resolved,
        now=now,
    )
    if endpoint["target_role"] != EDGES[0] or endpoint["application_count"] != 3:
        raise ValueError("Wrong peak ingress")
    growth_run._check_window(
        bound,
        datetime.fromisoformat(endpoint["inventory_observed_utc"]),
        now,
        expires,
        baseline["service_date"],
    )
    endpoint["candidate_image_id"] = image
    guard(trial)
    return formal._run_reserved(
        target,
        trial=trial,
        peak=True,
        measure=load.measure,
        password=password,
        service_date=baseline["service_date"],
        expires_epoch=expires.timestamp(),
        directory=directory / trial,
        endpoint=endpoint,
        baseline_sha256=snapshot,
        guard=lambda: guard(trial),
        align_backup=True,
    )


def reconcile(
    directory: Path,
    trial: str,
    snapshot: str,
    image: str,
    primary: Record,
    replica: Record,
    work_digest: str,
) -> Record:
    """Recompute closed windows and compare primary, replica and original work."""
    next_stage([], snapshot, image)
    formal.peak_limits(trial)
    result = growth_run.read_json(directory / trial / "result.json")
    if (
        result.get("image_id") != image
        or result["endpoint"].get("candidate_image_id") != image
    ):
        raise ValueError("Different peak image")
    raw = growth_run._closed_trial(directory / trial, trial, snapshot, peak=True)
    row = growth_run._reconcile(
        raw, primary, replica, work_digest, formal.peak_limits(trial)
    )
    full = raw["phases"]["measurement"]["full_window"]
    return {
        **row,
        "snapshot_sha256": snapshot,
        "image_id": image,
        "run_ids": raw["run_ids"],
        "met": full["latency_error_targets_met"] is True
        and row["late_or_unconfirmed"] == 0,
        "successful_p95_ms": full["successful_p95_ms"],
        "successful_order_tps": full["successful_order_tps"],
        "failed": full["failed"],
        "started": full["started"],
        "slo_30min": None,
    }


def confirmed_rate(
    completed: Sequence[Record], confirmation: Record, snapshot: str, image: str
) -> int | None:
    """Only a second, ten-minute pass supports a sustained-rate claim."""
    expected = next_stage(completed, snapshot, image)
    if len(completed) != 4 or not expected or confirmation.get("trial") != expected:
        raise ValueError("Missing or unexpected confirmation")
    _validate_result(
        confirmation,
        expected,
        snapshot,
        image,
        {v for r in completed for v in r["run_ids"]},
    )
    return formal.peak_limits(expected)["rps"] if confirmation["met"] else None
