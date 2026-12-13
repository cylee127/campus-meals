"""Sample new orders around a manually performed S1 event."""

import argparse
import json
import math
import ssl
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .load import Scheduled, Student, Target, login, run_schedule


@dataclass(frozen=True)
class _Sample:
    request: float
    response: float | None
    ok: bool
    index: int | None


def _finite_time(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (float, int)):
        raise ValueError("Timestamps must be finite numbers.")
    try:
        converted = float(value)
    except OverflowError as error:
        raise ValueError("Timestamps must be finite numbers.") from error
    if not math.isfinite(converted):
        raise ValueError("Timestamps must be finite numbers.")
    return converted


def parse_injected_utc(value: str) -> float:
    """Require an explicit timezone instead of interpreting local wall time."""
    try:
        event = datetime.fromisoformat(value)
        if event.tzinfo is None or event.utcoffset() is None:
            raise ValueError("An explicit offset is required for the event timestamp.")
        return _finite_time(event.timestamp())
    except (TypeError, ValueError, OverflowError, OSError) as error:
        raise ValueError(
            "Supply a valid event timestamp with an explicit offset."
        ) from error


def _sample(row: dict[str, Any]) -> _Sample:
    if not isinstance(row, dict) or not isinstance(row.get("ok"), bool):
        raise ValueError("Every sample must contain a boolean ok value.")
    for flag in ("started", "completed"):
        if flag in row and not isinstance(row[flag], bool):
            raise ValueError("Sample lifecycle flags must be boolean.")
    started = row.get("started", True)
    request = _finite_time(
        row.get("request_utc")
        if started
        else row.get("scheduled_utc", row.get("request_utc"))
    )
    response = row.get("response_utc")
    if response is not None:
        response = _finite_time(response)
        if response < request:
            raise ValueError("A response cannot precede its request.")
    outcome = row.get("outcome")
    if outcome is not None and not isinstance(outcome, str):
        raise ValueError("Sample outcome must be a string.")
    ok = bool(
        row["ok"]
        and started
        and row.get("completed", True)
        and (outcome is None or outcome in {"ok", "success", "completed", "response"})
    )
    if ok and response is None:
        raise ValueError("A successful sample requires its response completion time.")
    index = row.get("request_index")
    if index is not None and (type(index) is not int or index < 0):
        raise ValueError("Request indices must be nonnegative integers.")
    return _Sample(request, response, ok, index)


def recovery(
    rows: list[dict[str, Any]], injected: float, *, goal_seconds: float = 30.0
) -> dict[str, Any]:
    """Find ten consecutive post-injection requests with completed good responses.

    Legacy samples need only request_utc, response_utc and ok. Optional lifecycle
    fields fail closed; indexed samples additionally expose missing requests.
    """
    injected = _finite_time(injected)
    goal_seconds = _finite_time(goal_seconds)
    if goal_seconds <= 0:
        raise ValueError("The recovery goal must be positive.")
    samples = sorted((_sample(row) for row in rows), key=lambda row: row.request)
    indexed = [row.index is not None for row in samples]
    if any(indexed) and not all(indexed):
        raise ValueError("Use request indices on every sample or on none.")
    for previous, current in zip(samples, samples[1:]):
        if current.request <= previous.request:
            raise ValueError("Each sample must have a distinct request time.")
        if previous.index is not None and current.index is not None:
            if current.index <= previous.index:
                raise ValueError("Request indices must increase with request time.")
    relevant = [row for row in samples if row.request >= injected]
    result: dict[str, Any] = {
        "first_request_sent_s": None,
        "first_of_ten_s": None,
        "tenth_confirmed_s": None,
        "failures_before_confirmed": 0,
        "goal_met": False,
    }
    streak: list[_Sample] = []
    for row in relevant:
        if not row.ok:
            result["failures_before_confirmed"] += 1
            streak = []
            continue
        if streak:
            previous = streak[-1]
            if row.request - previous.request >= 1.75 or (
                row.index is not None
                and previous.index is not None
                and row.index != previous.index + 1
            ):
                streak = []
        streak.append(row)
        if len(streak) == 10:
            first = streak[0]
            assert first.response is not None
            result.update(
                first_request_sent_s=first.request - injected,
                first_of_ten_s=first.response - injected,
                tenth_confirmed_s=max(
                    sample.response for sample in streak if sample.response is not None
                )
                - injected,
                goal_met=first.response - injected <= goal_seconds,
            )
            return result
    return result


def observe(
    target: Target, student: Student, stock: int, seconds: int, output: Path
) -> None:
    run = uuid.uuid4().hex
    zero = time.monotonic() + 0.05
    absolute = time.time() + (zero - time.monotonic())
    with output.open("x", encoding="utf-8") as out:

        def write(row: dict[str, Any]) -> None:
            scheduled = absolute + row["scheduled"]
            row.update(
                scheduled_utc=scheduled,
                request_utc=absolute + row["start"] if row["started"] else None,
                response_utc=absolute + row["end"] if row["completed"] else None,
                ended_utc=absolute + row["end"] if row["end"] is not None else None,
                timestamp=datetime.fromtimestamp(scheduled, UTC).isoformat(),
            )
            out.write(json.dumps(row, allow_nan=False) + "\n")
            out.flush()

        schedule = (
            Scheduled(i, float(i), student, "order", stock, f"s1-{run}-{i}")
            for i in range(seconds)
        )
        run_schedule(
            target, schedule, zero, seconds, write, max_workers=8, max_lateness=1.0
        )


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="mode", required=True)
    sample = sub.add_parser("observe")
    sample.add_argument("--ca", type=Path, required=True)
    sample.add_argument("--port", choices=(443, 8443), type=int, required=True)
    sample.add_argument("--password-file", type=Path, required=True)
    sample.add_argument("--user", required=True)
    sample.add_argument("--stock", type=int, required=True)
    sample.add_argument(
        "--seconds", type=int, choices=range(10, 301), metavar="10..300", default=120
    )
    sample.add_argument("--output", type=Path, required=True)
    report = sub.add_parser("analyze")
    report.add_argument("--input", type=Path, required=True)
    report.add_argument("--injected-utc", required=True)
    args = cli.parse_args()
    if args.mode == "analyze":
        try:
            event = parse_injected_utc(args.injected_utc)
            rows = [
                json.loads(line)
                for line in args.input.read_text(encoding="utf-8").splitlines()
            ]
            result = recovery(rows, event)
        except (OSError, UnicodeError, ValueError, TypeError):
            cli.error(
                "Invalid sample log or event timestamp; no recovery result issued."
            )
        print(json.dumps(result, allow_nan=False))
        return
    target = Target(args.port, ssl.create_default_context(cafile=str(args.ca)))
    student = login(target, args.user, args.password_file.read_text().strip())
    observe(target, student, args.stock, args.seconds, args.output)


if __name__ == "__main__":
    main()
