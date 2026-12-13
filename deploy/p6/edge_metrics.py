"""Collect versioned ingress metrics without reclassifying old counters."""

import argparse
import json
import math
import os
import re
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal, TypeAlias

Values: TypeAlias = dict[str, float]
Result: TypeAlias = Literal["accepted", "legacy", "invalid"]
BUCKETS = (0.025, 0.05, 0.1, 0.3, 0.6, 0.7, 1.0, 2.0, 5.0)
ROLES = {"edge-app-01", "edge-app-02"}
APP_NODES = ROLES | {"app-03"}
OPERATIONS = {
    "menu_api",
    "menu_page",
    "order_create",
    "order_history",
    "order_detail",
    "order_cancel",
    "order_create_html",
    "orders_page",
    "order_cancel_html",
    "health",
    "assets",
    "staff",
    "authentication",
    "other",
}
OUTCOMES = {"success", "replay", "client_error", "server_error", "redirect", "other"}
RESULTS = ("accepted", "legacy", "invalid")
PREFIX = "campus_ingress_"


def _finite(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError("Expected a finite nonnegative number.")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValueError("Expected a finite nonnegative number.")
    return number


def observe(values: Values, message: str, role: str) -> Result:
    """Never copy an unbounded user string into a label."""
    if role not in ROLES:
        raise ValueError("Unexpected ingress role.")
    try:
        if not isinstance(message, str) or len(message) > 8192:
            return "invalid"
        event = json.loads(message)
        if not isinstance(event, dict) or event.get("ingress") != role:
            return "invalid"
        schema = event.get("schema")
        if schema is None or type(schema) is int and schema == 1:
            return "legacy"
        if type(schema) is not int or schema != 2:
            return "invalid"
        latency = _finite(event["seconds"])
        status = event["status"]
        if type(status) is not int or not 100 <= status <= 599:
            return "invalid"
        operation = event.get("operation")
        if not isinstance(operation, str) or operation not in OPERATIONS:
            operation = "other"
        method = event.get("method")
        if not isinstance(method, str) or not re.fullmatch(r"[A-Z]{1,16}", method):
            return "invalid"
        if (
            operation
            in {
                "order_create",
                "order_create_html",
                "order_cancel",
                "order_cancel_html",
            }
            and method != "POST"
        ):
            return "invalid"
        if (
            operation
            in {"menu_api", "menu_page", "order_history", "order_detail", "orders_page"}
            and method != "GET"
        ):
            return "invalid"
    except (KeyError, TypeError, ValueError, OverflowError):
        return "invalid"
    app = event.get("app")
    if not isinstance(app, str) or app not in APP_NODES:
        app = "none"
    if status >= 500:
        outcome = "server_error"
    elif status >= 400:
        outcome = "client_error"
    elif status >= 300:
        outcome = "redirect"
    elif operation == "order_create":
        outcome = "success" if status == 201 else "replay" if status == 200 else "other"
    elif operation == "menu_api":
        outcome = "success" if status == 200 else "other"
    else:
        outcome = "success" if 200 <= status < 300 else "other"
    labels = f'app="{app}",operation="{operation}",outcome="{outcome}"'

    def add(key: str, amount: float = 1) -> None:
        values[key] = values.get(key, 0) + amount

    add(f'{PREFIX}requests_total{{{labels},code_class="{status // 100}xx"}}')
    add(f"{PREFIX}duration_seconds_count{{{labels}}}")
    add(f"{PREFIX}duration_seconds_sum{{{labels}}}", latency)
    for bound in BUCKETS:
        add(
            f'{PREFIX}duration_seconds_bucket{{{labels},le="{bound:g}"}}',
            float(latency <= bound),
        )
    add(f'{PREFIX}duration_seconds_bucket{{{labels},le="+Inf"}}')
    cache = event.get("cache")
    if (
        operation in {"menu_api", "menu_page"}
        and isinstance(cache, str)
        and cache in {"HIT", "MISS", "BYPASS"}
    ):
        add(
            f'{PREFIX}menu_cache_total{{app="{app}",operation="{operation}",result="{cache}"}}'
        )
    return "accepted"


def _valid_metric_key(key: str) -> bool:
    apps = "(?:" + "|".join(sorted(APP_NODES | {"none"})) + ")"
    ops = "(?:" + "|".join(sorted(OPERATIONS)) + ")"
    outcomes = "(?:" + "|".join(sorted(OUTCOMES)) + ")"
    labels = f'app="{apps}",operation="{ops}",outcome="{outcomes}"'
    bounds = "(?:" + "|".join(re.escape(f"{bound:g}") for bound in BUCKETS) + r"|\+Inf)"
    patterns = (
        rf'{PREFIX}requests_total\{{{labels},code_class="[1-5]xx"\}}',
        rf"{PREFIX}duration_seconds_(?:count|sum)\{{{labels}\}}",
        rf'{PREFIX}duration_seconds_bucket\{{{labels},le="{bounds}"\}}',
        rf'{PREFIX}menu_cache_total\{{app="{apps}",operation="(?:menu_api|menu_page)",result="(?:HIT|MISS|BYPASS)"\}}',
    )
    return any(re.fullmatch(pattern, key) for pattern in patterns)


def _cursor(value: Any) -> str:
    if (
        not isinstance(value, str)
        or len(value) > 4096
        or any(ord(char) < 32 for char in value)
    ):
        raise ValueError("Invalid journal cursor.")
    return value


def _new_state(role: str, cursor: str, now: float) -> dict[str, Any]:
    return dict(
        schema=2,
        role=role,
        cursor=cursor,
        values={},
        started=now,
        last_success=0.0,
        events={result: 0 for result in RESULTS},
        migration={"from_schema": None, "cursor_start": cursor, "at": now},
    )


def load_state(
    path: Path, role: str, now: float
) -> tuple[dict[str, Any], bytes | None]:
    if not path.exists():
        return _new_state(role, "", now), None
    raw = path.read_bytes()
    old = json.loads(raw)
    if not isinstance(old, dict):
        raise ValueError("Collector state must be an object.")
    cursor = _cursor(old.get("cursor"))
    schema = old.get("schema")
    if schema is None or type(schema) is int and schema == 1:
        if not cursor and old.get("values"):
            raise ValueError(
                "Legacy counters require a saved cursor; no automatic reset."
            )
        state = _new_state(role, cursor, now)
        state["migration"] = dict(from_schema=1, cursor_start=cursor, at=now)
        return state, raw
    if type(schema) is not int or schema != 2 or old.get("role") != role:
        raise ValueError("Unsupported collector state schema or role.")
    if not isinstance(old.get("values"), dict) or not isinstance(
        old.get("events"), dict
    ):
        raise ValueError("Invalid collector counters.")
    values: Values = {}
    for key, value in old["values"].items():
        if not isinstance(key, str) or not _valid_metric_key(key):
            raise ValueError("Collector state contains an unexpected metric.")
        values[key] = _finite(value)
    if set(old["events"]) != set(RESULTS) or any(
        type(value) is not int or value < 0 for value in old["events"].values()
    ):
        raise ValueError("Invalid collector event counts.")
    if not cursor and (values or any(old["events"].values())):
        raise ValueError("Nonempty state requires its saved cursor.")
    request_counts: dict[str, float] = {}
    histogram_labels: set[str] = set()
    for key, value in values.items():
        if (
            not key.startswith(PREFIX + "duration_seconds_sum{")
            and not value.is_integer()
        ):
            raise ValueError("Event and bucket counters must be integers.")
        if key.startswith(PREFIX + "requests_total{"):
            labels = key.split("{", 1)[1].split(",code_class=", 1)[0]
            request_counts[labels] = request_counts.get(labels, 0) + value
        if key.startswith(PREFIX + "duration_seconds_"):
            labels = key.split("{", 1)[1][:-1].split(",le=", 1)[0]
            histogram_labels.add(labels)
    if (
        set(request_counts) != histogram_labels
        or sum(request_counts.values()) != old["events"]["accepted"]
    ):
        raise ValueError("Request, histogram and accepted-event counts disagree.")
    for labels, count in request_counts.items():
        if (
            values.get(f"{PREFIX}duration_seconds_count{{{labels}}}") != count
            or f"{PREFIX}duration_seconds_sum{{{labels}}}" not in values
        ):
            raise ValueError("Incomplete histogram state.")
    for key, count in values.items():
        if key.startswith(PREFIX + "duration_seconds_count{"):
            labels = key.split("{", 1)[1][:-1]
            buckets = [
                values.get(
                    f'{PREFIX}duration_seconds_bucket{{{labels},le="{bound:g}"}}'
                )
                for bound in BUCKETS
            ]
            infinity = values.get(
                f'{PREFIX}duration_seconds_bucket{{{labels},le="+Inf"}}'
            )
            if any(value is None for value in buckets) or infinity != count:
                raise ValueError("Incomplete histogram state.")
            numbers = [float(value) for value in buckets if value is not None] + [count]
            if numbers != sorted(numbers):
                raise ValueError("Nonmonotonic histogram state.")
    old["values"] = values
    old["started"] = _finite(old["started"])
    old["last_success"] = _finite(old["last_success"])
    if not isinstance(old.get("migration"), dict):
        raise ValueError("Missing migration metadata.")
    return old, None


def atomic_write(path: Path, content: str) -> None:
    """State is authoritative if publishing the separate prom file fails."""
    descriptor, temporary = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644 if path.suffix == ".prom" else 0o600)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


@contextmanager
def collection_lock(state_path: Path) -> Iterator[None]:
    lock = state_path.with_name(state_path.name + ".lock")
    descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(str(os.getpid()).encode("ascii"))
        yield
    finally:
        lock.unlink()


def render_metrics(state: dict[str, Any]) -> str:
    header = (
        f"# TYPE {PREFIX}requests_total counter\n"
        f"# TYPE {PREFIX}duration_seconds histogram\n"
        f"# TYPE {PREFIX}menu_cache_total counter\n"
        f"# TYPE {PREFIX}collector_events_total counter\n"
        f"# TYPE {PREFIX}collector_last_success_timestamp_seconds gauge\n"
        f"# TYPE {PREFIX}collector_started_timestamp_seconds gauge\n"
    )
    lines = [f"{key} {value:.17g}\n" for key, value in sorted(state["values"].items())]
    lines.extend(
        f'{PREFIX}collector_events_total{{result="{result}"}} {state["events"][result]}\n'
        for result in RESULTS
    )
    lines.append(
        f"{PREFIX}collector_last_success_timestamp_seconds {state['last_success']:.17g}\n"
    )
    lines.append(
        f"{PREFIX}collector_started_timestamp_seconds {state['started']:.17g}\n"
    )
    return header + "".join(lines)


def _record(row: Any) -> tuple[str, str]:
    if not isinstance(row, dict):
        raise ValueError("Invalid journal record.")
    cursor = _cursor(row.get("__CURSOR"))
    if not cursor:
        raise ValueError("Journal records require a cursor.")
    message = row.get("MESSAGE", "")
    return cursor, message if isinstance(message, str) else ""


def records_after(
    rows: Sequence[dict[str, Any]], previous: str
) -> list[dict[str, Any]]:
    """The complete local journal must contain the saved cursor."""
    records = [_record(row) for row in rows]
    seen: dict[str, str] = {}
    for cursor, message in records:
        if cursor in seen and seen[cursor] != message:
            raise ValueError("Conflicting records share a cursor.")
        seen[cursor] = message
    if not previous:
        return list(rows)
    indices = [index for index, (cursor, _) in enumerate(records) if cursor == previous]
    if not indices:
        raise ValueError(
            "Saved cursor is absent; preserve state and investigate the gap."
        )
    return list(rows[indices[-1] + 1 :])


def read_journal(previous: str) -> list[dict[str, Any]]:
    base = ["journalctl", "--no-pager", "-o", "json", "-t", "campus_edge"]
    if previous:
        verified = subprocess.run(
            base + [f"--cursor={previous}"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        rows = [json.loads(line) for line in verified.stdout.splitlines()]
        if not rows or _record(rows[0])[0] != previous:
            raise ValueError(
                "The saved journal cursor is unavailable; no automatic reset."
            )
        return rows[1:]
    result = subprocess.run(
        base, capture_output=True, text=True, timeout=30, check=True
    )
    return [json.loads(line) for line in result.stdout.splitlines()]


def _backup(path: Path, content: bytes) -> None:
    if path.exists():
        if path.read_bytes() != content:
            raise ValueError("An existing migration backup must not be overwritten.")
        return
    with path.open("xb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def _collect(
    state_path: Path,
    metric_path: Path,
    role: str,
    reader: Callable[[str], Sequence[dict[str, Any]]],
    now: float | None,
) -> dict[str, Any]:
    if role not in ROLES:
        raise ValueError("Unexpected ingress role.")
    state_path.parent.mkdir(parents=True, exist_ok=True)
    metric_path.parent.mkdir(parents=True, exist_ok=True)
    with collection_lock(state_path):
        if not state_path.exists() and metric_path.exists():
            raise ValueError(
                "Metrics exist without authoritative state; restore the saved cursor before collecting."
            )
        started = _finite(time.time() if now is None else now)
        state, legacy = load_state(state_path, role, started)
        previous = state["cursor"]
        rows = reader(previous)
        seen: dict[str, str] = {}
        for row in rows:
            cursor, message = _record(row)
            if cursor in seen:
                if seen[cursor] != message:
                    raise ValueError("Conflicting records share a cursor.")
                continue
            if cursor == previous:
                continue
            seen[cursor] = message
            result = observe(state["values"], message, role)
            state["events"][result] += 1
            state["cursor"] = cursor
        state["last_success"] = _finite(time.time() if now is None else now)
        if legacy is not None:
            _backup(state_path.with_name(state_path.name + ".v1-backup"), legacy)
            if metric_path.exists():
                _backup(
                    metric_path.with_name(metric_path.name + ".v1-backup"),
                    metric_path.read_bytes(),
                )
        # Commit counters and cursor together, then publish the textfile snapshot.
        atomic_write(state_path, json.dumps(state, sort_keys=True, allow_nan=False))
        atomic_write(metric_path, render_metrics(state))
        return state


def collect_records(
    state_path: Path,
    metric_path: Path,
    role: str,
    records: Sequence[dict[str, Any]],
    *,
    now: float | None = None,
) -> dict[str, Any]:
    return _collect(
        state_path,
        metric_path,
        role,
        lambda cursor: records_after(records, cursor),
        now,
    )


def collect(
    state_path: Path, metric_path: Path, role: str, *, journal_path: Path | None = None
) -> dict[str, Any]:
    if journal_path is not None:
        rows = [
            json.loads(line)
            for line in journal_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        return collect_records(state_path, metric_path, role, rows)
    return _collect(state_path, metric_path, role, read_journal, None)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path)
    parser.add_argument("metrics", type=Path)
    parser.add_argument("role", choices=sorted(ROLES))
    parser.add_argument("--journal-jsonl", type=Path)
    args = parser.parse_args()
    collect(args.state, args.metrics, args.role, journal_path=args.journal_jsonl)


if __name__ == "__main__":
    main()
