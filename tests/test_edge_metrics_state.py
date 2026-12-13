import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from deploy.p6 import edge_metrics as collector

ROLE = "edge-app-01"


def record(cursor: str, **changes: Any) -> dict[str, str]:
    event = {
        "schema": 2,
        "ingress": ROLE,
        "app": "edge-app-02",
        "operation": "order_create",
        "method": "POST",
        "status": 201,
        "seconds": 0.3,
        "cache": "-",
    } | changes
    return {"__CURSOR": cursor, "MESSAGE": json.dumps(event)}


def paths(directory: Path) -> tuple[Path, Path]:
    return directory / "state.json", directory / "ingress.prom"


def total(state: dict[str, Any]) -> float:
    return float(
        sum(
            value
            for key, value in state["values"].items()
            if key.startswith("campus_ingress_requests_total")
        )
    )


def test_restart_and_empty_poll_do_not_duplicate_and_refresh_heartbeat(
    tmp_path: Path,
) -> None:
    state_path, metrics = paths(tmp_path)
    rows = [record("c1")]
    first = collector.collect_records(
        state_path, metrics, ROLE, rows, now=1796256001.125
    )
    second = collector.collect_records(
        state_path, metrics, ROLE, rows, now=1796256017.5
    )
    assert first["values"] == second["values"]
    assert total(second) == 1
    assert second["last_success"] - first["last_success"] == 16.375
    assert (
        "campus_ingress_collector_last_success_timestamp_seconds 1796256017.5\n"
        in metrics.read_text()
    )
    third = collector.collect_records(
        state_path, metrics, ROLE, rows + [record("c2", status=200)], now=1796256020
    )
    assert total(third) == 2
    assert third["events"] == {"accepted": 2, "legacy": 0, "invalid": 0}


def test_empty_start_is_healthy_without_fabricating_request_metrics(
    tmp_path: Path,
) -> None:
    state_path, metrics = paths(tmp_path)
    first = collector.collect_records(state_path, metrics, ROLE, [], now=100)
    second = collector.collect_records(state_path, metrics, ROLE, [], now=120)
    assert first["values"] == second["values"] == {}
    assert second["last_success"] == 120
    assert second["started"] == 100


def test_old_state_and_prom_are_backed_up_without_reclassifying_counters(
    tmp_path: Path,
) -> None:
    state_path, metrics = paths(tmp_path)
    original = b'{"cursor":"old1","values":{"campus_http_requests_total{route=\\"order\\"}":1000}}'
    original_prom = "campus_http_requests_total 1000\n"
    state_path.write_bytes(original)
    metrics.write_text(original_prom)
    state = collector.collect_records(
        state_path,
        metrics,
        ROLE,
        [record("old1", schema=1), record("old2", schema=1), record("new1")],
        now=500,
    )
    assert total(state) == 1
    assert state["cursor"] == "new1"
    assert state["events"] == {"accepted": 1, "legacy": 1, "invalid": 0}
    assert state["migration"] == {"from_schema": 1, "cursor_start": "old1", "at": 500}
    assert state_path.with_name("state.json.v1-backup").read_bytes() == original
    assert metrics.with_name("ingress.prom.v1-backup").read_text() == original_prom
    assert "campus_http_" not in metrics.read_text()


def test_mixed_logs_skip_legacy_and_bad_messages_but_advance_cursor(
    tmp_path: Path,
) -> None:
    state_path, metrics = paths(tmp_path)
    state = collector.collect_records(
        state_path,
        metrics,
        ROLE,
        [
            record("old", schema=1),
            record("new"),
            {"__CURSOR": "bad", "MESSAGE": "malformed"},
        ],
        now=100,
    )
    assert state["cursor"] == "bad"
    assert total(state) == 1
    assert state["events"] == {"accepted": 1, "legacy": 1, "invalid": 1}


def test_missing_cursor_fails_without_reset_or_file_changes(tmp_path: Path) -> None:
    state_path, metrics = paths(tmp_path)
    collector.collect_records(state_path, metrics, ROLE, [record("lost")], now=100)
    before = state_path.read_bytes(), metrics.read_bytes()
    with pytest.raises(ValueError, match="cursor is absent"):
        collector.collect_records(state_path, metrics, ROLE, [record("next")], now=200)
    assert (state_path.read_bytes(), metrics.read_bytes()) == before


def test_lock_blocks_concurrent_collector(tmp_path: Path) -> None:
    state_path, metrics = paths(tmp_path)
    lock = state_path.with_name("state.json.lock")
    lock.write_text("another process")
    with pytest.raises(FileExistsError):
        collector.collect_records(state_path, metrics, ROLE, [], now=100)
    assert lock.read_text() == "another process"
    assert not state_path.exists() and not metrics.exists()


def test_lost_state_cannot_overwrite_existing_metrics_or_replay_history(
    tmp_path: Path,
) -> None:
    state_path, metrics = paths(tmp_path)
    collector.collect_records(state_path, metrics, ROLE, [record("one")], now=100)
    before = metrics.read_bytes()
    state_path.unlink()
    with pytest.raises(ValueError, match="without authoritative state"):
        collector.collect_records(
            state_path, metrics, ROLE, [record("one"), record("two")], now=200
        )
    assert metrics.read_bytes() == before
    assert not state_path.exists()


def test_duplicate_cursor_counts_once_and_conflicting_payload_fails(
    tmp_path: Path,
) -> None:
    state_path, metrics = paths(tmp_path)
    rows = [record("one"), record("one")]
    state = collector.collect_records(state_path, metrics, ROLE, rows, now=100)
    assert total(state) == 1
    before = state_path.read_bytes(), metrics.read_bytes()
    with pytest.raises(ValueError, match="Conflicting"):
        collector.collect_records(
            state_path, metrics, ROLE, rows + [record("one", status=200)], now=200
        )
    assert (state_path.read_bytes(), metrics.read_bytes()) == before


@pytest.mark.parametrize("failed_name", ["state.json", "ingress.prom"])
def test_write_failure_recovers_without_dropping_or_duplicate_counting(
    tmp_path: Path, failed_name: str
) -> None:
    state_path, metrics = paths(tmp_path)
    rows = [record("one")]
    collector.collect_records(state_path, metrics, ROLE, rows, now=100)
    before = state_path.read_bytes(), metrics.read_bytes()
    original_write = collector.atomic_write

    def failing_write(path: Path, content: str) -> None:
        if path.name == failed_name:
            raise OSError("simulated disk write failure")
        original_write(path, content)

    with (
        patch.object(collector, "atomic_write", side_effect=failing_write),
        pytest.raises(OSError),
    ):
        collector.collect_records(
            state_path, metrics, ROLE, rows + [record("two")], now=200
        )
    assert metrics.read_bytes() == before[1]
    if failed_name == "state.json":
        assert state_path.read_bytes() == before[0]
    else:
        assert json.loads(state_path.read_bytes())["cursor"] == "two"
    recovered = collector.collect_records(
        state_path, metrics, ROLE, rows + [record("two")], now=300
    )
    assert total(recovered) == 2
    assert recovered["events"]["accepted"] == 2
    assert not state_path.with_name("state.json.lock").exists()


def test_atomic_replace_failure_keeps_original_and_cleans_temporary_file(
    tmp_path: Path,
) -> None:
    destination = tmp_path / "state.json"
    destination.write_text("original")
    with (
        patch(
            "deploy.p6.edge_metrics.os.replace", side_effect=OSError("replace failed")
        ),
        pytest.raises(OSError),
    ):
        collector.atomic_write(destination, "replacement")
    assert destination.read_text() == "original"
    assert list(tmp_path.glob("*.tmp")) == []


@pytest.mark.parametrize(
    "corruption",
    [
        "json",
        "schema",
        "role",
        "missing_cursor",
        "nonfinite",
        "label",
        "events",
        "missing_bucket",
        "nonmonotonic",
        "missing_count",
        "missing_sum",
        "accepted_disagrees",
        "fractional_counter",
    ],
)
def test_corrupt_state_is_preserved_and_rejected(
    tmp_path: Path, corruption: str
) -> None:
    state_path, metrics = paths(tmp_path)
    collector.collect_records(state_path, metrics, ROLE, [record("one")], now=100)
    state = json.loads(state_path.read_bytes())
    if corruption == "schema":
        state["schema"] = True
    elif corruption == "role":
        state["role"] = "edge-app-02"
    elif corruption == "missing_cursor":
        state.pop("cursor")
    elif corruption == "nonfinite":
        state["values"][next(iter(state["values"]))] = float("nan")
    elif corruption == "label":
        state["values"]['campus_ingress_requests_total{user="private"}'] = 1
    elif corruption == "events":
        state["events"]["accepted"] = True
    elif corruption == "missing_bucket":
        state["values"].pop(next(key for key in state["values"] if 'le="0.3"' in key))
    elif corruption == "nonmonotonic":
        state["values"][next(key for key in state["values"] if 'le="0.1"' in key)] = 2
    elif corruption in {"missing_count", "missing_sum"}:
        suffix = "count" if corruption == "missing_count" else "sum"
        state["values"].pop(
            next(
                key
                for key in state["values"]
                if key.startswith("campus_ingress_duration_seconds_" + suffix)
            )
        )
    elif corruption == "accepted_disagrees":
        state["events"]["accepted"] = 2
    elif corruption == "fractional_counter":
        state["values"][
            next(
                key
                for key in state["values"]
                if key.startswith("campus_ingress_requests_total")
            )
        ] = 1.5
    state_path.write_text("bad JSON" if corruption == "json" else json.dumps(state))
    before = state_path.read_bytes(), metrics.read_bytes()
    with pytest.raises(ValueError):
        collector.collect_records(state_path, metrics, ROLE, [record("one")], now=200)
    assert (state_path.read_bytes(), metrics.read_bytes()) == before


def test_legacy_migration_never_overwrites_previous_backup(tmp_path: Path) -> None:
    state_path, metrics = paths(tmp_path)
    state_path.write_text('{"cursor":"old","values":{}}')
    backup = state_path.with_name("state.json.v1-backup")
    backup.write_text("previous preserved evidence")
    with pytest.raises(ValueError, match="must not be overwritten"):
        collector.collect_records(
            state_path, metrics, ROLE, [record("old", schema=1), record("new")], now=100
        )
    assert backup.read_text() == "previous preserved evidence"
    assert not metrics.exists()


def test_journal_failure_preserves_both_files(tmp_path: Path) -> None:
    state_path, metrics = paths(tmp_path)
    collector.collect_records(state_path, metrics, ROLE, [record("one")], now=100)
    before = state_path.read_bytes(), metrics.read_bytes()
    with (
        patch.object(
            collector,
            "read_journal",
            side_effect=subprocess.CalledProcessError(1, "journalctl"),
        ),
        pytest.raises(subprocess.CalledProcessError),
    ):
        collector.collect(state_path, metrics, ROLE)
    assert (state_path.read_bytes(), metrics.read_bytes()) == before


@pytest.mark.parametrize("first_cursor", ["saved", "nearest"])
def test_real_journal_reader_requires_exact_saved_cursor(first_cursor: str) -> None:
    stdout = "\n".join(json.dumps(row) for row in [record(first_cursor), record("new")])
    completed = subprocess.CompletedProcess(["journalctl"], 0, stdout, "")
    with patch("deploy.p6.edge_metrics.subprocess.run", return_value=completed) as run:
        if first_cursor == "saved":
            assert collector.read_journal("saved") == [record("new")]
        else:
            with pytest.raises(ValueError, match="no automatic reset"):
                collector.read_journal("saved")
        assert run.call_count == 1
        assert "--cursor=saved" in run.call_args.args[0]


def test_jsonl_cli_uses_same_persistent_collection_and_restarts(tmp_path: Path) -> None:
    state_path, metrics = paths(tmp_path)
    fixture = tmp_path / "journal.jsonl"
    fixture.write_text(json.dumps(record("one")) + "\n", encoding="utf-8")
    command = [
        sys.executable,
        str(Path(collector.__file__)),
        str(state_path),
        str(metrics),
        ROLE,
        "--journal-jsonl",
        str(fixture),
    ]
    first = subprocess.run(command, capture_output=True, text=True, check=True)
    subprocess.run(command, capture_output=True, text=True, check=True)
    assert first.stdout == ""
    assert total(json.loads(state_path.read_bytes())) == 1
