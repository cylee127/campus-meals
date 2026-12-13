import copy
import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import pytest

from scenarios import formal, load


class Client:
    request_timeout = 4.0

    def __init__(self):
        self.calls = []
        self.fail_login = None
        self.inventory = {
            "inventory": [
                {
                    "id": n + 1,
                    "restaurant_name": name,
                    "service_date": datetime.now(formal.KST).date().isoformat(),
                    "is_available": True,
                    "price_won": 5000,
                    "remaining": 100000,
                    "opens_at": "00:00:00",
                    "closes_at": "24:00:00",
                }
                for n, name in enumerate(sorted(load.CORNERS))
            ]
        }

    def request(self, method, path, body=None, headers=None, *, deadline=None):
        self.calls.append((method, path))
        if path == "/api/inventory":
            return 200, copy.deepcopy(self.inventory), ""
        if path == "/api/session":
            if body["username"] == self.fail_login:
                raise TimeoutError("private response must not be recorded")
            return (
                200,
                {"user": {"username": body["username"]}, "csrf_token": "hidden-csrf"},
                "meal_session=hidden-session; HttpOnly",
            )
        return 200, {}, ""


def execute(tmp_path, client, **changes):
    return formal.run_trial(
        client,
        **{
            "trial": "r10-1",
            "password": "hidden-password",
            "service_date": datetime.now(formal.KST).date().isoformat(),
            "expires_epoch": time.time() + 3500,
            "directory": tmp_path / "trial",
            "endpoint": {"kind": "fixed-ingress", "address": "172.23.97.11"},
            "baseline_sha256": "a" * 64,
            "measure": lambda *args: {"valid_offered_load": True},
            **changes,
        },
    )


def test_reserved_series_exact_total_limits():
    rows = [formal.limits(trial) for trial in formal.TRIALS]
    assert sum(r["mixed_requests"] for r in rows) == 249600
    assert sum(r["orders"] for r in rows) == 49920
    assert sum(r["users"] for r in rows) == 3300
    assert sum(r["http"] for r in rows) == 252906
    assert sum(r["minutes"] + 2 for r in rows) == 92


def test_preliminary_has_separate_identity_and_bounded_seven_minute_budget(tmp_path):
    seen = []

    def measure(*args):
        seen.append(args[3])
        return {"valid_offered_load": True, "latency_error_targets_met": False}

    result = execute(tmp_path, Client(), trial="p100-1", measure=measure)
    assert seen == [2, 5]
    assert result["measurement_kind"] == "preliminary"
    assert result["limits"]["http"] == 43001
    assert result["limits"]["orders"] == 8400
    assert result["status"] == "COMPLETE"
    assert not result["measurement"]["latency_error_targets_met"]


def test_invalid_preliminary_warmup_keeps_failed_evidence_and_never_retries(tmp_path):
    seen = []

    def measure(*args):
        seen.append(args[3])
        return {"valid_offered_load": False}

    with pytest.raises(ValueError, match="Offered load"):
        execute(tmp_path, Client(), trial="p100-1", measure=measure)
    assert seen == [2]
    result = json.loads((tmp_path / "trial/result.json").read_text())
    assert result["status"] == "STOPPED" and "measurement" not in result


@pytest.mark.parametrize(
    "rps,timeout",
    [(0, 4), (101, 4), (True, 4), (100, 0), (100, 5), (100, float("nan"))],
)
def test_generator_rejects_unbounded_capacity_before_creating_evidence(
    tmp_path, rps, timeout
):
    client = Client()
    client.request_timeout = timeout
    with pytest.raises(ValueError, match="Capacity"):
        load.measure(client, [], [], 2, rps, 731, tmp_path)
    assert not list(tmp_path.iterdir()) and not client.calls


def test_measure_uses_deadline_capacity_without_relaxing_dispatch_policy(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(load, "generator_counters", lambda: {})

    def schedule(target, plan, zero, duration, write, **kwargs):
        assert kwargs["max_workers"] == 500
        assert kwargs["max_workers"] > 100 * target.request_timeout
        assert kwargs["max_lateness"] == 0.01
        assert target.request_timeout == 4.0 and duration == 120
        identity = json.loads((tmp_path / "run.json").read_text())
        assert identity["max_in_flight"] == 500
        raise RuntimeError("checked before any transmission")

    monkeypatch.setattr(load, "run_schedule", schedule)
    with pytest.raises(RuntimeError, match="before any transmission"):
        load.measure(
            Client(),
            [load.Student(str(i), "cookie", "csrf") for i in range(1000)],
            [1, 2, 3, 4, 5],
            2,
            100,
            731,
            tmp_path,
        )


def test_warmup_and_measurement_share_students_but_have_separate_evidence(tmp_path):
    client = Client()
    seen = []

    def measure(target, students, stock, minutes, rps, seed, directory):
        seen.append((students, minutes, directory))
        assert rps == 10 and seed == 731 and len(stock) == 5
        return {"valid_offered_load": True, "latency_error_targets_met": False}

    result = execute(tmp_path, client, measure=measure)
    assert result["status"] == "COMPLETE"
    assert result["same_sessions_for_warmup_and_measurement"]
    assert len(client.calls) == 101
    assert seen[0][0] is seen[1][0]
    assert [v[1] for v in seen] == [2, 30]
    assert [v[2].name for v in seen] == ["warmup", "measurement"]
    for path in (tmp_path / "trial").rglob("*.json"):
        raw = path.read_text()
        assert not any(
            v in raw for v in ("hidden-csrf", "hidden-session", "hidden-password")
        )


@pytest.mark.parametrize("trial", ["r10-2", "r10-3", "r100-1", "r100-2", "r100-3"])
def test_other_trial_durations_and_single_login_per_student(tmp_path, trial):
    client = Client()
    durations = []

    def measure(*args):
        durations.append(args[3])
        return {"valid_offered_load": True}

    result = execute(tmp_path, client, trial=trial, measure=measure)
    assert durations == [2, 10]
    assert result["login_requests"] == formal.limits(trial)["users"]
    assert len(client.calls) == result["login_requests"] + 1


@pytest.mark.parametrize(
    "change",
    [
        {"trial": "r100-4"},
        {"password": ""},
        {"service_date": "2000-01-01"},
        {"expires_epoch": 0},
        {"expires_epoch": float("nan")},
        {"expires_epoch": time.time() + 7200},
        {"baseline_sha256": "wrong"},
        {"endpoint": {"kind": "vip", "address": "172.23.97.200"}},
    ],
)
def test_unreviewed_scope_does_not_send_http(tmp_path, change):
    client = Client()
    with pytest.raises(ValueError):
        execute(tmp_path, client, **change)
    assert not client.calls


def test_completed_trial_cannot_be_replayed(tmp_path):
    client = Client()
    execute(tmp_path, client)
    with pytest.raises(FileExistsError):
        execute(tmp_path, client)
    assert len(client.calls) == 101


def test_failed_login_not_retried_and_does_not_start_warmup(tmp_path):
    client = Client()
    client.fail_login = "load-0003"
    with pytest.raises(TimeoutError):
        execute(tmp_path, client)
    result = json.loads((tmp_path / "trial/result.json").read_text())
    assert len(client.calls) == 5 and result["http_attempts"] == 5
    assert result["status"] == "STOPPED" and "warmup" not in result
    assert "private response" not in json.dumps(result)


def test_invalid_warmup_does_not_start_measurement(tmp_path):
    client = Client()
    with pytest.raises(ValueError, match="Offered load"):
        execute(tmp_path, client, measure=lambda *args: {"valid_offered_load": False})
    result = json.loads((tmp_path / "trial/result.json").read_text())
    assert "warmup" in result and "measurement" not in result


@pytest.mark.parametrize("mutation", ["date", "stock", "corner", "hours", "duplicate"])
def test_bad_inventory_prevents_login(tmp_path, mutation):
    client = Client()
    row = client.inventory["inventory"][0]
    if mutation == "date":
        row["service_date"] = "2000-01-01"
    elif mutation == "stock":
        row["remaining"] = 1
    elif mutation == "corner":
        row["restaurant_name"] = "unreviewed"
    elif mutation == "hours":
        row["closes_at"] = "12:00:00"
    else:
        client.inventory["inventory"].append(dict(row))
    with pytest.raises(ValueError):
        execute(tmp_path, client)
    assert client.calls == [("GET", "/api/inventory")]


@pytest.mark.parametrize("available", [True, 1])
def test_inventory_accepts_boolean_and_mariadb_integer_flag(tmp_path, available):
    client = Client()
    for row in client.inventory["inventory"]:
        row["is_available"] = available
    assert execute(tmp_path, client)["status"] == "COMPLETE"
    assert len(client.calls) == 101


@pytest.mark.parametrize("available", [False, 0, 2, "1", None, 1.0])
def test_inventory_rejects_unavailable_and_noncontract_flags(tmp_path, available):
    client = Client()
    client.inventory["inventory"][0]["is_available"] = available
    with pytest.raises(ValueError):
        execute(tmp_path, client)
    assert client.calls == [("GET", "/api/inventory")]


def test_stop_file_prevents_transmission(tmp_path):
    client = Client()

    def guard():
        (tmp_path / "trial/STOP").touch()

    with pytest.raises(ValueError):
        execute(tmp_path, client, guard=guard)
    assert not client.calls


def test_parallel_orders_do_not_exceed_budget_and_uncertain_attempt_is_counted():
    client = Client()
    bounded = formal.BoundedClient(
        client, {"http": 100, "orders": 2, "users": 1}, lambda: None
    )
    bounded.set_phase("measurement", 10)

    def send(_):
        try:
            bounded.request("POST", "/api/orders")
            return True
        except ValueError:
            return False

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(send, range(30)))
    assert sum(results) == bounded.orders == len(client.calls) == 2


@pytest.fixture
def growth_files(monkeypatch, tmp_path):
    # A simulated one-slot/second archive exercises all 1,800 seconds without HTTP.
    monkeypatch.setitem(formal.GROWTH_TRIALS, "growth-3", (1, 30))
    folder = tmp_path / "measurement"
    folder.mkdir()
    rows = []
    for minute in range(30):
        for user, verb in load.actions(10, 731 + minute):
            i = len(rows)
            ok = i < 600
            # Last first-window request completes after the ten-minute boundary.
            duration = 1.2 if i == 599 else 0.1 if ok else 4.0
            rows.append(
                dict(
                    user=f"load-{user:04}",
                    verb=verb,
                    request_index=i,
                    scheduled=float(i),
                    start=i + 0.01,
                    end=i + 0.01 + duration,
                    ms=duration * 1000,
                    started=True,
                    completed=ok,
                    status=(201 if verb == "order" else 200) if ok else 0,
                    order_id=i + 1 if ok and verb == "order" else None,
                    ok=ok,
                    outcome="success" if ok else "timeout",
                )
            )
    common = load.summarize(rows, 10, 10, 1)
    run = dict(
        seed=731,
        run_id="c" * 32,
        started_utc="2026-12-12T01:00:00+00:00",
        max_in_flight=128,
    )
    summary = dict(
        **run,
        **load.summarize(rows, 10, 30, 1),
        first_ten_minutes=common,
        endpoint={
            "application_count": 3,
            "kind": "fixed-ingress",
            "address": "172.23.97.11",
        },
        request_timeout_seconds=4,
        collection_grace_seconds=10,
    )
    (folder / "run.json").write_text(
        json.dumps(dict(**run, rps=1, users=10, minutes=30))
    )
    (folder / "summary.json").write_text(json.dumps(summary))
    # Result writer order can differ from request order.
    (folder / "samples.jsonl").write_text(
        chr(10).join(json.dumps(r) for r in reversed(rows)) + chr(10)
    )
    return folder


def test_raw_growth_verification_preserves_both_windows(growth_files):
    path = growth_files / "samples.jsonl"
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    result = formal.verify_growth_samples(growth_files.parent, trial="growth-3")
    assert (
        result["raw_samples_sha256"]
        == before
        == hashlib.sha256(path.read_bytes()).hexdigest()
    )
    assert result["raw_rows"] == 1800
    assert result["full_window"]["timeouts"] == 1200
    assert result["full_window"]["slo_30min"] is False
    prefix = result["common_ten_minutes"]
    assert prefix["scheduled"] == prefix["successful"] == 600
    assert prefix["completed_in_window_rps"] == 599 / 600
    assert prefix["slo_30min"] is None


@pytest.mark.parametrize(
    "case",
    [
        "duplicate",
        "missing",
        "wrong_user",
        "unsent",
        "deadline",
        "timestamp",
        "summary",
        "prefix",
        "seed",
    ],
)
def test_rejects_inconsistent_raw_growth_data(growth_files, case):
    path = growth_files / "samples.jsonl"
    lines = path.read_text().splitlines()
    if case == "duplicate":
        lines[0] = lines[1]
    elif case == "missing":
        lines.pop()
    elif case in ("summary", "prefix", "seed"):
        file = growth_files / "summary.json"
        summary = json.loads(file.read_text())
        if case == "seed":
            summary["seed"] = 123
        elif case == "prefix":
            summary["first_ten_minutes"]["successful"] -= 1
        else:
            summary["successful"] += 1
        file.write_text(json.dumps(summary))
    else:
        row = json.loads(lines[-1])
        if case == "wrong_user":
            row["user"] = "load-1001"
        elif case == "unsent":
            row["started"] = False
        elif case == "deadline":
            row.update(end=row["start"] + 4, ms=4000)
        elif case == "timestamp":
            row["start"] = float("nan")
        lines[-1] = json.dumps(row)
    path.write_text(chr(10).join(lines) + chr(10))
    with pytest.raises(ValueError):
        formal.verify_growth_samples(growth_files.parent, trial="growth-3")


def test_manifest_failure_occurs_before_any_http(tmp_path, monkeypatch):
    client = Client()

    def fail(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(formal, "persist", fail)
    with pytest.raises(OSError):
        execute(tmp_path, client)
    assert not client.calls


def test_backup_phase_alignment_keeps_actual_tail_and_sessions(tmp_path, monkeypatch):
    clock = [int(time.time() // 300) * 300 + 30.0]
    monkeypatch.setattr(formal.time, "time", lambda: clock[0])
    monkeypatch.setattr(
        formal.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds)
    )
    starts = []

    def measure(*args):
        starts.append(clock[0])
        started = datetime.fromtimestamp(clock[0], formal.timezone.utc).isoformat()
        clock[0] += args[3] * 60 + 0.4
        return {"valid_offered_load": True, "started_utc": started}

    result = execute(tmp_path, Client(), align_backup=True, measure=measure)
    assert starts[0] % 300 == 180
    assert result["measurement"]["backup_phase_seconds"] == 0.4
    assert result["planned_measurement_epoch"] % 300 == 0


def test_insufficient_backup_alignment_window_cannot_start_orders(tmp_path):
    client = Client()
    with pytest.raises(ValueError, match="Insufficient"):
        execute(tmp_path, client, align_backup=True, expires_epoch=time.time() + 20)
    assert not any(path == "/api/orders" for _, path in client.calls)


def test_measurement_crash_retains_key_prefix_before_scheduling(tmp_path, monkeypatch):
    monkeypatch.setattr(load, "generator_counters", lambda: {})

    def fail(*args, **kwargs):
        record = json.loads((tmp_path / "run.json").read_text())
        assert len(record["run_id"]) == 32
        assert record["inventory_ids"] == [1, 2, 3, 4, 5]
        assert record["rps"] == 10
        raise RuntimeError("simulated scheduler failure")

    monkeypatch.setattr(load, "run_schedule", fail)
    with pytest.raises(RuntimeError, match="simulated scheduler"):
        load.measure(
            Client(),
            [load.Student(str(i), "cookie", "csrf") for i in range(100)],
            [1, 2, 3, 4, 5],
            2,
            10,
            731,
            tmp_path,
        )
    assert (tmp_path / "run.json").is_file()
    assert not (tmp_path / "summary.json").exists()
