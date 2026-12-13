"""Offline peak series: no DNS, HTTP, credentials or server state."""

import json
from datetime import datetime, timedelta
from uuid import UUID

import pytest
from test_growth_measurement import GrowthClient
from test_load_endpoint import inventory
from test_load_formal import execute

from deploy.p8.growth import APPS
from scenarios import formal, load
from scenarios import peak_run as peak

SNAP = "a" * 64
IMAGE = "sha256:" + "b" * 64


def row(trial, met=True):
    return dict(
        trial=trial,
        status="VERIFIED",
        ledger_match=True,
        work_preserved=True,
        raw_verified=True,
        valid_load=True,
        snapshot_sha256=SNAP,
        image_id=IMAGE,
        run_ids=[trial + "-a", trial + "-b"],
        met=met,
        late_or_unconfirmed=0,
    )


def test_budgets_do_not_extend_existing_approval(tmp_path):
    assert peak.budget() == dict(
        execution_enabled=False,
        probes=["peak-10", "peak-25", "peak-50", "peak-100"],
        confirmation="highest passing probe only",
        maximum_trials=5,
        benchmark_resets=6,
        automatic_retries=0,
        warmup_seconds=600,
        measurement_seconds=1800,
        mixed_requests=149700,
        orders=29940,
        http=152555,
    )
    client = GrowthClient()
    for trial in formal.PEAK_TRIALS:
        with pytest.raises(ValueError):
            execute(tmp_path, client, trial=trial)
        with pytest.raises(ValueError):
            formal.verify_growth_samples(tmp_path, trial=trial)
    assert not client.calls


@pytest.mark.parametrize("rate", [10, 25, 50, 100])
def test_peak_schedule(rate):
    for case, duration in [("peak", 5), ("confirm", 10)]:
        bound = formal.peak_limits(f"{case}-{rate}")
        assert bound["minutes"] == duration
        assert bound["users"] == rate * 10
        orders = sum(verb == "order" for _, verb in load.actions(bound["users"], 731))
        assert bound["orders"] == (duration + 2) * orders
        assert bound["http"] == rate * 60 * (duration + 2) + bound["users"] + 1


@pytest.mark.parametrize("highest", [None, 10, 25, 50, 100])
def test_confirm_highest_measured_rate_only(highest):
    completed = []
    for r in formal.PEAK_RATES:
        trial = f"peak-{r}"
        assert peak.next_stage(completed, SNAP, IMAGE) == trial
        completed.append(row(trial, highest is not None and r <= highest))
    recommended = peak.next_stage(completed, SNAP, IMAGE)
    if highest is None:
        assert recommended is None
    else:
        assert recommended == f"confirm-{highest}"
        assert peak.confirmed_rate(completed, row(recommended), SNAP, IMAGE) == highest
        assert (
            peak.confirmed_rate(completed, row(recommended, False), SNAP, IMAGE) is None
        )
        with pytest.raises(ValueError):
            peak.confirmed_rate(completed, row(recommended + "0"), SNAP, IMAGE)
        with pytest.raises(ValueError):
            peak.confirmed_rate(
                completed,
                dict(row(recommended), run_ids=completed[0]["run_ids"]),
                SNAP,
                IMAGE,
            )


@pytest.mark.parametrize(
    "change",
    [
        dict(snapshot_sha256="c" * 64),
        dict(image_id="sha256:" + "a" * 64),
        dict(late_or_unconfirmed=1),
        dict(met=1),
        dict(valid_load=False),
        dict(ledger_match=False),
        dict(work_preserved=False),
        dict(raw_verified=False),
        dict(status="STOPPED"),
        dict(run_ids=["a", "a"]),
        dict(trial="peak-50"),
    ],
)
def test_stop_before_unverified_followup(change):
    with pytest.raises(ValueError):
        peak.next_stage([dict(row("peak-10"), **change)], SNAP, IMAGE)


@pytest.fixture
def scope(tmp_path, monkeypatch):
    now = datetime(2026, 12, 13, 9, 3, tzinfo=formal.KST)

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return now.astimezone(tz)

    monkeypatch.setattr(peak, "datetime", Frozen)
    monkeypatch.setattr("deploy.p8.conditions.datetime", Frozen)
    monkeypatch.setattr(formal, "datetime", Frozen)
    monkeypatch.setattr(formal.time, "time", lambda: now.timestamp())
    doc = inventory()
    doc["observed_utc"] = now.isoformat()
    roles = doc["inventory"]
    roles["app-03"] = dict(
        roles["edge-app-01"],
        id=str(UUID(int=7)),
        name="campus-meals-app-03",
        private_ip="10.23.97.17",
    )
    for node in roles.values():
        node["private_ip"] = node["private_ip"].replace("10.", "172.", 1)
    doc["assigned_ips"] = [v["private_ip"] for v in roles.values()]
    for k in ("cidr", "gateway"):
        doc[k] = doc[k].replace("10.", "172.", 1)
    day = now.date().isoformat()
    baseline = dict(
        format=1,
        profile="benchmark",
        database="campus_meals_bench",
        snapshot_sha256=SNAP,
        schema_sha256="c" * 64,
        ledger_sha256="d" * 64,
        historical_orders=100000,
        historical_events=400000,
        students=1000,
        service_date=day,
    )
    reset = dict(
        name="reset-peak-10",
        result="committed",
        database=baseline["database"],
        service_date=day,
        cleared_apps=list(APPS),
        baseline_match=True,
        replica_match=True,
        backup_active=True,
        work_preserved=True,
        snapshot_sha256=SNAP,
        image_id=IMAGE,
        measurement_enabled=False,
    )
    return dict(
        target=GrowthClient(),
        trial="peak-10",
        directory=tmp_path,
        password="fixture",
        baseline=baseline,
        image_ids=dict.fromkeys(APPS, IMAGE),
        completed=[],
        reset=reset,
        inventory=doc,
        hostname="loadgen-01",
        instance_id=roles["loadgen-01"]["id"],
        resolved={GrowthClient.address},
        expires=now + timedelta(minutes=40),
        guard=lambda name: None,
    )


@pytest.mark.parametrize(
    "bad",
    [
        "wrong_db",
        "drift",
        "backup",
        "window",
        "missing_app",
        "dns",
        "stale",
        "day",
        "replay",
        "guard",
        "timing",
    ],
)
def test_block_before_http(scope, bad):
    match bad:
        case "wrong_db":
            scope["reset"]["database"] = "campus_meals"
        case "drift":
            scope["image_ids"]["app-03"] = "sha256:" + "a" * 64
        case "backup":
            scope["reset"]["backup_active"] = False
        case "window":
            scope["expires"] -= timedelta(minutes=30)
        case "missing_app":
            scope["inventory"]["inventory"].pop("app-03")
        case "dns":
            scope["resolved"] = set()
        case "stale":
            scope["inventory"]["observed_utc"] = (
                scope["expires"] - timedelta(minutes=56)
            ).isoformat()
        case "day":
            scope["baseline"]["service_date"] = "2026-12-12"
        case "replay":
            scope["completed"] = [row("peak-10")]
        case "guard":

            def revoked(name):
                raise ValueError("revoked")

            scope["guard"] = revoked
        case "timing":
            scope["reset"]["measurement_enabled"] = True
    with pytest.raises(ValueError):
        peak.run_approved(**scope)
    assert not scope["target"].calls and not list(scope["directory"].iterdir())


def test_revocation_after_reservation_prevents_http_and_replay(scope):
    calls = []

    def revoke(name):
        calls.append(name)
        if len(calls) > 1:
            raise ValueError("revoked")

    scope["guard"] = revoke
    with pytest.raises(ValueError, match="revoked"):
        peak.run_approved(**scope)
    folder = scope["directory"] / "peak-10"
    receipt = json.loads((folder / "result.json").read_bytes())
    assert receipt["status"] == "STOPPED" and receipt["http_attempts"] == 0
    assert receipt["measurement_kind"] == "peak" and receipt["image_id"] == IMAGE
    scope["guard"] = lambda name: None
    with pytest.raises(FileExistsError):
        peak.run_approved(**scope)
    assert not scope["target"].calls


def fake_window(client, students, stock, minutes, rate, seed, folder):
    """Exercise the actual budget and disk verifier, using a test double only."""
    run_id = UUID(int=minutes).hex
    stamp = formal.datetime.now(formal.KST).isoformat()
    workers = load.worker_capacity(rate, 4)
    meta = dict(run_id=run_id, started_utc=stamp, max_in_flight=workers, seed=seed)
    formal.persist(
        folder / "run.json",
        dict(meta, rps=rate, minutes=minutes, users=len(students), inventory_ids=stock),
        exclusive=True,
    )
    rows = []
    with (folder / "samples.jsonl").open("x", encoding="utf8") as f:
        for minute in range(minutes):
            for user, verb in load.actions(len(students), seed + minute):
                idx = len(rows)
                due = idx / rate
                order = verb == "order"
                client.request(
                    "POST" if order else "GET",
                    "/api/menus" if verb == "menu" else "/api/orders",
                )
                record = dict(
                    request_index=idx,
                    user=students[user].name,
                    verb=verb,
                    scheduled=due,
                    start=due,
                    end=due + 0.005,
                    ms=5,
                    started=True,
                    completed=True,
                    ok=True,
                    outcome="success",
                    status=201 if order else 200,
                )
                rows.append(record)
                f.write(json.dumps(record) + "\n")
    return dict(
        meta,
        **load.summarize(rows, len(students), minutes, rate),
        first_ten_minutes=load.summarize(rows, len(students), 10, rate)
        if minutes >= 10
        else None,
        finished_after_window_seconds=0.0,
        request_timeout_seconds=4,
        collection_grace_seconds=10,
    )


@pytest.mark.parametrize("rate", [25, 50])
def test_offline_peak_windows_and_ledger(scope, monkeypatch, rate):
    trial = f"peak-{rate}"
    scope["trial"] = trial
    scope["completed"] = [row(f"peak-{r}") for r in formal.PEAK_RATES if r < rate]
    scope["reset"]["name"] = "reset-" + trial
    for item in scope["target"].inventory["inventory"]:
        item["service_date"] = scope["baseline"]["service_date"]
    monkeypatch.setattr(load, "measure", fake_window)
    receipt = peak.run_approved(**scope)
    bound = formal.peak_limits(trial)
    assert receipt["http_attempts"] == bound["http"] == len(scope["target"].calls)
    assert receipt["order_attempts"] == bound["orders"]
    assert receipt["status"] == "COMPLETE"
    assert receipt["measurement"]["slo_30min"] is None
    work = "9" * 64
    primary = dict(
        trial=trial,
        role="db-primary",
        run_ids=[receipt[k]["run_id"] for k in ("warmup", "measurement")],
        stock=[1] * 5,
        benchmark_rows_sha256="5" * 64,
        order_ceiling=bound["orders"],
        benchmark_counts=dict(orders=100000 + bound["orders"]),
        committed_orders=bound["orders"],
        acknowledged_orders=bound["orders"],
        committed_without_success_response=0,
        work_sha256=work,
        status="PASS",
        stock_violations=0,
        duplicate_orders=0,
    )
    replica = dict(primary, role="db-replica")
    args = (scope["directory"], trial, SNAP, IMAGE, primary)
    verified = peak.reconcile(*args, replica, work)
    assert verified["met"] and verified["successful_order_tps"] == rate / 5
    assert verified["started"] == rate * 300
    with pytest.raises(ValueError, match="Replication mismatch"):
        peak.reconcile(*args, dict(replica, stock=[]), work)
    raw = scope["directory"] / trial / "measurement" / "samples.jsonl"
    with raw.open("a", encoding="utf8") as stream:
        stream.write(raw.read_text(encoding="utf8").splitlines()[0] + "\n")
    with pytest.raises(ValueError, match="Duplicate"):
        peak.reconcile(*args, replica, work)
