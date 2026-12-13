"""Offline controller tests. No target, credential, cloud or HTTP client."""

import json
from copy import deepcopy
from datetime import datetime, timedelta

import pytest

from deploy.p8.conditions import build_conditions
from deploy.p8.growth import APPS
from scenarios import formal
from scenarios import growth_run as g


@pytest.fixture
def base():
    return dict(
        format=1,
        profile="benchmark",
        database="campus_meals_bench",
        service_date=datetime.now(formal.KST).date().isoformat(),
        students=1000,
        historical_orders=100000,
        historical_events=400000,
        snapshot_sha256="a" * 64,
        ledger_sha256="b" * 64,
        schema_sha256="c" * 64,
    )


@pytest.fixture
def args(base):
    img = "sha256:" + "a" * 64
    refs = [
        build_conditions(
            base,
            image_id=img,
            cache_ttl_ms=2000,
            target_rps=100,
            active_students=1000,
            seed=731,
        )
        for _ in range(3)
    ]
    return refs, base, dict.fromkeys(APPS, img)


def test_only_backend_count_changes(args):
    old = deepcopy(args)
    plan = g.prepare(*args)
    assert plan["execution_enabled"] is False and args == old
    assert [x["measurement_seconds"] for x in plan["trials"]] == [600, 600, 1800]
    assert [x["common_seconds"] for x in plan["trials"]] == [600] * 3
    assert [x["limits"]["http"] for x in plan["trials"]] == [73001, 73001, 193001]
    assert plan["max_in_flight"] == 500


@pytest.mark.parametrize(
    "failure",
    [
        "apps",
        "image",
        "date",
        "ttl",
        "seed",
        "backup",
        "profile",
        "reference",
        "window",
    ],
)
def test_drift(args, failure):
    refs, base, images = args
    match failure:
        case "apps":
            images.pop("app-03")
        case "image":
            images["app-03"] = "sha256:" + "b" * 64
        case "date":
            base["service_date"] = "2001-10-02"
        case "ttl":
            refs[1]["cache"]["ttl_ms"] = 2500
        case "seed":
            refs[2]["workload"]["seed"] = 3
        case "backup":
            refs[0]["backup"]["phase_seconds"] = 4
        case "profile":
            base["profile"] = "work"
        case "reference":
            refs.pop()
        case "window":
            refs[2]["workload"]["measurement_seconds"] = 1800
    with pytest.raises(ValueError):
        g.prepare(refs, base, images)


def test_reserve_enough_time():
    now = datetime(2026, 12, 12, 12, tzinfo=formal.KST)
    g.check_window("growth-3", now, now, now + timedelta(minutes=58), "2026-12-12")


@pytest.mark.parametrize(
    "case", ["old", "expiry", "long", "tomorrow", "naive", "unknown", "future"]
)
def test_reject_invalid_time(case):
    now = datetime(
        2026, 12, 12, 23 if case == "tomorrow" else 12, 31, tzinfo=formal.KST
    )
    observed = now - timedelta(seconds={"old": 901, "future": -1}.get(case, 0))
    if case == "naive":
        observed = observed.replace(tzinfo=None)
    with pytest.raises(ValueError):
        g.check_window(
            "r100-3" if case == "unknown" else "growth-3",
            observed,
            now,
            now + timedelta(minutes={"expiry": 37, "long": 61}.get(case, 58)),
            "2026-12-12",
        )


def test_gate():
    reset = dict(
        name="reset-growth-2",
        result="committed",
        database="campus_meals_bench",
        cleared_apps=list(APPS),
        baseline_match=True,
        work_preserved=True,
        replica_match=True,
        backup_active=True,
    )
    prior = dict(
        trial="growth-1",
        status="VERIFIED",
        ledger_match=True,
        valid_load=True,
        raw_verified=True,
        work_preserved=True,
    )
    g.require_sequence("growth-2", [prior], reset)
    for records in [
        [],
        [prior, prior],
        [dict(prior, valid_load=False)],
        [dict(prior, ledger_match=False)],
    ]:
        with pytest.raises(ValueError):
            g.require_sequence("growth-2", records, reset)
    for change in [
        dict(database="campus_meals"),
        dict(cleared_apps=list(APPS[:2])),
        dict(backup_active=False),
        dict(name="reset-growth-1"),
    ]:
        with pytest.raises(ValueError):
            g.require_sequence("growth-2", [prior], dict(reset, **change))


def test_late_commit_never_credited():
    raw = dict(
        trial="growth-3",
        run_ids=["x", "y"],
        raw_verified=True,
        valid_load=True,
        order_ceiling=38400,
        phases={
            k: dict(full_window=dict(successful_order_tps=1))
            for k in ("warmup", "measurement")
        },
    )
    primary = dict(
        trial="growth-3",
        role="db-primary",
        run_ids=["x", "y"],
        stock=[],
        benchmark_rows_sha256="c" * 64,
        order_ceiling=38400,
        benchmark_counts=dict(orders=103000),
        committed_orders=3000,
        acknowledged_orders=1920,
        committed_without_success_response=1080,
        work_sha256="b" * 64,
        status="PASS",
        stock_violations=0,
        duplicate_orders=0,
    )
    replica = dict(primary, role="db-replica")
    result = g.reconcile(raw, primary, replica, "b" * 64)
    assert (
        result["acknowledged"],
        result["late_or_unconfirmed"],
        result["not_committed"],
    ) == (1920, 1080, 35400)
    for change in [
        dict(run_ids=["a", "b"]),
        dict(work_sha256="c" * 64),
        dict(duplicate_orders=1),
        dict(order_ceiling=14400),
        dict(committed_orders=2999),
        dict(role="db-primary"),
        dict(stock_violations=1),
    ]:
        with pytest.raises(ValueError):
            g.reconcile(raw, primary, dict(replica, **change), "b" * 64)


def test_closed_trial_rechecks_both_sample_digests(tmp_path, monkeypatch):
    endpoint = dict(
        application_count=3,
        kind="fixed-ingress",
        target_role="edge-app-01",
        tls_server_name="campus-meals.test",
        automatic_failover_measured=False,
    )
    receipt = dict(
        trial="growth-3",
        status="COMPLETE",
        seed=731,
        limits=formal.limits("growth-3"),
        baseline_sha256="a" * 64,
        warmup_seconds=120,
        automatic_retries=0,
        http_attempts=193001,
        order_attempts=38400,
        login_requests=1000,
        same_sessions_for_warmup_and_measurement=True,
        measurement_kind="formal",
        endpoint=endpoint,
        inventory_ids=[1, 2, 3, 4, 5],
    )
    for field, val in [
        ("http_attempts", 193002),
        ("automatic_retries", 1),
        ("inventory_ids", [1] * 5),
        ("order_attempts", 14400),
        ("status", "STOPPED"),
    ]:
        with pytest.raises(ValueError):
            g.validate_receipt("growth-3", {**receipt, field: val}, "a" * 64)
    sample = dict(
        started_rps=100,
        valid_offered_load=True,
        slo_30min=False,
        status_counts={502: 2},
    )
    checked = dict(
        raw_samples_sha256="b" * 64, full_window=sample, common_ten_minutes=sample
    )
    monkeypatch.setattr(formal, "verify_growth_samples", lambda *a, **kw: checked)
    for phase, key in (("warmup", "a"), ("measurement", "b")):
        folder = tmp_path / phase
        folder.mkdir()
        receipt[phase] = dict(endpoint=endpoint, finished_after_window_seconds=3.91)
        (folder / "run.json").write_text(
            json.dumps(dict(inventory_ids=receipt["inventory_ids"], run_id=key * 32))
        )
        (folder / "summary.json").write_text(json.dumps(receipt[phase]))
        (folder / "verified.json").write_text(json.dumps(checked))
    (tmp_path / "result.json").write_text(json.dumps(receipt))
    out = g.closed_trial(tmp_path, "growth-3", "a" * 64)
    assert out["slo_30min"] is False and out["valid_load"]
    checked["raw_samples_sha256"] = "c" * 64
    with pytest.raises(ValueError):
        g.closed_trial(tmp_path, "growth-3", "a" * 64)
