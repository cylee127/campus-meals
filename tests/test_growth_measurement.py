"""Exercise the growth topology without a live third VM."""

import copy
from datetime import datetime
from uuid import UUID

import pytest
from test_load_formal import Client, execute
from test_profile_transition import FakeBackend
from test_remote_alignment import RecordingGateway
from test_remote_core import inventory_document

from deploy.p8.profile_transition import ROLES, Controller, ProfileError
from deploy.p8.remote_alignment import RemoteAlignmentBackend
from deploy.remote.core import ACTIONS, RemoteError, validate_inventory
from scenarios import formal
from scenarios.formal import limits
from scenarios.settlement import await_quiescence


def growth_inventory():
    inv = inventory_document()
    inv["app_count"] = 3
    inv["hosts"]["app-03"] = dict(
        inv["hosts"][ROLES[0]],
        vm_id=str(UUID(int=51)),
        instance_id=str(UUID(int=52)),
        ip="10.77.12.66",
        hostname="campus-meals-app-03",
    )
    return inv


def test_growth_requires_exact_review_and_excludes_ingress_actions():
    inv = growth_inventory()
    validate_inventory(inv)
    assert "app-03" not in ACTIONS["e.block"][0]
    assert "app-03" not in ACTIONS["release.replace"][0]
    del inv["app_count"]
    with pytest.raises(RemoteError):
        validate_inventory(inv)


@pytest.mark.parametrize("fail", [False, True])
def test_third_app_switch_and_rollback(tmp_path, fail):
    backend = FakeBackend(tmp_path)
    backend.applications = (*ROLES, "app-03")
    backend.current["app-03"] = dict(
        copy.deepcopy(backend.current[ROLES[0]]),
        profile_settings_sha256=backend.approved_profile_settings("app-03", "work"),
    )
    job = Controller(backend, tmp_path / "change.json")
    if fail:
        backend.verify_failures.add(("app-03", "benchmark"))
        with pytest.raises(ProfileError):
            job.transition("benchmark")
        assert job.state["status"] == "rolled_back"
    else:
        job.transition("benchmark")
        assert all(row["profile"] == "benchmark" for row in backend.current.values())
        Controller(backend, tmp_path / "back.json").transition("work")
    assert all(row["profile"] == "work" for row in backend.current.values())
    assert not backend.blocked


def test_two_ingresses_three_drains_and_caches(tmp_path):
    g = RecordingGateway()
    g.inventory = growth_inventory()
    backend = RemoteAlignmentBackend(g, tmp_path)
    with pytest.raises(ProfileError):
        backend.preflight("benchmark")
    backend.block()
    backend.drain()
    backend.clear_benchmark_cache()
    backend.verify_benchmark_cache()
    for action in ("e.drain", "e.cache-clear", "e.cache-verify"):
        assert {r for r, a, *_ in g.calls if a == action} == set((*ROLES, "app-03"))
    assert {r for r, a, *_ in g.calls if a == "e.block"} == set(ROLES)


GROWTH_ENDPOINT = {
    "kind": "fixed-ingress",
    "address": "172.23.97.11",
    "application_count": 3,
}


class GrowthClient(Client):
    address = GROWTH_ENDPOINT["address"]
    port = 443


@pytest.fixture
def growth_clock(monkeypatch):
    # Use a fixed morning to make the day boundary deterministic at any local hour.
    clock = [datetime(2026, 12, 12, 9, 2, tzinfo=formal.KST).timestamp()]

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls.fromtimestamp(clock[0], tz)

    monkeypatch.setattr(formal, "datetime", Clock)
    monkeypatch.setattr(formal.time, "time", lambda: clock[0])
    monkeypatch.setattr(
        formal.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds)
    )
    monkeypatch.setattr("test_load_formal.datetime", Clock)
    return clock


def test_growth_long_run_budget_and_scope(tmp_path, growth_clock, monkeypatch):
    assert limits("growth-3")["orders"] == 38400
    assert limits("growth-3")["http"] == 193001
    with pytest.raises(ValueError):
        execute(tmp_path, Client(), trial="growth-3")
    seen = []

    def measure(*args):
        seen.append(args[3])
        return {"valid_offered_load": True}

    verified = []

    def verify(directory, *, trial, phase):
        verified.append((trial, phase))
        return {"recomputed_matches": True}

    monkeypatch.setattr(formal, "verify_growth_samples", verify)
    execute(
        tmp_path,
        GrowthClient(),
        trial="growth-3",
        measure=measure,
        endpoint=GROWTH_ENDPOINT,
        align_backup=True,
    )
    assert seen == [2, 30]
    assert verified == [("growth-3", "warmup"), ("growth-3", "measurement")]
    assert growth_clock[0] % 300 == 180


def test_growth_budget_includes_all_authentication_and_warmup_requests():
    assert formal.growth_budget() == {
        "trials": 3,
        "warmup_seconds": 360,
        "measurement_seconds": 3000,
        "mixed_requests": 336000,
        "orders": 67200,
        "http": 339003,
        "benchmark_resets": 4,
        "automatic_retries": 0,
    }
    assert [limits(t)["orders"] for t in formal.GROWTH_TRIALS] == [14400, 14400, 38400]


@pytest.mark.parametrize(
    "case", ["day", "window", "phase", "timeout", "address", "port", "count"]
)
def test_growth_scope_rejected_before_http(tmp_path, growth_clock, case):
    if case == "day":
        growth_clock[0] += 14 * 3600 + 30 * 60
    client = GrowthClient()
    endpoint = GROWTH_ENDPOINT.copy()
    if case == "timeout":
        client.request_timeout = 5
    elif case == "address":
        client.address = "172.23.97.12"
    elif case == "port":
        client.port = 8443
    elif case == "count":
        endpoint["application_count"] = 3.0
    with pytest.raises(ValueError):
        execute(
            tmp_path,
            client,
            trial="growth-3",
            endpoint=endpoint,
            align_backup=case != "phase",
            expires_epoch=growth_clock[0] + (2000 if case == "window" else 3500),
        )
    assert not client.calls


@pytest.mark.parametrize("trial", ["growth-1", "growth-2", "growth-3"])
def test_growth_uses_per_corner_stock_including_warmup(trial, growth_clock):
    client = GrowthClient()
    date = formal.datetime.now(formal.KST).date().isoformat()
    required = limits(trial)["orders"]
    for row in client.inventory["inventory"]:
        row["remaining"] = required
    assert len(formal.select_stock(client.inventory, date, required)) == 5
    client.inventory["inventory"][0]["remaining"] -= 1
    with pytest.raises(ValueError):
        formal.select_stock(client.inventory, date, required)


def test_growth_rejects_duplicate_inventory_and_fractional_units(growth_clock):
    client = GrowthClient()
    date = formal.datetime.now(formal.KST).date().isoformat()
    item, second = client.inventory["inventory"][:2]
    item["remaining"] = 38400.5
    with pytest.raises(ValueError):
        formal.select_stock(client.inventory, date, 38400)
    item.update(remaining=38400, id=second["id"])
    with pytest.raises(ValueError, match="distinct"):
        formal.select_stock(client.inventory, date, 38400)


def test_growth_missing_raw_files_never_mark_complete(tmp_path, growth_clock):
    client = GrowthClient()
    with pytest.raises(FileNotFoundError):
        execute(
            tmp_path,
            client,
            trial="growth-1",
            endpoint=GROWTH_ENDPOINT,
            align_backup=True,
        )
    assert len(client.calls) == 1001
    assert '"status": "STOPPED"' in (tmp_path / "trial/result.json").read_text()


def test_settlement_waits_for_late_commits_and_active_sessions():
    rows = iter([(1, 0, 0), (1, 1, 0), (1, 0, 1), (2, 0, 0), (2, 0, 0), (2, 0, 0)])
    ticks = [0]
    result = await_quiescence(
        lambda: next(rows),
        2,
        clock=lambda: ticks[0],
        pause=lambda t: ticks.__setitem__(0, ticks[0] + t),
    )
    assert result == (2, 10000)


def test_busy_settlement_never_reports_success():
    ticks = [0]
    with pytest.raises(TimeoutError):
        await_quiescence(
            lambda: (2, 1, 0),
            2,
            timeout=4,
            clock=lambda: ticks[0],
            pause=lambda t: ticks.__setitem__(0, ticks[0] + t),
        )


def test_over_budget_orders_rejected():
    with pytest.raises(ValueError):
        await_quiescence(lambda: (14401, 0, 0), 14400)
