from dataclasses import replace
from datetime import date

import pytest

from app.catalog import read_catalog
from scenarios import service_day as sd

DAY = "2026-12-13"
EMPTY = {"work": [], "benchmark": []}


@pytest.fixture
def data(monkeypatch):
    monkeypatch.setattr(sd, "current_day", lambda: date(2026, 12, 13))
    items = [
        sd.Item(i, m.corner, m.name, m.price_won, m.price_won > 0)
        for i, m in enumerate(read_catalog(), 1)
        if m.corner in sd.CORNERS
    ]
    return {k: items.copy() for k in EMPTY}


def test_prepare_once(data):
    wanted = {k: sd.expected(k, v) for k, v in data.items()}
    sql = sd.prepare(DAY, data, EMPTY)
    assert sql.count("INSERT INTO ") == 2
    assert sql.count("START TRANSACTION;") == 1
    assert sql.count("COMMIT;") == 1 and "ROLLBACK; RESIGNAL" in sql
    assert (
        "DELETE " not in sql and "TRUNCATE" not in sql and " SET remaining" not in sql
    )
    assert sql.rindex("DAY_NOT_EMPTY") < sql.index("INSERT INTO ")
    assert sd.prepare(DAY, data, wanted) is None
    assert all(r[1] in (0, 30) for r in wanted["work"])
    assert sum(r[1] == 100000 for r in wanted["benchmark"]) == 5


@pytest.mark.parametrize(
    "day", ["2026-12-12", "2026-12-14", "20261213", "2026-12-13'", ""]
)
def test_other_date_rejected(day, data):
    with pytest.raises(ValueError):
        sd.prepare(day, data, EMPTY)


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "different",
        "price",
        "duplicate",
        "unavailable",
        "mixed",
        "unexpected",
        "partial",
        "consumed",
        "extra",
        "unknown",
        "bad_id",
    ],
)
def test_guard(case, data):
    actual = {k: sd.expected(k, v) for k, v in data.items()}
    group = data["work"]
    if case == "missing":
        group.pop()
    if case == "different":
        group[0] = replace(group[0], name="changed")
    if case == "price":
        group[0] = replace(group[0], price=0 if group[0].price else 1)
    if case == "duplicate":
        group[1] = group[0]
    if case == "unavailable":
        data["work"] = [replace(i, available=False) for i in group]
    if case == "mixed":
        actual["work"] = []
    if case == "unexpected":
        actual["unknown"] = []
    if case == "partial":
        actual["work"].pop()
    if case == "consumed":
        k, n, _, lo, hi = actual["benchmark"][0]
        actual["benchmark"][0] = (k, n, n - 1, lo, hi)
    if case == "extra":
        actual["work"].extend(actual["work"][:1])
    if case == "unknown":
        data["other"] = group
    if case == "bad_id":
        group[0] = replace(group[0], menu=-1)
    with pytest.raises(ValueError):
        sd.prepare(DAY, data, actual)


@pytest.mark.parametrize("scope", ["work", "benchmark"])
@pytest.mark.parametrize("done", [False, True])
def test_delta(scope, done):
    before = dict(
        orders=11,
        order_events=30,
        sessions=0,
        users=2,
        restaurants=5,
        menus=66,
        daily_inventory=67,
        idempotency_requests=11,
    )
    after = dict(before, daily_inventory=133)
    if done and scope == "work":
        after.update(orders=21, order_events=60, idempotency_requests=21)
    sd.verify_delta(before, after, scope, completed=done)
    for name in after:
        with pytest.raises(ValueError):
            sd.verify_delta(
                before, {**after, name: after[name] + 1}, scope, completed=done
            )
