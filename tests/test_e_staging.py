"""Preparation SQL boundaries; no production connections."""

from datetime import timedelta

import pytest

from deploy.p8.conditions import current_day
from deploy.p8.staging import DML, grant_change, inventory_insert


def grants(profile: str = "work", escaped: bool = False) -> list[str]:
    database = "campus_meals" if profile == "work" else "campus_meals_bench"
    if escaped:
        database = database.replace("_", r"\_")
    user = "meals_runtime" if profile == "work" else "meals_bench"
    principal = f"`{user}`@`172.23.97.11`"
    return [
        f"GRANT USAGE ON *.* TO {principal} IDENTIFIED BY PASSWORD 'synthetic'",
        f"GRANT {DML} ON `{database}`.* TO {principal}",
    ]


@pytest.mark.parametrize("profile", ["work", "benchmark"])
def test_only_exact_old_scope_is_narrowed_without_authentication(profile: str) -> None:
    statements = grant_change(profile, "172.23.97.11", grants(profile))
    assert len(statements) == 2
    assert statements[0].startswith("GRANT ") and statements[1].startswith("REVOKE ")
    assert r"\_" in statements[0] and r"\_" not in statements[1]
    assert all(
        x not in " ".join(statements)
        for x in ("PASSWORD", "IDENTIFIED", "ALTER USER", "DROP")
    )
    assert grant_change(profile, "172.23.97.11", grants(profile, True)) == []


@pytest.mark.parametrize(
    "case", ["wide", "extra", "wrong_user", "wrong_ip", "role", "usage_extra"]
)
def test_unreviewed_grants_are_never_repaired(case: str) -> None:
    rows = grants()
    if case == "wide":
        rows[1] = rows[1].replace(DML, "ALL PRIVILEGES")
    elif case == "extra":
        rows.append("GRANT SELECT ON other.* TO `meals_runtime`@`172.23.97.11`")
    elif case == "wrong_user":
        rows = [x.replace("meals_runtime", "administrator") for x in rows]
    elif case == "wrong_ip":
        rows = [x.replace("172.23.97.11", "%") for x in rows]
    elif case == "role":
        rows[0] = "GRANT admin TO `meals_runtime`@`172.23.97.11`"
    else:
        rows[0] += " WITH GRANT OPTION"
    with pytest.raises(ValueError):
        grant_change("work", "172.23.97.11", rows)


@pytest.mark.parametrize(
    "host", ["127.0.0.1", "8.8.8.8", "%", "172.23.97.11';DROP USER x;--"]
)
def test_invalid_principal_host_rejected(host: str) -> None:
    with pytest.raises(ValueError):
        grant_change("work", host, grants())


def test_day_preparation_is_insert_only_in_benchmark() -> None:
    sql = inventory_insert(current_day().isoformat())
    assert "INSERT INTO campus_meals_bench.daily_inventory" in sql
    assert all(
        word not in sql
        for word in ("UPDATE", "DELETE", "DROP", "REPLACE", "campus_meals.")
    )
    with pytest.raises(ValueError):
        inventory_insert((current_day() - timedelta(days=1)).isoformat())
