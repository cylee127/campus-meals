"""Narrow E preparation statements; no connection or execution on import."""

import ipaddress
import re
from datetime import date
from typing import Literal

from deploy.p8.conditions import PROFILES, current_day, validate_profile

DML = "SELECT, INSERT, UPDATE, DELETE"


def inventory_action(
    service_date: str, expected: list[str], actual: list[str]
) -> Literal["insert", "reuse"]:
    """Recognize a complete untouched day; partial/consumed days are not repaired."""
    inventory_insert(service_date)
    ids = []
    high_stock = 0
    for row in expected:
        match = re.fullmatch(
            r"([1-9][0-9]*)\t(0|30|100000)\t(0|30|100000)\t00:00:00\t24:00:00",
            row,
        )
        if not match or match[2] != match[3]:
            raise ValueError("Invalid expected inventory row")
        ids.append(int(match[1]))
        high_stock += match[2] == "100000"
    if not ids or ids != sorted(set(ids)) or high_stock != 5:
        raise ValueError("Exactly five representative menus are required")
    if not actual:
        return "insert"
    if actual != expected:
        raise ValueError("Existing day is partial, changed or already consumed")
    return "reuse"


def inventory_rows_query(service_date: str, *, expected: bool = False) -> str:
    """Fixed read-only rows shared by preparation and its repeat check."""
    inventory_insert(service_date)
    if expected:
        return """SELECT m.id,
          IF(s.id IS NOT NULL,100000,IF(m.is_available AND m.price_won>0,30,0)),
          IF(s.id IS NOT NULL,100000,IF(m.is_available AND m.price_won>0,30,0)),
          '00:00:00','24:00:00'
        FROM campus_meals_bench.menus m
        LEFT JOIN (SELECT MIN(id) id FROM campus_meals_bench.menus
          WHERE is_available AND price_won>0 GROUP BY restaurant_id) s ON s.id=m.id
        ORDER BY m.id;"""
    return (
        "SELECT menu_id,supply,remaining,opens_at,closes_at "
        "FROM campus_meals_bench.daily_inventory WHERE service_date='"
        + service_date
        + "' ORDER BY menu_id;"
    )


def grant_change(profile: str, host: str, grants: list[str]) -> list[str]:
    """Only an observed exact old grant may be narrowed; preserve authentication."""
    validate_profile(profile)
    address = ipaddress.IPv4Address(host)
    if not address.is_private or address.is_loopback or str(address) != host:
        raise ValueError("Use the reviewed application address")
    user = "meals_runtime" if profile == "work" else "meals_bench"
    principal = "`" + user + "`@`" + host + "`"
    database = PROFILES[profile]
    escaped = database.replace("_", r"\_")
    old = f"GRANT {DML} ON `{database}`.* TO {principal}"
    new = f"GRANT {DML} ON `{escaped}`.* TO {principal}"
    usage = f"GRANT USAGE ON *.* TO {principal}"
    if len(grants) != 2 or sum(g == old or g == new for g in grants) != 1:
        raise ValueError("Review unexpected application grants")
    pattern = re.escape(usage) + r"(?: IDENTIFIED BY PASSWORD '[^']*')?"
    if sum(re.fullmatch(pattern, g) is not None for g in grants) != 1:
        raise ValueError("Review unexpected global privileges or principal")
    if new in grants:
        return []
    return [new + ";", f"REVOKE {DML} ON `{database}`.* FROM {principal};"]


def inventory_insert(service_date: str) -> str:
    day = date.fromisoformat(service_date)
    if day.isoformat() != service_date or day != current_day():
        raise ValueError("Use the current KST business day")
    # The caller separately verifies an empty current day under its write barrier.
    # No UPDATE, replacement, reseed or business schema is accepted here.
    return f"""INSERT INTO campus_meals_bench.daily_inventory
      (menu_id,service_date,supply,remaining,opens_at,closes_at)
    SELECT m.id,'{service_date}',
      IF(s.id IS NOT NULL,100000,IF(m.is_available AND m.price_won>0,30,0)),
      IF(s.id IS NOT NULL,100000,IF(m.is_available AND m.price_won>0,30,0)),
      '00:00:00','24:00:00'
    FROM campus_meals_bench.menus m
    LEFT JOIN (SELECT MIN(id) id FROM campus_meals_bench.menus
      WHERE is_available AND price_won>0 GROUP BY restaurant_id) s ON s.id=m.id;"""
