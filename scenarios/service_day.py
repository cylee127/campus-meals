"""Plan a single KST day from a validated catalogue. No database or SSH client."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Literal

from app.catalog import active_corners, read_catalog
from deploy.p8.conditions import CORNERS, PROFILES, current_day, validate_profile

PAIRS = dict(
    zip(
        CORNERS,
        ("고기만국밥", "고구마치즈돈카츠", "비빔쌀국수", "간장 불고기", "기본카레"),
        strict=True,
    )
)
Row = tuple[int, int, int, str, str]
Snapshot = dict[str, list[Row]]


@dataclass(frozen=True)
class Item:
    menu: int
    corner: str
    name: str
    price: int
    available: bool


def check_day(day: str) -> None:
    if (
        not isinstance(day, str)
        or date.fromisoformat(day).isoformat() != day
        or current_day().isoformat() != day
    ):
        raise ValueError("KST day changed or invalid")


def expected(profile: str, items: list[Item]) -> list[Row]:
    validate_profile(profile)
    if tuple(active_corners()) != CORNERS:
        raise ValueError("Unreviewed corners")
    catalogue = {
        (i.corner, i.name): i.price_won for i in read_catalog() if i.corner in CORNERS
    }
    if (
        len(items) != 66
        or len(catalogue) != 66
        or any(
            type(i.menu) is not int
            or not 0 < i.menu < 2**64
            or type(i.available) is not bool
            or type(i.price) is not int
            or i.price < 0
            for i in items
        )
        or len({i.menu for i in items}) != len(items)
        or {(i.corner, i.name): i.price for i in items} != catalogue
    ):
        raise ValueError("Catalogue mismatch")
    if any(
        not any(
            i.corner == c and i.name == name and i.available and i.price > 0
            for i in items
        )
        for c, name in PAIRS.items()
    ):
        raise ValueError("Demo meal unavailable")
    chosen = {
        min(i.menu for i in items if i.corner == c and i.available and i.price > 0)
        for c in CORNERS
    }
    rows: list[Row] = []
    for i in sorted(items, key=lambda j: j.menu):
        n = 30 if i.available and i.price else 0
        if profile == "benchmark" and i.menu in chosen:
            n = 100000
        rows.append((i.menu, n, n, "00:00:00", "24:00:00"))
    return rows


def action(day: str, wanted: Snapshot, actual: Snapshot) -> Literal["create", "reuse"]:
    check_day(day)
    if set(wanted) != set(PROFILES) or set(actual) != set(PROFILES):
        raise ValueError("Both logical databases required")
    for profile, rows in wanted.items():
        if (
            len(rows) != 66
            or [r[0] for r in rows] != sorted({r[0] for r in rows})
            or any(
                type(k) is not int
                or k <= 0
                or n != left
                or n not in (0, 30, 100000)
                or (lo, hi) != ("00:00:00", "24:00:00")
                for k, n, left, lo, hi in rows
            )
            or sum(r[1] == 100000 for r in rows) != (5 if profile == "benchmark" else 0)
        ):
            raise ValueError("Unexpected reference day")
    if all(not rows for rows in actual.values()):
        return "create"
    if actual == wanted:
        return "reuse"
    raise ValueError("Partial, changed, or consumed day")


def _guard(condition: str, code: str) -> str:
    return f"IF {condition} THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='{code}'; END IF;"


def prepare(
    day: str, catalogues: dict[str, list[Item]], actual: Snapshot
) -> str | None:
    """Emit two insert-only statements in a transaction, or reuse both complete days."""
    wanted = {k: expected(k, v) for k, v in catalogues.items()}
    if action(day, wanted, actual) == "reuse":
        return None
    guard_day = _guard(f"DATE(UTC_TIMESTAMP()+INTERVAL 9 HOUR)<>'{day}'", "WRONG_DAY")
    sql = [
        "USE campus_meals;",
        "SET SESSION innodb_lock_wait_timeout=4;",
        "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;",
        "DELIMITER //",
        "BEGIN NOT ATOMIC",
        "DECLARE n INT; DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN ROLLBACK; RESIGNAL; END;",
        "START TRANSACTION;",
        guard_day,
        _guard(
            "@@global.read_only <> 0 OR @@session.sql_log_bin <> 1", "WRITER_REQUIRED"
        ),
    ]
    inserts = []
    for profile, db in PROFILES.items():
        target = f"{db}.daily_inventory"
        properties = []
        for item in catalogues[profile]:
            name, corner = item.name.encode().hex(), item.corner.encode().hex()
            properties.append(
                f"(m.id={item.menu} AND BINARY m.name=0x{name} AND BINARY r.name=0x{corner} AND m.price_won={item.price} AND m.is_available={int(item.available)})"
            )
        sql.extend(
            [
                f"SELECT COUNT(*) INTO n FROM {db}.menus FOR UPDATE;",
                _guard("n<>66", "MENU_COUNT"),
                f"SELECT COUNT(*) INTO n FROM {db}.menus m JOIN {db}.restaurants r ON r.id=m.restaurant_id WHERE "
                + " OR ".join(properties)
                + " FOR UPDATE;",
                _guard("n<>66", "MENU_CHANGED"),
                f"SELECT COUNT(*) INTO n FROM {target} WHERE service_date='{day}' FOR UPDATE;",
                _guard("n<>0", "DAY_NOT_EMPTY"),
            ]
        )
        values = ",".join(
            f"({k},'{day}',{n},{n},'00:00:00','24:00:00')"
            for k, n, *_ in wanted[profile]
        )
        inserts.extend(
            [
                f"INSERT INTO {target} (menu_id,service_date,supply,remaining,opens_at,closes_at) VALUES {values};",
                _guard("ROW_COUNT()<>66", "INSERT_COUNT"),
            ]
        )
    return "\n".join(
        [
            *sql,
            *inserts,
            guard_day,
            "COMMIT;",
            "END//",
            "DELIMITER ;",
            "SELECT 'CREATED_BOTH_DAYS';",
            "",
        ]
    )


def verify_delta(
    before: dict[str, int], after: dict[str, int], profile: str, *, completed: bool
) -> None:
    validate_profile(profile)
    if set(before) != {
        "orders",
        "order_events",
        "idempotency_requests",
        "sessions",
        "users",
        "daily_inventory",
        "restaurants",
        "menus",
    }:
        raise ValueError("Expected exactly eight tables")
    wanted = dict(before)
    wanted["daily_inventory"] += 66
    if profile == "work" and completed:
        for name, n in [
            ("orders", 10),
            ("idempotency_requests", 10),
            ("order_events", 30),
        ]:
            wanted[name] += n
    if after != wanted:
        raise ValueError("Unexpected table deltas")
