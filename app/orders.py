import re
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any, TypeVar

from pymysql.cursors import DictCursor
from pymysql.err import OperationalError

from . import order_timing
from .catalog import active_corners, read_catalog
from .db import KST, OrderConnection, now_kst, transaction

Row = dict[str, Any]
T = TypeVar("T")


class DomainError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


MENU_QUERY = """
    SELECT m.id, m.restaurant_id, r.name AS restaurant_name, m.name,
           m.description, m.source_price_won, m.price_won, m.is_available
    FROM menus m JOIN restaurants r ON r.id = m.restaurant_id
"""
INVENTORY_QUERY = """
    SELECT i.id, i.menu_id, m.name AS menu_name, m.restaurant_id,
           r.name AS restaurant_name, m.price_won, m.is_available,
           CAST(i.service_date AS CHAR) AS service_date, i.supply, i.remaining,
           CAST(i.opens_at AS CHAR) AS opens_at, CAST(i.closes_at AS CHAR) AS closes_at
    FROM daily_inventory i JOIN menus m ON m.id = i.menu_id
    JOIN restaurants r ON r.id = m.restaurant_id
"""
ORDER_QUERY = """
    SELECT o.id, o.user_id, o.inventory_id, o.quantity, o.unit_price_won, o.status,
           o.created_at, m.name AS menu_name, r.name AS restaurant_name,
           CAST(i.service_date AS CHAR) AS service_date
    FROM orders o JOIN daily_inventory i ON i.id = o.inventory_id
    JOIN menus m ON m.id = i.menu_id JOIN restaurants r ON r.id = m.restaurant_id
"""
NEXT_STATUS = {"PLACED": "PREPARING", "PREPARING": "READY", "READY": "PICKED_UP"}


def _write(
    action: Callable[[DictCursor], T], *, order_db: OrderConnection | None = None
) -> T:
    for attempt in range(3):
        try:
            with transaction(order_db=order_db if attempt == 0 else None) as cur:
                return action(cur)
        except OperationalError as exc:
            if exc.args[0] not in (1205, 1213):
                raise
            if attempt == 2:
                raise DomainError(
                    "다른 요청을 처리 중입니다. 다시 시도해 주세요.", 503
                ) from exc
    raise AssertionError("unreachable")


def _row(cur: DictCursor, missing: str) -> Row:
    row = cur.fetchone()
    if row is None:
        raise DomainError(missing, 404)
    return dict(row)


def _order_times(order: Row) -> Row:
    created: datetime = order["created_at"]
    utc = created.replace(tzinfo=UTC)
    order["created_at"] = utc.isoformat()
    order["created_at_kst"] = utc.astimezone(KST).isoformat()
    return order


def _order(cur: DictCursor, order_id: int) -> Row:
    order_timing.execute(
        cur, "order_read", ORDER_QUERY + " WHERE o.id = %s", (order_id,)
    )
    return _order_times(_row(cur, "주문을 찾을 수 없습니다."))


def list_menus() -> list[Row]:
    with transaction() as cur:
        cur.execute(
            MENU_QUERY + " WHERE r.name IN %s ORDER BY r.id, m.id", (active_corners(),)
        )
        rows = [dict(row) for row in cur.fetchall()]
    source_sold_out = {(m.corner, m.name) for m in read_catalog() if m.source_sold_out}
    for row in rows:
        row["source_sold_out"] = (
            row["restaurant_name"],
            row["name"],
        ) in source_sold_out
    return rows


def list_inventory(service_date: date) -> list[Row]:
    with transaction() as cur:
        cur.execute(
            INVENTORY_QUERY
            + " WHERE i.service_date = %s AND r.name IN %s ORDER BY r.id, m.id",
            (service_date, active_corners()),
        )
        return [dict(row) for row in cur.fetchall()]


def list_orders(user_id: int, role: str) -> list[Row]:
    with transaction() as cur:
        if role == "STAFF":
            cur.execute(ORDER_QUERY + " ORDER BY o.id DESC")
        elif role == "STUDENT":
            cur.execute(
                ORDER_QUERY + " WHERE o.user_id = %s ORDER BY o.id DESC", (user_id,)
            )
        else:
            raise DomainError("권한이 없습니다.", 403)
        return [_order_times(dict(row)) for row in cur.fetchall()]


def get_order(order_id: int, user_id: int, role: str) -> Row:
    with transaction() as cur:
        order = _order(cur, order_id)
        if role != "STAFF" and (role != "STUDENT" or order["user_id"] != user_id):
            raise DomainError("주문을 찾을 수 없습니다.", 404)
        return order


def _elapsed(daytime: datetime) -> timedelta:
    return daytime - daytime.replace(hour=0, minute=0, second=0, microsecond=0)


def _lock_active_menu(cur: DictCursor, menu_id: int) -> Row:
    order_timing.execute(
        cur,
        "menu_lock",
        """SELECT price_won, is_available FROM menus
           WHERE id = %s AND restaurant_id IN
             (SELECT id FROM restaurants WHERE name IN %s)
           FOR UPDATE""",
        (menu_id, active_corners()),
    )
    return _row(cur, "운영 중인 식당에서 메뉴를 찾을 수 없습니다.")


def place_order(
    user_id: int,
    inventory_id: int,
    quantity: int,
    key: str,
    *,
    order_db: OrderConnection | None = None,
) -> tuple[Row, bool]:
    if type(quantity) is not int or not 1 <= quantity <= 3:
        raise DomainError("수량은 1~3개의 정수여야 합니다.")
    if type(inventory_id) is not int or not 0 < inventory_id <= 2**64 - 1:
        raise DomainError("올바른 영업일 재고를 선택해 주세요.")
    if not isinstance(key, str) or not re.fullmatch(r"[!-~]{1,128}", key):
        raise DomainError("유효한 주문 요청 키가 필요합니다.")

    def create(cur: DictCursor) -> tuple[Row, bool]:
        # An existing key blocks this insert until its first transaction commits or rolls back.
        order_timing.execute(
            cur,
            "key_reserve",
            """INSERT INTO idempotency_requests (user_id, request_key, inventory_id, quantity)
               VALUES (%s, %s, %s, %s) ON DUPLICATE KEY UPDATE user_id = VALUES(user_id)""",
            (user_id, key, inventory_id, quantity),
        )
        order_timing.execute(
            cur,
            "key_lock",
            """SELECT inventory_id, quantity, order_id FROM idempotency_requests
               WHERE user_id = %s AND request_key = %s FOR UPDATE""",
            (user_id, key),
        )
        request = _row(cur, "주문 요청을 찾을 수 없습니다.")
        if request["quantity"] != quantity or request["inventory_id"] != inventory_id:
            raise DomainError("이미 다른 주문에 사용된 요청 키입니다.", 409)
        if request["order_id"] is not None:
            return _order(cur, request["order_id"]), False

        order_timing.execute(
            cur,
            "menu_lookup",
            "SELECT menu_id FROM daily_inventory WHERE id = %s",
            (inventory_id,),
        )
        menu_id = _row(cur, "재고를 찾을 수 없습니다.")["menu_id"]
        menu = _lock_active_menu(cur, menu_id)
        order_timing.execute(
            cur,
            "stock_lock",
            """SELECT service_date, opens_at, closes_at FROM daily_inventory
               WHERE id = %s FOR UPDATE""",
            (inventory_id,),
        )
        stock = _row(cur, "재고를 찾을 수 없습니다.")
        now = now_kst()
        if not menu["is_available"]:
            raise DomainError("판매가 중지된 메뉴입니다.", 409)
        if stock["service_date"] != now.date() or not (
            stock["opens_at"] <= _elapsed(now) < stock["closes_at"]
        ):
            raise DomainError("주문 가능 시간이 아닙니다.", 409)
        order_timing.execute(
            cur,
            "stock_update",
            """UPDATE daily_inventory SET remaining = remaining - %s
               WHERE id = %s AND remaining >= %s""",
            (quantity, inventory_id, quantity),
        )
        if cur.rowcount != 1:
            raise DomainError("남은 재고가 부족합니다.", 409)
        timestamp = now.astimezone(UTC).replace(tzinfo=None)
        order_timing.execute(
            cur,
            "order_insert",
            """INSERT INTO orders
               (user_id, inventory_id, quantity, unit_price_won, status, created_at)
               VALUES (%s, %s, %s, %s, 'PLACED', %s)""",
            (user_id, inventory_id, quantity, menu["price_won"], timestamp),
        )
        order_id = cur.lastrowid
        assert order_id is not None
        order_timing.execute(
            cur,
            "key_link",
            "UPDATE idempotency_requests SET order_id = %s WHERE user_id = %s AND request_key = %s",
            (order_id, user_id, key),
        )
        order_timing.execute(
            cur,
            "event_insert",
            "INSERT INTO order_events (order_id, status, created_at) VALUES (%s, 'PLACED', %s)",
            (order_id, timestamp),
        )
        return _order(cur, order_id), True

    return _write(create, order_db=order_db)


def change_status(order_id: int, target: str, actor_id: int, role: str) -> Row:
    if target == "CANCELLED":
        if role != "STUDENT":
            raise DomainError("학생 본인의 주문만 취소할 수 있습니다.", 403)
    elif role != "STAFF":
        raise DomainError("직원 권한이 필요합니다.", 403)
    elif target not in NEXT_STATUS.values():
        raise DomainError("알 수 없는 주문 상태입니다.")

    def change(cur: DictCursor) -> Row:
        cur.execute(
            """SELECT user_id, status, inventory_id, quantity FROM orders
               WHERE id = %s FOR UPDATE""",
            (order_id,),
        )
        order = _row(cur, "주문을 찾을 수 없습니다.")
        if role == "STUDENT" and order["user_id"] != actor_id:
            raise DomainError("주문을 찾을 수 없습니다.", 404)
        current = order["status"]
        if current == target:
            return _order(cur, order_id)
        if target == "CANCELLED" and current == "PLACED":
            cur.execute(
                "UPDATE daily_inventory SET remaining = remaining + %s WHERE id = %s",
                (order["quantity"], order["inventory_id"]),
            )
        elif NEXT_STATUS.get(current) != target:
            raise DomainError("현재 주문 상태에서는 처리할 수 없습니다.", 409)
        cur.execute("UPDATE orders SET status = %s WHERE id = %s", (target, order_id))
        cur.execute(
            "INSERT INTO order_events (order_id, status, created_at) VALUES (%s, %s, %s)",
            (order_id, target, now_kst().astimezone(UTC).replace(tzinfo=None)),
        )
        return _order(cur, order_id)

    return _write(change)


def update_menu(
    menu_id: int, description: str, price_won: int, is_available: bool
) -> Row:
    if not isinstance(description, str) or len(description) > 500:
        raise DomainError("메뉴 설명은 최대 500자입니다.")
    if type(price_won) is not int or not 0 <= price_won <= 2**32 - 1:
        raise DomainError("가격은 원 단위 정수여야 합니다.")
    if not isinstance(is_available, bool):
        raise DomainError("판매 여부를 확인해 주세요.")

    def update(cur: DictCursor) -> Row:
        _lock_active_menu(cur, menu_id)
        cur.execute(
            "UPDATE menus SET description = %s, price_won = %s, is_available = %s WHERE id = %s",
            (description, price_won, is_available, menu_id),
        )
        cur.execute(MENU_QUERY + " WHERE m.id = %s", (menu_id,))
        return _row(cur, "메뉴를 찾을 수 없습니다.")

    return _write(update)


def set_supply(menu_id: int, service_date: date, supply: int) -> Row:
    if type(supply) is not int or not 0 <= supply <= 2**32 - 1:
        raise DomainError("공급량은 0 이상의 정수여야 합니다.")

    def update(cur: DictCursor) -> Row:
        _lock_active_menu(cur, menu_id)
        cur.execute(
            """INSERT INTO daily_inventory (menu_id, service_date, supply, remaining)
               VALUES (%s, %s, 0, 0) ON DUPLICATE KEY UPDATE menu_id = VALUES(menu_id)""",
            (menu_id, service_date),
        )
        cur.execute(
            """SELECT id, opens_at, supply, remaining FROM daily_inventory
               WHERE menu_id = %s AND service_date = %s FOR UPDATE""",
            (menu_id, service_date),
        )
        stock = _row(cur, "재고를 찾을 수 없습니다.")
        now = now_kst()
        if service_date < now.date() or (
            service_date == now.date() and _elapsed(now) >= stock["opens_at"]
        ):
            raise DomainError("영업 시작 전에만 공급량을 변경할 수 있습니다.", 409)
        if stock["remaining"] != stock["supply"]:
            raise DomainError("주문이 접수된 재고입니다.", 409)
        cur.execute(
            "UPDATE daily_inventory SET supply = %s, remaining = %s WHERE id = %s",
            (supply, supply, stock["id"]),
        )
        cur.execute(INVENTORY_QUERY + " WHERE i.id = %s", (stock["id"],))
        return _row(cur, "재고를 찾을 수 없습니다.")

    return _write(update)
