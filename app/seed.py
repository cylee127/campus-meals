"""Initialize the local demo using the Jukjeon food court's published menu snapshot."""

import os
from datetime import date

from werkzeug.security import check_password_hash, generate_password_hash

from .catalog import CATALOG as CATALOG
from .catalog import SNAPSHOT_DATE, SOURCE_URL, active_corners, read_catalog
from .db import init_schema, now_kst, transaction

DEMO_SUPPLY = 30


def seed(
    day: date,
    student_password: str,
    staff_password: str,
    *,
    initialize_schema: bool = True,
) -> None:
    """Add missing demo data without changing orders, stock, staff edits or logins."""
    if not student_password or not staff_password:
        raise ValueError("시연용 학생·직원 비밀번호가 필요합니다.")
    selected = active_corners()
    menus = [menu for menu in read_catalog() if menu.corner in selected]
    if initialize_schema:
        init_schema()
    with transaction() as cur:
        for username, role, password in (
            ("student", "STUDENT", student_password),
            ("staff", "STAFF", staff_password),
        ):
            cur.execute(
                """INSERT INTO users (username, role, password_hash) VALUES (%s,%s,%s)
                   ON DUPLICATE KEY UPDATE id=users.id""",
                (username, role, generate_password_hash(password)),
            )
            cur.execute(
                "SELECT role,password_hash FROM users WHERE username=%s", (username,)
            )
            account = cur.fetchone()
            if (
                not account
                or account["role"] != role
                or not check_password_hash(account["password_hash"], password)
            ):
                raise ValueError(
                    f"기존 {username} 계정의 역할 또는 비밀번호를 확인하세요."
                )

        cur.executemany(
            """INSERT INTO restaurants (name) VALUES (%s)
               ON DUPLICATE KEY UPDATE id=restaurants.id""",
            [(name,) for name in selected],
        )
        cur.execute("SELECT name,id FROM restaurants")
        corner_ids = {row["name"]: row["id"] for row in cur.fetchall()}
        cur.executemany(
            """INSERT INTO menus (restaurant_id,name,source_price_won,price_won,is_available)
               VALUES (%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE id=menus.id""",
            [
                (
                    corner_ids[m.corner],
                    m.name,
                    m.price_won,
                    m.price_won,
                    m.price_won > 0,
                )
                for m in menus
            ],
        )
        cur.execute("SELECT restaurant_id,name,id FROM menus")
        menu_ids = {
            (row["restaurant_id"], row["name"]): row["id"] for row in cur.fetchall()
        }
        inventory: list[tuple[int, date, int, int]] = []
        for menu in menus:
            supply = DEMO_SUPPLY
            if menu.price_won == 0 or (day == SNAPSHOT_DATE and menu.source_sold_out):
                supply = 0
            menu_id = menu_ids[corner_ids[menu.corner], menu.name]
            inventory.append((menu_id, day, supply, supply))
        cur.executemany(
            """INSERT INTO daily_inventory (menu_id,service_date,supply,remaining,opens_at,closes_at)
               VALUES (%s,%s,%s,%s,'00:00:00','24:00:00')
               ON DUPLICATE KEY UPDATE id=daily_inventory.id""",
            inventory,
        )


def main() -> None:
    student_password = os.environ.get("DEMO_STUDENT_PASSWORD", "")
    staff_password = os.environ.get("DEMO_STAFF_PASSWORD", "")
    if not student_password or not staff_password:
        raise SystemExit("DEMO_STUDENT_PASSWORD와 DEMO_STAFF_PASSWORD를 설정하세요.")
    day = now_kst().date()
    seed(day, student_password, staff_password)
    print(
        f"{day} KST 로컬 시연 재고 준비 완료. 운영 식당 {', '.join(active_corners())}"
    )
    print("학생 계정 student, 직원 계정 staff.")
    print(f"식단 출처 {SOURCE_URL} (확인 {SNAPSHOT_DATE})")


if __name__ == "__main__":
    main()
