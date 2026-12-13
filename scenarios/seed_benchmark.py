"""Create the S2 fixture once in a dedicated benchmark database."""

import argparse
import hmac
import os
from datetime import timedelta
from pathlib import Path

from werkzeug.security import generate_password_hash

from app.db import now_kst, transaction
from app.seed import seed

TABLES = frozenset(
    {
        "users",
        "sessions",
        "restaurants",
        "menus",
        "daily_inventory",
        "orders",
        "idempotency_requests",
        "order_events",
    }
)


def verify_empty_target(*, existing_schema: bool) -> None:
    """Inspect the actual connection before seed() can insert any demo rows."""
    with transaction() as cur:
        cur.execute("SELECT DATABASE() AS db")
        row = cur.fetchone()
        if not row or row["db"] != "campus_meals_bench":
            raise ValueError("The connected database is not the benchmark schema.")
        cur.execute(
            "SELECT TABLE_NAME AS name FROM information_schema.tables WHERE table_schema=DATABASE()"
        )
        tables = {row["name"] for row in cur.fetchall()}
        if (tables and tables != TABLES) or (existing_schema and tables != TABLES):
            raise ValueError("The benchmark schema is incomplete or unexpected.")
        for table in sorted(tables):
            cur.execute(f"SELECT EXISTS(SELECT 1 FROM `{table}` LIMIT 1) AS present")
            existing = cur.fetchone()
            if not existing or existing["present"]:
                raise ValueError(
                    "Preserve the populated benchmark; use the reviewed snapshot reset."
                )


def prepare(password: str, *, existing_schema: bool = False) -> None:
    if os.getenv("DB_NAME") != "campus_meals_bench" or not password:
        raise ValueError(
            "Select the dedicated campus_meals_bench database and a synthetic password."
        )
    verify_empty_target(existing_schema=existing_schema)
    day = now_kst().date()

    def demo(role: str) -> str:
        return (
            os.environ.get(f"DEMO_{role.upper()}_PASSWORD")
            or hmac.digest(
                password.encode(), ("bench-" + role).encode(), "sha256"
            ).hex()
        )

    seed(day, demo("student"), demo("staff"), initialize_schema=not existing_schema)
    with transaction() as cur:
        cur.execute("SELECT DATABASE() AS db, (SELECT COUNT(*) FROM orders) AS orders")
        state = cur.fetchone()
        if not state or state["db"] != "campus_meals_bench" or state["orders"] != 0:
            raise ValueError("This fixture requires an empty benchmark order ledger.")
        hashed = generate_password_hash(password)
        cur.executemany(
            "INSERT INTO users(username,password_hash,role) VALUES (%s,%s,'STUDENT')",
            [(f"load-{i:04}", hashed) for i in range(1000)],
        )
        cur.execute(
            "SELECT MIN(id) AS menu FROM menus WHERE is_available=1 AND price_won>0 GROUP BY restaurant_id ORDER BY restaurant_id"
        )
        menus = [r["menu"] for r in cur.fetchall()]
        if len(menus) != 5:
            raise ValueError("Seed the selected five corners first.")
        cur.execute(
            "UPDATE daily_inventory SET remaining=100000,supply=100000 WHERE service_date=%s AND menu_id IN %s",
            (day, menus),
        )
        for i, menu in enumerate(menus):
            cur.execute(
                """INSERT INTO daily_inventory(menu_id,service_date,supply,remaining,opens_at,closes_at)
                         VALUES (%s,%s,20000,0,'00:00:00','24:00:00')""",
                (menu, day - timedelta(days=i + 1)),
            )
            inv = cur.lastrowid
            cur.execute(
                """INSERT INTO orders(user_id,inventory_id,quantity,unit_price_won,status,created_at)
                SELECT u.id,%s,1,m.price_won,'PICKED_UP',TIMESTAMPADD(SECOND,seq-1,%s)
                FROM seq_1_to_20000 JOIN users u ON u.username=CONCAT('load-',LPAD(MOD(seq-1,1000),4,'0'))
                JOIN menus m ON m.id=%s ORDER BY seq""",
                (inv, day - timedelta(days=i + 1), menu),
            )
        cur.execute("""INSERT INTO idempotency_requests(user_id,request_key,inventory_id,quantity,order_id)
                    SELECT user_id,CONCAT('history-',id),inventory_id,quantity,id FROM orders""")
        for i, status in enumerate(("PLACED", "PREPARING", "READY", "PICKED_UP")):
            cur.execute(
                """INSERT INTO order_events(order_id,status,created_at)
                        SELECT id,%s,TIMESTAMPADD(SECOND,%s,created_at) FROM orders""",
                (status, i),
            )
        cur.execute("SELECT COUNT(*) AS n FROM orders")
        result = cur.fetchone()
        if not result or result["n"] != 100000:
            raise ValueError("Incomplete benchmark history")
    print("Synthetic students=1000 historical orders=100000 selected corners=5")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--password-file", type=Path, required=True)
    cli.add_argument("--existing-schema", action="store_true")
    args = cli.parse_args()
    prepare(
        args.password_file.read_text().strip(), existing_schema=args.existing_schema
    )
