from collections import Counter
from datetime import timedelta
from uuid import uuid4

import pytest
from flask import Flask
from test_order_api import sign_in, submit

from app import create_app
from app.db import transaction
from app.routes import invalidate_catalog
from app.seed import read_catalog, seed


@pytest.mark.parametrize(
    "selection",
    [
        [],
        ["51장국밥", "경성카츠", "포포 420", "광뚝"],
        ["51장국밥", "경성카츠", "포포 420", "광뚝", "비비고고", "가오슝"],
        ["51장국밥", "경성카츠", "포포 420", "광뚝", "광뚝"],
        ["51장국밥", "경성카츠", "미등록 식당", "광뚝", "비비고고"],
    ],
)
def test_selection_must_be_five_distinct_published_corners(selection):
    with pytest.raises(ValueError):
        create_app({"ACTIVE_CORNERS": selection})


def test_selected_catalog_matches_snapshot_in_student_and_staff_menus(app, accounts):
    corners = set(app.config["ACTIVE_CORNERS"])
    expected = Counter(menu.corner for menu in read_catalog() if menu.corner in corners)
    public = app.test_client()
    menu_rows = public.get("/api/menus").get_json()["menus"]
    assert Counter(row["restaurant_name"] for row in menu_rows) == expected
    staff, _ = sign_in(app, accounts.staff[1], accounts.password)
    for page in (public.get("/"), staff.get("/staff/menus")):
        assert page.status_code == 200
        html = page.get_data(as_text=True)
        assert all(name in html for name in corners)
        assert all(
            name not in html
            for name in {menu.corner for menu in read_catalog()} - corners
        )
    print(
        "Visible menus by corner:",
        sorted(expected.items()),
        "| total:",
        sum(expected.values()),
    )


def test_rotation_hides_direct_writes_but_completes_accepted_orders(
    app: Flask, accounts, inventory, seed_credentials
):
    day = app.config["NOW"]().date()
    stock_id = inventory(4)
    original, csrf = sign_in(app, accounts.users[0][1], accounts.password)
    key = uuid4().hex
    first = submit(original, csrf, stock_id, key)
    second = submit(original, csrf, stock_id, uuid4().hex)
    assert first.status_code == second.status_code == 201
    pickup = first.get_json()["order"]
    cancel = second.get_json()["order"]
    old_corner = pickup["restaurant_name"]
    with transaction() as cur:
        cur.execute("SELECT menu_id FROM daily_inventory WHERE id=%s", (stock_id,))
        menu_id = cur.fetchone()["menu_id"]
    old_selection = app.config["ACTIVE_CORNERS"]
    new_corner = next(
        menu.corner for menu in read_catalog() if menu.corner not in old_selection
    )
    rotated = create_app(
        {
            "TESTING": True,
            "NOW": app.config["NOW"],
            "ACTIVE_CORNERS": [
                new_corner if name == old_corner else name for name in old_selection
            ],
        }
    )
    with rotated.app_context():
        seed(day, *seed_credentials)
        invalidate_catalog()
    # Keep both configurations pointed at the same DB and Redis while priming the old cache.
    with app.app_context():
        invalidate_catalog()
    assert old_corner in {
        r["restaurant_name"] for r in original.get("/api/menus").get_json()["menus"]
    }
    student, csrf = sign_in(rotated, accounts.users[0][1], accounts.password)
    staff, staff_csrf = sign_in(rotated, accounts.staff[1], accounts.password)
    rows = student.get("/api/menus").get_json()["menus"]
    assert {r["restaurant_name"] for r in rows} == set(rotated.config["ACTIVE_CORNERS"])
    inventory_rows = student.get("/api/inventory").get_json()["inventory"]
    assert stock_id not in {r["id"] for r in inventory_rows}
    assert new_corner in {r["restaurant_name"] for r in inventory_rows}
    assert old_corner not in staff.get("/staff/menus").get_data(as_text=True)
    assert submit(student, csrf, stock_id, uuid4().hex).status_code == 404
    url = f"/api/staff/menus/{menu_id}"
    assert (
        staff.put(
            f"{url}/inventory",
            json={"service_date": (day + timedelta(days=1)).isoformat(), "supply": 7},
            headers={"X-CSRF-Token": staff_csrf},
        ).status_code
        == 404
    )
    assert (
        staff.patch(
            url,
            json={"description": "", "price_won": 1, "is_available": False},
            headers={"X-CSRF-Token": staff_csrf},
        ).status_code
        == 404
    )
    replay = submit(student, csrf, stock_id, key)
    assert replay.status_code == 200 and replay.get_json()["order"] == pickup
    assert student.get(f"/api/orders/{pickup['id']}").get_json()["order"] == pickup
    for status in ("PREPARING", "READY", "PICKED_UP"):
        updated = staff.post(
            f"/api/staff/orders/{pickup['id']}/status",
            json={"status": status},
            headers={"X-CSRF-Token": staff_csrf},
        )
        assert (
            updated.status_code == 200
            and updated.get_json()["order"]["status"] == status
        )
    cancelled = student.post(
        f"/api/orders/{cancel['id']}/cancel", headers={"X-CSRF-Token": csrf}
    )
    assert (
        cancelled.status_code == 200
        and cancelled.get_json()["order"]["status"] == "CANCELLED"
    )
    with transaction() as cur:
        cur.execute(
            "SELECT supply,remaining FROM daily_inventory WHERE id=%s", (stock_id,)
        )
        assert cur.fetchone() == {"supply": 4, "remaining": 3}
        cur.execute(
            "SELECT status FROM order_events WHERE order_id=%s ORDER BY status",
            (pickup["id"],),
        )
        assert [r["status"] for r in cur.fetchall()] == [
            "PLACED",
            "PREPARING",
            "READY",
            "PICKED_UP",
        ]
