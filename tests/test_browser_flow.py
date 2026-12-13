"""Follow the actual HTML links and forms from student sign-in to pickup."""

from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser

from conftest import Accounts
from flask import Flask
from flask.testing import FlaskClient
from werkzeug.test import TestResponse

from app.db import transaction
from app.routes import invalidate_catalog


@dataclass
class Form:
    action: str
    values: dict[str, str] = field(default_factory=dict)


class Page(HTMLParser):
    def __init__(self, response: TestResponse) -> None:
        super().__init__()
        assert response.status_code == 200
        assert response.mimetype == "text/html"
        self.forms: dict[str, list[Form]] = {}
        self.links: list[str] = []
        self._form: Form | None = None
        self._select: str | None = None
        self.feed(response.get_data(as_text=True))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "a" and (href := attributes.get("href")):
            self.links.append(href)
        elif tag == "form":
            assert attributes.get("method", "").lower() == "post"
            self._form = Form(str(attributes["action"]))
            self.forms.setdefault(self._form.action, []).append(self._form)
        elif self._form is not None:
            name = attributes.get("name")
            if tag == "input" and name:
                self._form.values[name] = attributes.get("value") or ""
            elif tag == "select" and name:
                self._select = name
            elif tag == "option" and self._select:
                if self._select not in self._form.values or "selected" in attributes:
                    self._form.values[self._select] = attributes.get("value") or ""

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None
        elif tag == "select":
            self._select = None


def browser_login(client: FlaskClient, name: str, password: str) -> TestResponse:
    form = Page(client.get("/login")).forms["/login"][0]
    assert form.values["login_token"]
    return client.post(
        form.action,
        data=form.values | {"username": name, "password": password},
        follow_redirects=True,
    )


def test_student_orders_and_staff_completes_pickup_using_html_forms(
    app: Flask,
    accounts: Accounts,
    inventory: Callable[[int], int],
) -> None:
    inventory_id = inventory(1)
    with app.app_context(), transaction() as cur:
        cur.execute(
            "SELECT m.restaurant_id FROM daily_inventory i JOIN menus m ON m.id=i.menu_id "
            "WHERE i.id=%s",
            (inventory_id,),
        )
        restaurant_id = cur.fetchone()["restaurant_id"]
        # The fixture inserted the menu directly, outside the catalog editing route.
        invalidate_catalog()

    student, staff = app.test_client(), app.test_client()
    assert student.get("/orders").location == "/login"
    assert "/login" in Page(student.get("/")).links
    menu = Page(browser_login(student, accounts.users[-1][1], accounts.password))
    place_link = f"/?restaurant={restaurant_id}"
    assert place_link in menu.links
    counter = Page(student.get(place_link))
    purchase = next(
        form
        for form in counter.forms["/orders"]
        if form.values["inventory_id"] == str(inventory_id)
    )
    assert purchase.values["csrf_token"] and purchase.values["request_key"]
    assert purchase.values["quantity"] == "1"
    receipt = student.post(purchase.action, data=purchase.values, follow_redirects=True)
    assert receipt.request.path == "/orders"
    with app.app_context(), transaction() as cur:
        cur.execute(
            """SELECT o.id, r.name AS corner, m.name AS meal FROM orders o
               JOIN daily_inventory i ON i.id=o.inventory_id JOIN menus m ON m.id=i.menu_id
               JOIN restaurants r ON r.id=m.restaurant_id WHERE o.inventory_id=%s""",
            (inventory_id,),
        )
        order = cur.fetchone()
        order_id = order["id"]
        assert order["corner"] in app.config["ACTIVE_CORNERS"]
    assert f"/orders/{order_id}/cancel" in Page(receipt).forms

    queue = browser_login(staff, accounts.staff[1], accounts.password)
    assert queue.request.path == "/staff"
    action = f"/staff/orders/{order_id}/status"
    for next_state in ("PREPARING", "READY", "PICKED_UP"):
        form = Page(queue).forms[action][0]
        assert form.values["status"] == next_state and form.values["csrf_token"]
        queue = staff.post(form.action, data=form.values, follow_redirects=True)
    assert action not in Page(queue).forms
    final = student.get("/orders")
    assert f"주문 #{order_id} " in final.get_data(as_text=True)
    assert "수령 완료" in final.get_data(as_text=True)
    assert f"/orders/{order_id}/cancel" not in Page(final).forms
    with transaction() as cur:
        cur.execute(
            "SELECT status FROM order_events WHERE order_id=%s ORDER BY status",
            (order_id,),
        )
        history = [row["status"] for row in cur.fetchall()]
        assert history == ["PLACED", "PREPARING", "READY", "PICKED_UP"]
    print(f"HTML pickup | {order['corner']} / {order['meal']} | {' -> '.join(history)}")

    logout = Page(final).forms["/logout"][0]
    anonymous = student.post(logout.action, data=logout.values, follow_redirects=True)
    assert "/login" in Page(anonymous).links
    assert student.get("/orders").location == "/login"
