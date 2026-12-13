"""Cancel only this run's orders across TLS entry points and verify stock restoration."""

from uuid import uuid4

from verify_orders import Client


def run(port: int, peer: int) -> None:
    student = Client(port)
    student.login("student")
    inventory = student.request("GET", "/api/inventory", 200)["inventory"]
    item = next(
        row
        for row in reversed(inventory)
        if row["is_available"] and row["remaining"] >= 2
    )
    order = student.request(
        "POST",
        "/api/orders",
        201,
        {
            "inventory_id": item["id"],
            "quantity": 2,
            "request_key": "p5-cancel-" + uuid4().hex,
        },
    )["order"]
    assert order["status"] == "PLACED"
    cancel = f"/api/orders/{order['id']}/cancel"

    def remaining() -> int:
        rows = student.request("GET", "/api/inventory", 200)["inventory"]
        return int(next(row["remaining"] for row in rows if row["id"] == item["id"]))

    student.port = peer
    try:
        assert remaining() == item["remaining"] - 2
    finally:
        assert (
            student.request("POST", cancel, 200, {})["order"]["status"] == "CANCELLED"
        )
    assert remaining() == item["remaining"]
    student.port = port
    assert student.request("POST", cancel, 200, {})["order"]["status"] == "CANCELLED"
    assert remaining() == item["remaining"]
    student.request("DELETE", "/api/session", 200)
    print(
        f"TLS {port}->{peer} order={order['id']} stock={item['remaining']}->{item['remaining'] - 2}->{item['remaining']} repeat_delta=0"
    )


if __name__ == "__main__":
    run(443, 8443)
    run(8443, 443)
