"""Synchronous synthetic buyer and staff for the isolated Docker rehearsal."""

import json
import os
import secrets
import sys
import time
import traceback
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

GATES = ("front1", "front2")
SESSION = Path("/tmp/drill.json")
Auth = dict[str, str]
Data = dict[str, Any]


def send(
    front: str,
    path: str,
    headers: Auth,
    data: Data | None = None,
    code: int = 200,
) -> tuple[Data, str, str]:
    assert front in GATES and path.startswith("/") and "//" not in path
    url = f"http://{front}/api{path}"
    req = Request(
        url,
        data=None if data is None else json.dumps(data).encode(),
        headers={"Content-Type": "application/json", **headers},
    )
    with build_opener(ProxyHandler({})).open(req, timeout=4) as response:
        assert response.status == code and response.url == url
        node = response.headers["X-App-Node"]
        assert node in {"app-03", "edge-app-01", "edge-app-02"}
        cookie = response.headers.get("Set-Cookie", "").split(";")[0]
        return json.load(response), cookie, node


def login(username: str) -> Auth:
    user, cookie, _ = send(
        GATES[0],
        "/session",
        {},
        {"username": username, "password": os.environ[username.upper()]},
    )
    assert cookie and user["csrf_token"]
    return {"Cookie": cookie, "X-CSRF-Token": user["csrf_token"]}


def order(headers: Auth, inventory: int, collect: Auth | None = None) -> int:
    body = {"inventory_id": inventory, "quantity": 1}
    auth = {**headers, "Idempotency-Key": secrets.token_hex(18)}
    first = send(GATES[0], "/orders", auth, body, 201)[0]["order"]
    assert first["status"] == "PLACED"
    assert send(GATES[1], "/orders", auth, body)[0]["order"] == first
    idx = int(first["id"])
    path = f"/orders/{idx}"
    if collect is None:
        assert (
            send(GATES[1], path + "/cancel", headers, {})[0]["order"]["status"]
            == "CANCELLED"
        )
        assert send(GATES[0], path, headers)[0]["order"]["status"] == "CANCELLED"
    else:
        for step in ("PREPARING", "READY", "PICKED_UP"):
            assert (
                send(GATES[1], "/staff" + path + "/status", collect, {"status": step})[
                    0
                ]["order"]["status"]
                == step
            )
            assert send(GATES[0], path, headers)[0]["order"]["status"] == step
    return idx


def seed_day() -> Data:
    student = login("student")
    staff = login("staff")
    rows = send(GATES[1], "/inventory", student)[0]["inventory"]
    assert len(rows) == 66
    picks: dict[str, int] = {}
    for row in rows:
        if row["is_available"] and row["remaining"] == 30 and row["price_won"] > 0:
            picks.setdefault(row["restaurant_name"], row["id"])
    assert len(picks) == 5
    accepted = []
    for item in picks.values():
        accepted.extend([order(student, item), order(student, item, staff)])
    with SESSION.open("x") as stream:
        json.dump(
            {"user": student, "probe": accepted[1], "item": next(iter(picks.values()))},
            stream,
        )
    return {
        "corners": list(picks),
        "accepted": accepted,
        "collected": 5,
        "cancelled": 5,
        "replays": 10,
    }


def ready_routes() -> Data:
    """Observe both Nginx upstream sets before reopening the order path."""
    windows: list[Data] = []
    start = time.monotonic()
    while time.monotonic() - start < 20:
        window: Data = {}
        for gate in GATES:
            counts: Counter[str] = Counter()
            url = f"http://{gate}/__drill_ready"
            for _ in range(12):
                try:
                    with build_opener(ProxyHandler({})).open(
                        url, timeout=2
                    ) as response:
                        assert response.status == 200 and response.url == url
                        node = response.headers["X-App-Node"]
                        assert node in {"app-03", "edge-app-01", "edge-app-02"}
                        counts[node] += 1
                except (OSError, HTTPError):
                    counts["unready"] += 1
            window[gate] = dict(counts)
        windows.append(window)
        if len(windows) >= 2 and all(
            "unready" not in hits and len(hits) == 3
            for part in windows[-2:]
            for hits in part.values()
        ):
            return {"windows": windows}
        time.sleep(1.1)
    raise TimeoutError("Nginx did not see all apps")


def run(kind: str) -> Data:
    assert (
        __debug__
        and os.environ["DB_NAME"] == "campus_meals_bench"
        and os.environ["DB_HOST"] == "db"
    )
    os.umask(0o077)
    if kind == "ready":
        return ready_routes()
    if kind == "seed":
        return seed_day()
    state = json.loads(SESSION.read_bytes())

    def check(front: str) -> str:
        data, _, node = send(front, "/orders/" + str(state["probe"]), state["user"])
        assert (
            data["order"]["id"] == state["probe"]
            and data["order"]["status"] == "PICKED_UP"
        )
        return node

    if kind == "sample":
        return {
            front: dict(Counter(check(front) for _ in range(60))) for front in GATES
        }
    if kind == "watch":
        counts: Counter[str] = Counter()
        start = time.monotonic()
        for idx in range(1200):
            front = GATES[idx % 2]
            check(front)
            counts[front] += 1
            if idx == 1:
                Path("/tmp/drill-started").touch(exist_ok=False)
            if Path("/tmp/drill-stop").exists():
                return dict(counts)
            assert time.monotonic() - start < 55
            time.sleep(0.05)
        raise RuntimeError("Drain watch did not finish")
    assert kind in ("after", "recover")
    for front in GATES:
        check(front)
    count = 2 if kind == "after" else 10
    return {
        "accepted": [order(state["user"], state["item"]) for _ in range(count)],
        "cancelled": count,
        "replays": count,
    }


if __name__ == "__main__":
    try:
        result = run(sys.argv[1])
    except Exception as exc:
        # Never propagate the body, request headers, user input or a traceback.
        result = {
            "failure": type(exc).__name__,
            "http": exc.code if isinstance(exc, HTTPError) else 0,
            "lines": [
                frame.lineno
                for frame in traceback.extract_tb(exc.__traceback__)
                if frame.filename == "<stdin>"
            ],
        }
    print(json.dumps(result))
