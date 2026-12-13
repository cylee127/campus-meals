"""Checks on the private probe only. Sessions and idempotency keys stay in the probe."""

from __future__ import annotations

import itertools
import json
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING or __package__:
    from reproduction.local_stack.guest import Client, gates, pair
else:
    from live_guest import Client, gates, pair

Record = dict[str, Any]


def decisions() -> Record:
    """Enumerate the existing promotion predicate, without issuing a DB role change."""
    table = []
    for case in itertools.product((False, True), repeat=5):
        allowed = gates(*case)
        assert allowed == (case == (True, False, True, True, True))
        table.append(dict(inputs=[int(x) for x in case], allowed=allowed))
    return dict(
        table=table, allowed=sum(r["allowed"] for r in table), real_promotion=False
    )


def check_edges() -> Record:
    student, staff = Client(restore=True), Client("staff", restore=True)
    for edge in student.edges:
        assert student.request("/readyz", edge=edge)["status"] == "ready"
        for _ in range(5):
            assert len(student.request("/api/menus", edge=edge)["menus"]) == 5
        assert student.request("/api/orders", edge=edge)["orders"]
        assert isinstance(staff.request("/api/staff/orders", edge=edge)["orders"], list)
    assert student.nodes == {"app1", "app2"}
    return dict(both_apps=True, both_edges=True, sessions=True)


def isolated() -> Record:
    before = pair()
    who = Client(restore=True)
    start = time.monotonic_ns()
    try:
        who.order(6, 201, 5)
    except RuntimeError as exc:
        if exc.args != ("no edge",) or who.failures != 2:
            raise
    else:
        raise AssertionError("unreachable paths unexpectedly accepted an order")
    elapsed = time.monotonic_ns() - start
    assert 0 < elapsed < 18_000_000_000
    assert before == pair()
    return dict(
        failed_connections=2, accepted=False, ledger_unchanged=True, failed_ns=elapsed
    )


def series(index: int, mode: str) -> Record:
    assert (mode, index) in [
        ("edge", 2),
        ("edge", 3),
        ("edge", 4),
        ("pair", 5),
        ("return", 6),
    ]
    student, staff = Client(restore=True), Client("staff", restore=True)
    if mode == "return":
        student.edges = ["edge1"]
        staff.edges = ["edge1"]
    inventory = min(index + 1, 5)
    codes: list[int] = []
    elapsed: list[int] = []
    observed: list[int] = []
    start = time.monotonic_ns()

    def mark(code: int) -> None:
        elapsed.append(time.monotonic_ns() - start)
        observed.append(time.time_ns())
        codes.append(code)

    number = student.order(index, 201, inventory)
    assert number == index + 1
    mark(201)
    first_failures = student.failures
    assert student.order(index, 200, inventory) == number
    mark(200)
    assert len(student.request("/api/menus")["menus"]) == 5
    mark(200)
    assert any(r["id"] == number for r in staff.request("/api/staff/orders")["orders"])
    mark(200)
    for _ in range(6):
        assert student.request(f"/api/orders/{number}")["order"]["id"] == number
        mark(200)
    assert len(codes) == 10
    if mode == "pair":
        assert student.nodes | staff.nodes == {"app2"}
    assert student.failures + staff.failures == (0 if mode == "return" else 10)
    return dict(
        result=codes,
        ended_ns=elapsed,
        observed_unix_ns=observed,
        order=number,
        first_failed_connections=first_failures,
        total_failed_connections=student.failures + staff.failures,
        staff_read=True,
        sessions=True,
        apps=sorted(student.nodes | staff.nodes),
        path="edge1" if mode == "return" else "edge2",
    )


def run() -> Record:
    if (
        not __debug__
        or not Path("/.dockerenv").is_file()
        or not Path("/check/promotion.py").is_file()
    ):
        raise ValueError("isolated probe required")
    cmd = sys.argv[1]
    if cmd == "normal":
        return check_edges()
    if cmd == "closed":
        return isolated()
    return series(int(sys.argv[2]), cmd)


if __name__ == "__main__":
    try:
        print(json.dumps(run(), sort_keys=True))
    except Exception as fault:
        import traceback

        print(
            "AVAILABILITY_FAILURE",
            type(fault).__name__,
            [a.lineno for a in traceback.extract_tb(fault.__traceback__)[-5:]],
        )
        sys.exit(1)
