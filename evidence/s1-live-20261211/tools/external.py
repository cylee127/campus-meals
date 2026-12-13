"""Separate PC/VPN path test; explicitly switch 443 to 8443 after failure."""

from __future__ import annotations

import datetime as dt
import json
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import ExitStack
from typing import Any, cast

import driver as d
from sequence import EDGES, fresh, guarded_observer_pool, ledger, recover_if_needed

from scenarios.load import Scheduled, Target, login, run_schedule
from scenarios.probe import recovery


class Routed:
    request_timeout = 4.0

    def __init__(self, targets: dict[int, Target]):
        self.targets = targets
        self.backup = threading.Event()
        self.used: dict[str, int] = {}
        self.lock = threading.Lock()

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        headers: Any = None,
        *,
        deadline: Any = None,
    ) -> Any:
        port = 8443 if self.backup.is_set() else 443
        key = (headers or {}).get("Idempotency-Key")
        if key:
            with self.lock:
                assert key not in self.used, "No automatic order retry"
                self.used[key] = port
        return self.targets[port].request(
            method, path, body, headers, deadline=deadline
        )


def external() -> None:
    assert d.read(d.OUT / "w3-result.json")["status"] == "PASS"
    reset = 6 if d.improved_retry_approved() else 5 if d.extra_trial_approved() else 4
    assert (d.WORK / ("reset-" + str(reset) + "-complete.json")).exists()
    d.guard_order_budget()
    window = fresh("external")
    assert time.time() + 240 < window["window_end_epoch"]
    g, _ = d.gateway("external")
    name = "external"
    trial_id = d.bound()["base_run"] + "-external"
    inv = d.read(d.WORK / "readiness/inventory-before.private.json")
    from readiness.recovery_https import targets as reviewed_targets

    addresses = reviewed_targets(
        inv, d.read(d.ROOT / "terraform/.state/campus-meals-p3.tfstate")
    )
    assert [(role, port) for role, _, port in addresses] == [
        (EDGES[0], 443),
        (EDGES[1], 8443),
    ]
    ctx = ssl.create_default_context(cafile=str(d.ROOT / ".local/p5-tls/ca.crt"))
    targets = {
        port: Target(port, ctx, address=address) for _, address, port in addresses
    }
    ops_ip = d.inventory()["hosts"]["ops-01"]["ip"]
    source_attempted: list[str] = []
    fault_attempted = False
    failure = None
    rows: list[dict[str, Any]] = []
    mutex = threading.Lock()
    result = None
    cancel = threading.Event()
    with g.exclusive("profile"):
        try:
            for role in EDGES:
                current = d.call(role, "status", "external-before-" + role, g=g)
                assert current["vip"] == {
                    "ActiveState": "inactive",
                    "UnitFileState": "disabled",
                    "vip_present": False,
                }
                assert current["profile"] == "benchmark"
            with ExitStack() as stack:
                for _, address, port in addresses:
                    raw = stack.enter_context(
                        socket.create_connection((address, port), timeout=6)
                    )
                    stack.enter_context(
                        ctx.wrap_socket(raw, server_hostname="campus-meals.test")
                    )
                peers = [
                    d.call(
                        role,
                        "access",
                        "external-peer-" + role,
                        g=g,
                        source="access_guest.py",
                        extra={"guard_source": (d.WORK / "guest.py").read_text()},
                    )["observed_tls_peer"]
                    for role in EDGES
                ]
            assert peers[0] == peers[1] and peers[0] != ops_ip
            for role in EDGES:
                source_attempted.append(role)
                d.call(
                    role,
                    "source",
                    "external-pc-source-" + role,
                    g=g,
                    extra={"tester_ip": peers[0]},
                )
            for target in targets.values():
                for path in ("/healthz", "/readyz", "/api/menus"):
                    assert target.request("GET", path)[0] == 200
            route = Routed(targets)
            d.save(
                d.WORK / "intents/external-orders.json",
                {"maximum_orders": 150, "trial_id": trial_id},
            )
            student = login(
                targets[443],
                "load-0001",
                (d.ROOT / ".local/p8-cohort/password").read_text().strip(),
            )
            for _ in range(2):
                assert targets[443].request("GET", "/api/menus")[0] == 200
            zero = time.monotonic() + 1
            absolute = time.time() + (zero - time.monotonic())
            file = d.WORK / "external-samples.jsonl"
            with file.open("x", encoding="utf-8") as stream:

                def collect(row: dict[str, Any]) -> None:
                    key = "s1-" + trial_id + "-" + str(row["request_index"])
                    row.update(
                        scheduled_utc=absolute + row["scheduled"],
                        request_utc=absolute + row["start"] if row["started"] else None,
                        response_utc=absolute + row["end"]
                        if row["completed"]
                        else None,
                        ended_utc=absolute + row["end"]
                        if row["end"] is not None
                        else None,
                        idempotency_key=key,
                        contact_port=route.used.get(key),
                    )
                    with mutex:
                        stream.write(json.dumps(row) + "\n")
                        stream.flush()
                        rows.append(row)

                def schedule() -> Iterator[Scheduled]:
                    for i in range(150):
                        if cancel.is_set():
                            return
                        yield Scheduled(
                            i,
                            float(i),
                            student,
                            "order",
                            200,
                            "s1-" + trial_id + "-" + str(i),
                        )

                def emergency() -> None:
                    cancel.set()
                    if fault_attempted:
                        recover_if_needed(
                            g, "external-abort-recover", "campus-meals-ingress"
                        )

                with guarded_observer_pool(emergency) as pool:
                    future = pool.submit(
                        run_schedule,
                        cast(Target, route),
                        schedule(),
                        zero,
                        150,
                        collect,
                        max_workers=8,
                        max_lateness=1.0,
                    )
                    while time.time() < absolute + 23:
                        time.sleep(0.25)
                    with mutex:
                        assert len(rows) >= 20 and all(row["ok"] for row in rows)
                    fault_attempted = True
                    injected = d.call(
                        EDGES[0],
                        "fault",
                        "external-fault",
                        g=g,
                        extra=window
                        | {
                            "container": "campus-meals-ingress",
                            "external_path": True,
                            "fault_at_epoch": absolute + 30,
                        },
                    )
                    t0 = dt.datetime.fromisoformat(injected["command_utc"]).timestamp()
                    switched = None
                    recovered = False
                    for i in range(120):
                        with mutex:
                            observed = list(rows)
                        if switched is None and any(
                            not row["ok"] and row["scheduled_utc"] >= t0
                            for row in observed
                        ):
                            switched = time.time()
                            route.backup.set()
                        if recovery(observed, t0)["first_of_ten_s"] is not None:
                            recover_if_needed(
                                g, "external-early-recover", "campus-meals-ingress"
                            )
                            recovered = True
                            break
                        if future.done() or time.time() >= absolute + 132:
                            break
                        if i % 5 == 0:
                            d.call(
                                "ops-01",
                                "probe-status",
                                "external-alerts-" + str(i),
                                g=g,
                                extra={"trial_id": trial_id},
                            )
                        time.sleep(1)
                    if not recovered:
                        recover_if_needed(
                            g, "external-deadline-recover", "campus-meals-ingress"
                        )
                        recovered = True
                    future.result()
            assert len(rows) == 150 and switched is not None
            result = {"samples": rows, "scheduled_orders": 150}
            d.save(d.OUT / "external-samples.json", result)
            d.save(
                d.OUT / "external-recovery.json",
                {
                    "status": "MEASURED",
                    "injected_utc": injected["command_utc"],
                    "stopped_confirmed_utc": injected["confirmed_utc"],
                    "explicit_contact_switch_epoch": switched,
                    "switch_delay_s": switched - t0,
                    "single_verified_tester_ip": peers[0],
                    "switch_method": "User-authorized operator runner explicitly selected 8443 after a failed 443 sample; not automatic VIP failover",
                    "vip_inactive": True,
                    "early_container_recovery": recovered,
                    **recovery(rows, t0),
                },
            )
        except Exception as error:
            failure = type(error).__name__
        finally:
            try:
                if fault_attempted:
                    recover_if_needed(
                        g, "external-final-recover", "campus-meals-ingress"
                    )
            finally:
                source_failures = []
                for role in source_attempted:
                    try:
                        d.call(
                            role,
                            "source",
                            "external-restore-ops-source-" + role,
                            g=g,
                            extra={"tester_ip": ops_ip},
                        )
                    except Exception as error:
                        source_failures.append(type(error).__name__)
                assert not source_failures, (
                    "Tester access restoration needs reconciliation"
                )
    assert failure is None and result is not None, (
        "External path trial stopped; reconcile evidence"
    )
    ledger(name, trial_id, result)
