"""One approved S1 phase per invocation; every VIP window ends in withdrawal."""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any

import driver as d

from scenarios.probe import recovery

EDGES = ("edge-app-01", "edge-app-02")
FILES = (
    "scenarios/__init__.py",
    "scenarios/load.py",
    "scenarios/endpoint.py",
    "scenarios/http_deadline.py",
    "scenarios/probe.py",
    "app/data/active-corners.json",
)


def observer_input() -> dict[str, Any]:
    return {
        "guard_source": (d.WORK / "guest.py").read_text(),
        "files": {p: (d.ROOT / p).read_text() for p in FILES},
        "ca_pem": (d.ROOT / ".local/p5-tls/ca.crt").read_text(),
        "address": "172.23.97.200",
    }


def fresh(name: str) -> dict[str, float]:
    p = subprocess.run(
        [sys.executable, str(d.WORK / "collision.py"), name],
        cwd=d.ROOT,
        capture_output=True,
        timeout=60,
    )
    assert p.returncode == 0, "Fresh address observations failed; no activation"
    review = d.read(d.OUT / "addresses" / name / "review.json")
    assert review["status"] == "READY_FOR_TEMPORARY_REVIEW"
    snapshot = d.read(d.OUT / "addresses" / name / "snapshot.json")
    observed = dt.datetime.fromisoformat(snapshot["observed_utc"]).timestamp()
    now = time.time()
    assert 0 <= now - observed <= 900
    return {
        "address_observed_epoch": observed,
        "window_start_epoch": now,
        "window_end_epoch": min(now + 1800, d.bound()["expires_epoch"] - 30),
    }


def state(g: Any, name: str) -> dict[str, Any]:
    sample_at = time.time() + 6
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = {
            role: pool.submit(
                d.call,
                role,
                "status",
                name + "-" + role,
                g=g,
                extra={"sample_at_epoch": sample_at},
            )
            for role in EDGES
        }
        values = {role: future.result() for role, future in futures.items()}
    assert (
        max(v["vip_observation_end_epoch"] for v in values.values())
        - min(v["vip_observation_start_epoch"] for v in values.values())
        <= 0.5
    ), "VIP snapshots are not contemporaneous"
    return values


@contextmanager
def guarded_observer_pool(
    emergency: Callable[[], None],
) -> Iterator[ThreadPoolExecutor]:
    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            yield pool
        except BaseException:
            # Recover/cancel before the executor waits for its observer worker.
            emergency()
            raise


def wait_owner(g: Any, name: str, expected: str) -> dict[str, Any]:
    for i in range(8):
        rows = state(g, name + "-" + str(i))
        owners = [role for role, value in rows.items() if value["vip"]["vip_present"]]
        assert len(owners) <= 1, "Dual VIP ownership; withdraw immediately"
        if owners == [expected]:
            return rows
        time.sleep(1)
    raise ValueError("Expected VIP owner did not appear")


def stop_all(g: Any, name: str) -> None:
    failures = []
    for role in EDGES:
        try:
            d.call(role, "stop", name + "-" + role, g=g)
        except Exception as error:
            failures.append(type(error).__name__)
    assert not failures, "VIP withdrawal needs reconciliation"


def recover_if_needed(g: Any, name: str, container: str) -> None:
    current = d.call(EDGES[0], "status", name + "-readback", g=g)
    if not current["containers"]["/" + container]["running"]:
        d.call(
            EDGES[0], "recover", name + "-start", g=g, extra={"container": container}
        )


def start_pair(g: Any, name: str, window: dict[str, float], variant: str) -> None:
    peers = [d.inventory()["hosts"][role]["ip"] for role in EDGES]
    for role in EDGES:
        observed = d.call(
            role,
            "vrrp-listen",
            name + "-pre-vrrp-" + role,
            g=g,
            extra={"edge_ips": peers},
        )
        assert not any(row["vrid"] == 51 for row in observed["packets"]), (
            "Unexpected active VRID before start"
        )
        d.call(
            role,
            "configure",
            name + "-config-" + role,
            g=g,
            extra=window | {"variant": variant},
        )
    d.call(EDGES[0], "start", name + "-start-01", g=g, extra=window)
    wait_owner(g, name + "-first-owner", EDGES[0])
    d.call(EDGES[1], "start", name + "-start-02", g=g, extra=window)
    wait_owner(g, name + "-pair-owner", EDGES[0])
    d.call(
        "ops-01",
        "tls",
        name + "-vip-tls",
        g=g,
        source="observer_guest.py",
        extra=observer_input(),
    )


def stage() -> None:
    g, _ = d.gateway("stage-v3")
    with g.exclusive("profile"):
        for role in d.ROLES:
            if role == "ops-01":
                assert d.read(d.WORK / "results/stage-ops-01.json")["status"] == "PASS"
                continue
            d.call(
                role,
                "stage",
                "stage-v3-" + role,
                g=g,
                extra={"resume_partial": role == "edge-app-01"},
            )
    primary = d.read(d.WORK / "results/stage-v3-db-primary.json")["profiles"]
    replica = d.read(d.WORK / "results/stage-v3-db-replica.json")["profiles"]
    assert primary == replica
    assert primary["benchmark"]["rows_sha256"] == d.bound()["baseline"]["ledger_sha256"]


def w3() -> None:
    window = fresh("w3")
    g, _ = d.gateway("w3")
    failure = None
    with g.exclusive("profile"):
        try:
            start_pair(g, "w3", window, "improved")
            peers = [d.inventory()["hosts"][role]["ip"] for role in EDGES]
            received = d.call(
                EDGES[1], "vrrp-listen", "w3-master-ads", g=g, extra={"edge_ips": peers}
            )
            assert any(
                row["source"] == peers[0] and row["vrid"] == 51
                for row in received["packets"]
            )
            d.call(EDGES[0], "stop", "w3-stop-master", g=g)
            wait_owner(g, "w3-backup-owner", EDGES[1])
            d.call(
                "ops-01",
                "tls",
                "w3-backup-tls",
                g=g,
                source="observer_guest.py",
                extra=observer_input(),
            )
            received = d.call(
                EDGES[0], "vrrp-listen", "w3-backup-ads", g=g, extra={"edge_ips": peers}
            )
            assert any(
                row["source"] == peers[1] and row["vrid"] == 51
                for row in received["packets"]
            )
            d.call(EDGES[0], "start", "w3-return-master", g=g, extra=window)
            wait_owner(g, "w3-restored-owner", EDGES[0])
            d.call(
                "ops-01",
                "tls",
                "w3-restored-tls",
                g=g,
                source="observer_guest.py",
                extra=observer_input(),
            )
        except Exception as error:
            failure = type(error).__name__
        finally:
            stop_all(g, "w3-withdraw")
    d.save(
        d.OUT / "w3-result.json",
        {
            "status": "PASS" if failure is None else "STOPPED",
            "failure_type": failure,
            "vip_withdrawn": True,
            "business_orders": 0,
        },
    )
    assert failure is None, "W3 failed; do not inject an S1 fault"


def ledger(name: str, trial_id: str, result: dict[str, Any]) -> None:
    observed = d.call(
        "db-primary", "ledger", name + "-ledger", extra={"trial_id": trial_id}
    )
    before = d.read(d.WORK / "results/stage-v3-db-primary.json")["profiles"]
    assert observed["profiles"]["work"] == before["work"]
    rows = {row[0]: row for row in observed["rows"]}
    for sample in result["samples"]:
        if sample["ok"]:
            row = rows[sample["idempotency_key"]]
            assert int(row[1]) == sample["order_id"] and row[2:] == [
                "1",
                "200",
                "PLACED",
                "1",
            ]
    committed = len(rows)
    expected = dict(before["benchmark"]["counts"])
    expected["sessions"] += 1
    for key in ("orders", "idempotency_requests", "order_events"):
        expected[key] += committed
    assert observed["profiles"]["benchmark"]["counts"] == expected
    stock = observed["stock"].split("\t")
    assert stock[0] == "200" and stock[1] == d.bound()["service_date"]
    assert int(stock[2]) - int(stock[3]) == committed
    d.save(
        d.OUT / (name + "-ledger-summary.json"),
        {
            "status": "PASS",
            "committed_orders": committed,
            "successful_order_responses": sum(row["ok"] for row in result["samples"]),
            "committed_without_success_response": committed
            - sum(row["ok"] for row in result["samples"]),
            "work_full_rows_unchanged": True,
            "stock_quantity_delta": committed,
            "duplicate_orders": 0,
        },
    )


def trial(name: str) -> None:
    assert name in {"app", "app-retry", "baseline", "improved", "improved-retry"}
    if name == "app-retry":
        assert d.extra_trial_approved()
    if name == "improved-retry":
        assert d.improved_retry_approved()
    d.guard_order_budget()
    assert d.read(d.OUT / "w3-result.json")["status"] == "PASS"
    window = fresh(name)
    g, _ = d.gateway(name)
    trial_id = d.bound()["base_run"] + "-" + name
    variant = "baseline" if name == "baseline" else "improved"
    container = "campus-meals-web" if name.startswith("app") else "campus-meals-ingress"
    failure, fault_attempted, recovered = None, False, False
    result: dict[str, Any] | None = None
    injected: dict[str, Any] | None = None
    with g.exclusive("profile"):

        def emergency() -> None:
            nonlocal recovered
            try:
                d.call(
                    "ops-01",
                    "cancel-observer",
                    name + "-cancel-observer",
                    g=g,
                    extra={"trial_id": trial_id},
                )
            finally:
                try:
                    if fault_attempted and not recovered:
                        recover_if_needed(g, name + "-abort-recover", container)
                        recovered = True
                finally:
                    stop_all(g, name + "-abort-withdraw")

        try:
            start_pair(g, name, window, variant)
            extra = observer_input() | {
                "trial_id": trial_id,
                "user": "load-0000",
                "stock": 200,
                "seconds": 150,
                "password": (d.ROOT / ".local/p8-cohort/password").read_text().strip(),
                "window_end_epoch": window["window_end_epoch"],
            }
            with guarded_observer_pool(emergency) as pool:
                future = pool.submit(
                    d.call,
                    "ops-01",
                    "observe",
                    name + "-observe",
                    g=g,
                    extra=extra,
                    source="observer_guest.py",
                    timeout=210,
                )
                for i in range(12):
                    ready = d.call(
                        "ops-01",
                        "probe-status",
                        name + "-ready-" + str(i),
                        g=g,
                        extra={"trial_id": trial_id},
                    )
                    if ready["ready"]:
                        break
                    if future.done():
                        future.result()
                        raise ValueError("Observer ended before readiness")
                    time.sleep(1)
                assert ready["ready"]
                zero = ready["metadata"]["zero_epoch"]
                while time.time() < zero + 23:
                    time.sleep(min(1, zero + 23 - time.time()))
                normal = d.call(
                    "ops-01",
                    "probe-status",
                    name + "-normal",
                    g=g,
                    extra={"trial_id": trial_id},
                )
                assert len(normal["samples"]) >= 20 and all(
                    row["ok"] for row in normal["samples"]
                )
                fault_attempted = True
                injected = d.call(
                    EDGES[0],
                    "fault",
                    name + "-fault",
                    g=g,
                    extra=window
                    | {"container": container, "fault_at_epoch": zero + 30},
                )
                t0 = dt.datetime.fromisoformat(injected["command_utc"]).timestamp()
                for i in range(45):
                    # Leave a recovery transport margin inside the 120-second
                    # post-fault ceiling. Sampling still lasts 150 seconds.
                    if time.time() >= zero + 132 or future.done():
                        break
                    current = state(g, name + "-during-" + str(i))
                    owners = [
                        role
                        for role, value in current.items()
                        if value["vip"]["vip_present"]
                    ]
                    assert len(owners) <= 1
                    partial = d.call(
                        "ops-01",
                        "probe-status",
                        name + "-samples-" + str(i),
                        g=g,
                        extra={"trial_id": trial_id},
                    )
                    metric = recovery(partial["samples"], t0)
                    if metric["first_of_ten_s"] is not None:
                        d.call(
                            EDGES[0],
                            "recover",
                            name + "-early-recover",
                            g=g,
                            extra={"container": container},
                        )
                        recovered = True
                        break
                    time.sleep(1)
                if not recovered:
                    recover_if_needed(g, name + "-deadline-recover", container)
                    recovered = True
                result = future.result()
                report = recovery(result["samples"], t0)
                d.save(
                    d.OUT / (name + "-recovery.json"),
                    {
                        "status": "MEASURED",
                        "injected_utc": injected["command_utc"],
                        "stopped_confirmed_utc": injected["confirmed_utc"],
                        "fault_offset_from_observer_start_s": t0 - zero,
                        "variant": variant,
                        "container": container,
                        **report,
                    },
                )
        except Exception as error:
            failure = type(error).__name__
        finally:
            try:
                if fault_attempted and not recovered:
                    recover_if_needed(g, name + "-final-recover", container)
            finally:
                stop_all(g, name + "-withdraw")
            if variant == "baseline":
                for role in EDGES:
                    d.call(
                        role,
                        "configure",
                        name + "-restore-improved-" + role,
                        g=g,
                        extra=window | {"variant": "improved"},
                    )
    assert failure is None and result is not None and injected is not None, (
        "S1 trial stopped; reconcile retained evidence"
    )
    ledger(name, trial_id, result)


def main() -> None:
    phase = sys.argv[1]
    assert sys.argv[2:] == ["--execute"]
    if phase == "inspect":
        for role in EDGES:
            d.call(role, "inspect-edge", "inspect-" + role)
    elif phase == "stage":
        stage()
    elif phase == "to-benchmark":
        d.operation(phase, "profile", {"profile": "benchmark"})
    elif phase.startswith("reset-") and phase in {
        "reset-1",
        "reset-2",
        "reset-3",
        "reset-4",
        "reset-5",
        "reset-6",
        "reset-7",
    }:
        d.operation(phase, "reset", d.bound()["baseline"])
    elif phase == "w3":
        w3()
    elif phase in {"app", "app-retry", "baseline", "improved", "improved-retry"}:
        trial(phase)
    elif phase == "external":
        from external import external

        external()
    elif phase == "to-work":
        d.operation(phase, "profile", {"profile": "work"})
    elif phase == "finish":
        for role in d.ROLES:
            d.call(role, "final", "final-" + role)
    else:
        raise ValueError("Unknown phase")
    d.save(d.WORK / (phase + "-complete.json"), {"status": "PASS", "phase": phase})
    print(json.dumps({"status": "PASS", "phase": phase}), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(
            json.dumps(
                {
                    "status": "STOPPED",
                    "error_type": type(error).__name__,
                    "details_withheld": True,
                    "automatic_retry": False,
                }
            ),
            flush=True,
        )
        raise SystemExit(2) from None
