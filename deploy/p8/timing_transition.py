"""Three-app diagnostic transition within an existing benchmark maintenance window."""

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from deploy.p8.conditions import canonical_file, operation_lock
from deploy.p8.profile_transition import write_journal
from deploy.p8.timing_guest import Guest, Port
from deploy.p8.timing_manifest import APPS, HASH, Approval, Mode, Plan, require
from deploy.remote.core import RemoteUncertain


class Backend(Port, Protocol):
    lock_path: Path

    def block(self) -> None: ...
    def drain(self) -> None: ...
    def resume(self) -> None: ...
    def work_digest(self) -> str: ...
    def benchmark_digest(self) -> str: ...
    def counts(self) -> tuple[int, int]: ...


class Stop(RuntimeError):
    """An uncertain change or journal error requires reconciliation under the lock."""


class Controller:
    def __init__(
        self,
        backend: Backend,
        plan: Plan,
        approval: Approval = Approval(),
        clock: Callable[[], float] = time.time,
    ) -> None:
        plan.verify()
        self.backend = backend
        self.plan = plan
        self.guest = Guest(plan, approval, backend, clock)
        self.clock = clock
        self.path = backend.lock_path.with_name(plan.run + ".json")
        self.log: dict[str, Any] = {}

    def guard(self, target: Mode) -> None:
        self.guest.approval.check(self.plan, self.clock(), target)
        if target != "original":
            http, orders = self.backend.counts()
            require(type(http) is int and type(orders) is int)
            require(
                0 <= orders <= http <= self.plan.http_limit
                and orders <= self.plan.order_limit
            )

    def record(self, phase: str, role: str = "") -> None:
        self.log["phase"] = phase
        self.log["events"].append([phase, role])
        try:
            write_journal(self.path, self.log)
        except Exception as e:
            raise Stop(
                "Journal unavailable. Inspect actual hosts before recovery."
            ) from e

    def load(self) -> str:
        p = canonical_file(self.path)
        if not p.exists():
            self.log = {"review": self.plan.fingerprint(), "phase": "new", "events": []}
            return "new"
        require(p.is_file() and p.stat().st_nlink == 1 and p.stat().st_size <= 65536)
        self.log = json.loads(p.read_text(encoding="utf8"))
        require(set(self.log) == {"review", "phase", "events", "baseline"})
        require(
            self.log["review"] == self.plan.fingerprint()
            and self.log["events"][-1][0] == self.log["phase"]
        )
        require(HASH.fullmatch(self.log["baseline"]) is not None)
        allowed = {
            "blocking",
            "drained",
            "restoring",
            "restore_intent",
            "restored",
            "intent_off",
            "ready_off",
            "intent_on",
            "ready_on",
            "verified_off",
            "completed_off",
            "verified_on",
            "completed_on",
            "verified_original",
            "completed_original",
        }
        for entry in self.log["events"]:
            require(isinstance(entry, list) and len(entry) == 2 and entry[0] in allowed)
            scoped = entry[0].startswith(
                ("intent_", "ready_", "restore_intent", "restored")
            )
            require(entry[1] in APPS if scoped else entry[1] == "")
        return str(self.log["phase"])

    def check_data(self) -> None:
        require(self.backend.work_digest() == self.plan.work_digest)
        require(self.backend.benchmark_digest() == self.log["baseline"])

    def commit(self, target: Mode) -> None:
        require(self.backend.blocked_and_idle())
        for role in APPS:
            require(self.guest.state(role) == target)
        self.check_data()
        self.guard(target)
        self.record("verified_" + target)
        try:
            self.backend.resume()
        except Exception as exc:
            raise Stop(
                "Ingress uncertain. Re-block and inspect before recovery."
            ) from exc
        self.record("completed_" + target)

    def restore(self) -> None:
        self.guard("original")
        self.backend.block()
        self.backend.drain()
        require(self.backend.blocked_and_idle())
        self.record("restoring")
        for role in reversed(APPS):
            state = self.guest.state(role, ready=False)
            if state != "original":
                self.record("restore_intent", role)
                self.guest.change(role, state, "original")
                self.record("restored", role)
            else:
                self.backend.ready(role)
                require(self.guest.state(role) == "original")
        self.commit("original")

    def transition(self, target: Mode) -> None:
        """OFF then ON. Re-entry after an interruption is restore-only."""
        self.guard(target)
        with operation_lock(self.backend.lock_path):
            phase = self.load()
            if target == "original" and phase == "completed_original":
                for role in APPS:
                    require(self.guest.state(role) == "original")
                return
            if target == "original" and phase not in ("completed_off", "completed_on"):
                require(phase != "new")
                self.restore()
                return
            require(
                (phase, target)
                in {
                    ("new", "off"),
                    ("completed_off", "on"),
                    ("completed_off", "original"),
                    ("completed_on", "original"),
                }
            )
            source: Mode = (
                "original"
                if phase == "new"
                else ("off" if phase == "completed_off" else "on")
            )
            for role in APPS:
                require(self.guest.state(role, ready=target != "original") == source)
                self.guest.images(role, target)
            require(self.backend.work_digest() == self.plan.work_digest)
            self.guard(target)
            self.log["baseline"] = self.backend.benchmark_digest()
            self.record("blocking")
            self.backend.block()
            self.backend.drain()
            require(self.backend.blocked_and_idle())
            self.log["baseline"] = self.backend.benchmark_digest()
            self.record("drained")
            if target == "original":
                self.restore()
                return
            try:
                for role in APPS:
                    self.guard(target)
                    self.check_data()
                    self.record("intent_" + target, role)
                    self.guest.change(role, source, target)
                    self.record("ready_" + target, role)
                self.commit(target)
            except (Stop, RemoteUncertain, ConnectionError, TimeoutError) as e:
                raise Stop(
                    "Reconcile the interrupted transition before further changes."
                ) from e
            except Exception:
                self.restore()
                raise
