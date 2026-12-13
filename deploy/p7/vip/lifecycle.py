"""Reviewed VIP installation and rollback state machine. No activation action exists."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

from deploy.p7.vip.preparation import prepare

EDGES = ("edge-app-01", "edge-app-02")
STEPS = (
    "mask-start",
    "install-packages",
    "disable-start",
    "write-checker",
    "write-keepalived",
    "test-keepalived",
    "write-nginx-candidate",
    "test-nginx-candidate",
    "commit-nginx",
    "reload-nginx",
    "unmask-start",
)
UNDO = (
    "verify-inactive",
    "mask-start",
    "purge-added-packages",
    "restore-files",
    "test-original-nginx",
    "reload-nginx",
    "verify-original-start-state",
    "unmask-start",
)


class Rejected(ValueError):
    """Rejected before the affected mutation; never include raw remote output."""


class Uncertain(BaseException):
    """Retain the journal/hold, inspect and separately bind an explicit rollback."""


def digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


def validate(packet: dict[str, Any], now: float) -> dict[str, Any]:
    fields = {
        "format",
        "run_id",
        "role",
        "identity",
        "protected_vm_ids",
        "protected_vm_ids_sha256",
        "outputs",
        "allocation",
        "observations",
        "mode",
        "packages",
        "expected",
        "review",
        "bundle_sha256",
    }
    if (
        set(packet) != fields
        or packet["format"] != 1
        or type(packet["format"]) is not int
    ):
        raise Rejected("Use the exact reviewed VIP installation packet.")
    role, run_id = packet["role"], packet["run_id"]
    if (
        role not in EDGES
        or not isinstance(run_id, str)
        or not re.fullmatch(r"vip-[a-z0-9-]{8,55}", run_id)
    ):
        raise Rejected("Only a named project edge and fresh VIP run are allowed.")
    identity = packet["identity"]
    if not isinstance(identity, dict) or set(identity) != {
        "vm_id",
        "network_id",
        "hostname",
        "ip",
    }:
        raise Rejected("Bind the guest VM, network, hostname and private address.")
    if (
        packet["mode"] != "multicast"
        or not isinstance(packet["bundle_sha256"], str)
        or not re.fullmatch(r"[a-f0-9]{64}", packet["bundle_sha256"])
    ):
        raise Rejected(
            "This installer requires the reviewed bundle and W3 multicast mode."
        )
    protected = packet["protected_vm_ids"]
    if (
        not isinstance(protected, list)
        or not protected
        or not all(isinstance(item, str) for item in protected)
        or len(set(protected)) != len(protected)
        or identity["vm_id"] in protected
        or packet["protected_vm_ids_sha256"]
        != hashlib.sha256("\n".join(sorted(protected)).encode("utf-8")).hexdigest()
    ):
        raise Rejected("Use the complete reviewed inventory of protected VMs.")
    for identifier in [identity["vm_id"], identity["network_id"], *protected]:
        if not isinstance(identifier, str) or str(UUID(identifier)) != identifier:
            raise Rejected("Canonical cloud resource UUIDs are required.")
    node = packet["outputs"]["inventory"]["value"][role]
    if identity != {
        "vm_id": node["id"],
        "network_id": packet["outputs"]["network_id"]["value"],
        "hostname": "campus-meals-" + role,
        "ip": node["private_ip"],
    }:
        raise Rejected("The reviewed guest differs from the inventory.")
    packages = packet["packages"]
    if (
        not isinstance(packages, dict)
        or "keepalived" not in packages
        or not 1 <= len(packages) <= 32
    ):
        raise Rejected("Pin Keepalived and its exact new dependency closure.")
    if any(
        not isinstance(k, str)
        or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::amd64)?", k)
        or not isinstance(v, str)
        or not re.fullmatch(r"[A-Za-z0-9.+:~_-]{1,100}", v)
        for k, v in packages.items()
    ):
        raise Rejected("Invalid package name or exact version.")
    expected = packet["expected"]
    if not isinstance(expected, dict) or set(expected) != {
        "boot",
        "containers",
        "packages",
        "nginx",
        "keepalived",
        "checker",
    }:
        raise Rejected("Bind the pre-installation state.")
    for key, value in expected.items():
        if value is None and key in {"keepalived", "checker"}:
            continue
        if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
            raise Rejected("Invalid before-state fingerprint.")
    review = packet["review"]
    body = {k: v for k, v in packet.items() if k != "review"}
    if (
        not isinstance(review, dict)
        or set(review)
        != {"operator_reviewed", "payload_sha256", "reviewed_epoch", "expires_epoch"}
        or review["operator_reviewed"] is not True
        or review["payload_sha256"] != digest(body)
        or any(
            type(review[k]) not in (int, float) or not math.isfinite(review[k])
            for k in ("reviewed_epoch", "expires_epoch")
        )
        or not review["reviewed_epoch"]
        <= now
        < review["expires_epoch"]
        <= review["reviewed_epoch"] + 3600
    ):
        raise Rejected(
            "Explicit review, immutable inputs and a live one-hour window are required."
        )
    result = prepare(
        packet["outputs"],
        packet["allocation"],
        packet["observations"],
        {},
        now=dt.datetime.fromtimestamp(now, dt.timezone.utc),
        mode=packet["mode"],
        phase="install",
    )
    if result["status"] != "READY_FOR_REVIEW":
        raise Rejected("Address or installation prerequisites are not satisfied.")
    return result


class Backend(Protocol):
    def inspect(self) -> dict[str, Any]: ...
    def guard(self, packet: dict[str, Any], baseline: dict[str, Any]) -> None: ...
    def snapshot(
        self, packet: dict[str, Any], configuration: str
    ) -> dict[str, Any]: ...
    def effect(self, step: str, state: dict[str, Any]) -> None: ...
    def verify(self, state: dict[str, Any], *, restored: bool) -> dict[str, Any]: ...
    def persist(self, state: dict[str, Any]) -> None: ...
    def load(self) -> dict[str, Any] | None: ...
    def hold(self, binding: str) -> None: ...
    def release(self, binding: str) -> None: ...


class Controller:
    def __init__(self, backend: Backend, *, now: Callable[[], float] = time.time):
        self.backend = backend
        self.now = now
        self.state: dict[str, Any] = {}

    def write(self) -> None:
        try:
            self.backend.persist(self.state)
        except BaseException:
            raise Uncertain(
                "Journal persistence failed; preserve the hold and inspect."
            ) from None

    def step(self, name: str) -> None:
        try:
            self.backend.guard(self.state["packet"], self.state["before"])
            self.state["pending"] = name
            self.write()
            self.backend.effect(name, self.state)
        except BaseException:
            raise Uncertain(
                "The step may be partial; do not retry or automatically recover."
            ) from None
        self.state["completed"].append(name)
        self.state["pending"] = None
        self.write()

    def install(self, packet: dict[str, Any]) -> dict[str, Any]:
        packet = json.loads(json.dumps(packet, allow_nan=False))
        prepared = validate(packet, self.now())
        if self.backend.load() is not None:
            raise Rejected("Preserve the existing run, even if it already completed.")
        before = self.backend.snapshot(
            packet, prepared["configurations"][packet["role"]]
        )
        self.backend.guard(packet, before)
        binding = digest(packet)
        self.backend.hold(binding)
        self.state = {
            "format": 1,
            "packet": packet,
            "binding": binding,
            "before": before,
            "completed": [],
            "pending": None,
            "status": "installing",
        }
        self.write()
        for step in STEPS:
            if self.now() >= packet["review"]["expires_epoch"]:
                raise Uncertain(
                    "Installation review expired; inspect and bind rollback separately."
                )
            self.step(step)
        try:
            result = self.backend.verify(self.state, restored=False)
        except BaseException:
            raise Uncertain(
                "Final installation checks failed; retain the hold and inspect."
            ) from None
        self.state["status"] = "installed-inactive"
        self.state["result"] = result
        self.write()
        self.backend.release(binding)
        return {
            "status": "PASS",
            "phase": "installed-inactive",
            "role": packet["role"],
            "vip_activated": False,
            **result,
        }

    def inspect(self) -> dict[str, Any]:
        state = self.backend.load()
        observation = self.backend.inspect()
        return {
            "state": None
            if state is None
            else {k: state[k] for k in ("binding", "status", "pending", "completed")},
            "observation": observation,
            "inspection_sha256": digest({"state": state, "observation": observation}),
        }

    def rollback(self, review: dict[str, Any]) -> dict[str, Any]:
        state = self.backend.load()
        if state is None or state.get("status") == "rolled-back":
            raise Rejected("A non-replayed original installation journal is required.")
        view = self.inspect()
        if (
            set(review)
            != {
                "operator_reviewed",
                "binding",
                "inspection_sha256",
                "reviewed_epoch",
                "expires_epoch",
            }
            or review["operator_reviewed"] is not True
            or review["binding"] != state["binding"]
            or review["inspection_sha256"] != view["inspection_sha256"]
            or any(
                type(review[k]) not in (int, float) or not math.isfinite(review[k])
                for k in ("reviewed_epoch", "expires_epoch")
            )
            or not review["reviewed_epoch"]
            <= self.now()
            < review["expires_epoch"]
            <= review["reviewed_epoch"] + 3600
        ):
            raise Rejected(
                "Rollback must bind a new review to the observed partial or completed state."
            )
        self.backend.guard(state["packet"], state["before"])
        self.backend.hold(state["binding"])
        self.state = state
        self.state["rollback_review"] = review
        self.state["status"] = "rolling-back"
        self.state["reconciled_pending"] = self.state["pending"]
        self.state["pending"] = None
        self.write()
        for step in UNDO:
            if self.now() >= review["expires_epoch"]:
                raise Uncertain("Rollback window expired; retain the current journal.")
            self.step(step)
        try:
            result = self.backend.verify(self.state, restored=True)
        except BaseException:
            raise Uncertain(
                "Final rollback checks failed; retain the hold and inspect."
            ) from None
        self.state["status"] = "rolled-back"
        self.state["result"] = result
        self.write()
        self.backend.release(state["binding"])
        return {
            "status": "PASS",
            "phase": "rolled-back",
            "role": state["packet"]["role"],
            **result,
        }


def load_packet(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_bytes())
    if not isinstance(value, dict):
        raise Rejected("Expected a JSON object.")
    return value
