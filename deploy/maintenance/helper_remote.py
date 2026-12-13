"""Callback-only maintenance coordinator. Default review performs zero transport calls.

The separately reviewed executor owns SSH, fresh inventory/host-key evidence and
immutable packet installation. It must create the initial journal exclusively.
This module neither installs packets nor provides a shell or network client.
"""

from __future__ import annotations

import base64
import copy
import re
import time
from collections.abc import Callable
from typing import Any, Protocol

from deploy.maintenance import helper_finalize as final
from deploy.maintenance import helper_gate as gate
from deploy.maintenance import helper_update as update


class Rejected(RuntimeError):
    """The local plan or supplied observation differs from the reviewed binding."""


class Uncertain(BaseException):
    """Stop all further mutation; inspect records and actual guests manually."""


class Adapter(Protocol):
    def attest(self, role: str, plan: dict[str, Any]) -> dict[str, Any]: ...

    def invoke(
        self, role: str, envelope: dict[str, Any], *, execute: bool
    ) -> dict[str, Any]: ...


def require(value: bool) -> None:
    if not value:
        raise Rejected("The reviewed maintenance coordinator contract differs.")


def finalize_request(
    plan: dict[str, Any],
    role: str,
    action: str,
    checks: dict[str, Any],
    released: dict[str, Any],
    *,
    restored: bool = False,
) -> dict[str, Any]:
    return {
        **({"outcome": "restored"} if restored else {}),
        "format": 1,
        "action": action,
        "role": role,
        "run_id": plan["run_id"],
        "packet_sha256": plan["packet_sha256"],
        "cohort": plan["cohort"],
        "settings": plan["settings"],
        "checks": checks,
        "released": released,
    }


def validate(plan: object, now: float) -> dict[str, Any]:
    fields = {
        "format",
        "run_id",
        "created_epoch",
        "expires_epoch",
        "inventory_sha256",
        "packet_sha256",
        "cohort",
        "settings",
        "host_keys",
    }
    require(isinstance(plan, dict))
    assert isinstance(plan, dict)
    require(set(plan) == fields)
    require(type(plan["format"]) is int and plan["format"] == 1)
    final.validate(
        finalize_request(plan, "ops-01", "check", {}, {}), plan["packet_sha256"]
    )
    require(
        type(plan["created_epoch"]) in (int, float)
        and type(plan["expires_epoch"]) in (int, float)
    )
    require(
        plan["created_epoch"]
        <= now
        < plan["expires_epoch"]
        <= plan["created_epoch"] + 3600
    )
    require(
        isinstance(plan["inventory_sha256"], str)
        and update.HEX.fullmatch(plan["inventory_sha256"]) is not None
    )
    require(
        isinstance(plan["host_keys"], dict)
        and set(plan["host_keys"]) == set(final.cohort_roles(plan["cohort"]))
    )
    require(
        all(
            isinstance(pin, str)
            and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", pin) is not None
            for pin in plan["host_keys"].values()
        )
    )
    identities = [request["expected_identity"] for request in plan["cohort"].values()]
    require(
        all(
            len({identity[key] for identity in identities}) == 1
            for key in ("account_id", "zone_id", "network_id")
        )
    )
    require(
        len({identity["ip"] for identity in identities})
        == len(final.cohort_roles(plan["cohort"]))
    )
    return copy.deepcopy(plan)


def attest(
    adapter: Adapter,
    plan: dict[str, Any],
    role: str,
    phase: str,
    now: Callable[[], float],
    *,
    hold: bool,
) -> None:
    observed = adapter.attest(role, copy.deepcopy(plan))
    received_epoch = now()
    require(
        set(observed)
        == {
            "identity",
            "inventory_sha256",
            "packet_sha256",
            "host_key_pin",
            "management_immutable",
            "observed_epoch",
            "maintenance_binding",
        }
    )
    request = plan["cohort"][role]
    identity = dict(request["expected_identity"])
    if phase == "new":
        identity["bundle_sha256"] = request["new_bundle_sha256"]
    require(
        observed["identity"] == identity
        and observed["inventory_sha256"] == plan["inventory_sha256"]
        and observed["packet_sha256"] == plan["packet_sha256"]
        and observed["host_key_pin"] == plan["host_keys"][role]
        and observed["management_immutable"] is True
    )
    require(
        type(observed["observed_epoch"]) in (int, float)
        and -2 <= received_epoch - observed["observed_epoch"] <= 120
    )
    expected = (
        gate.binding(
            plan["run_id"],
            identity,
            request["old_bundle_sha256"],
            request["new_bundle_sha256"],
        )
        if hold
        else None
    )
    require(observed["maintenance_binding"] == expected)


def run(
    plan: object,
    adapter: Adapter,
    persist: Callable[[dict[str, Any]], None],
    *,
    archive: bytes | None = None,
    execute: bool = False,
    now: Callable[[], float] = time.time,
) -> dict[str, Any]:
    reviewed = validate(plan, now())
    roles = final.cohort_roles(reviewed["cohort"])
    release_order = tuple(reversed(roles))
    if not execute:
        return {
            "status": "REVIEW_ONLY",
            "run_id": reviewed["run_id"],
            "roles": list(roles),
            "release_order": list(release_order),
            "transport_calls": 0,
            "packet_installation_separate": True,
        }
    require(archive is not None)
    assert archive is not None
    example = reviewed["cohort"]["ops-01"]
    update.unpack(archive, example["archive_sha256"], example["new_bundle_sha256"])
    state: dict[str, Any] = {
        "format": 1,
        "run_id": reviewed["run_id"],
        "plan_sha256": final.digest(reviewed),
        "status": "starting",
        "steps": [],
    }
    phases = dict.fromkeys(roles, "old")
    held: set[str] = set()
    checks: dict[str, Any] = {}
    released: dict[str, Any] = {}

    def invoke(role: str, tool: str, request: dict[str, Any]) -> dict[str, Any]:
        require(now() < reviewed["expires_epoch"])
        action = request["action"]
        if held and role != "ops-01":
            attest(adapter, reviewed, "ops-01", phases["ops-01"], now, hold=True)
        attest(adapter, reviewed, role, phases[role], now, hold=role in held)
        mutation = action not in {"inspect", "verify", "status"}
        envelope: dict[str, Any] = {"tool": tool, "request": copy.deepcopy(request)}
        if tool == "update":
            envelope["archive_base64"] = (
                base64.b64encode(archive).decode()
                if action in {"inspect", "stage"}
                else None
            )
        step: dict[str, Any] = {
            "role": role,
            "tool": tool,
            "action": action,
            "status": "intent",
        }
        state["steps"].append(step)
        state["status"] = "running"
        persist(copy.deepcopy(state))
        result = adapter.invoke(role, envelope, execute=mutation)
        expected_action = (
            "status" if tool == "finalize" and action == "release" else action
        )
        require(
            isinstance(result, dict)
            and result.get("status") == "PASS"
            and result.get("role") == role
            and result.get("action") == expected_action
        )
        allowed = {
            "update": {
                "status",
                "action",
                "role",
                "mutated",
                "run_present",
                "run_id",
                "phase",
                "originals_preserved",
                "runtime_unchanged",
                "maintenance_hold_retained",
                "credentials_exported",
                "services_restarted",
            },
            "settings": {
                "status",
                "action",
                "role",
                "run_id",
                "created",
                "settings_ref",
                "identity_verified",
                "application_settings_unchanged",
                "credentials_unchanged",
                "previous_references_unchanged",
                "active_authorizations",
                "credential_exported",
                "login_or_business_execution",
                "preparation_present",
                "mutated",
            },
            "finalize": {
                "status",
                "action",
                "role",
                "run_id",
                "packet_sha256",
                "cohort_sha256",
                "verification_id",
                "verified_epoch",
                "phase",
                "hold_absent",
            },
        }[tool]
        require(set(result) <= allowed)
        if action != "inspect":
            require(result.get("run_id") == reviewed["run_id"])
        if tool == "update" and action != "inspect":
            require(
                result.get("phase") == ("staged" if action == "stage" else "active")
                and result.get("maintenance_hold_retained") is True
                and result.get("runtime_unchanged") is True
                and result.get("services_restarted") is False
            )
        if tool == "settings":
            require(
                result.get("active_authorizations") == 0
                and result.get("credential_exported") is False
                and result.get("identity_verified") is True
                and result.get("application_settings_unchanged") is True
                and result.get("previous_references_unchanged") is True
                and result.get("credentials_unchanged") is True
                and result.get("login_or_business_execution") is False
            )
        if tool == "finalize" and action == "release":
            # The guest returns its verified post-release status, not an intent.
            require(
                result.get("phase") == "released" and result.get("hold_absent") is True
            )
        step["status"] = "complete"
        step["receipt"] = result
        persist(copy.deepcopy(state))
        return result

    try:
        # Executor persists this first record with exclusive-create semantics.
        persist(copy.deepcopy(state))
        for role in roles:
            attest(adapter, reviewed, role, "old", now, hold=False)
            invoke(role, "update", {**reviewed["cohort"][role], "action": "inspect"})
        for role in roles:
            invoke(role, "update", {**reviewed["cohort"][role], "action": "stage"})
            held.add(role)
            attest(adapter, reviewed, role, "old", now, hold=True)
        for role in roles:
            invoke(role, "update", {**reviewed["cohort"][role], "action": "activate"})
            phases[role] = "new"
            invoke(role, "update", reviewed["cohort"][role])
        for role in roles:
            if role not in reviewed["settings"]:
                continue
            invoke(
                role, "settings", {**reviewed["settings"][role], "action": "inspect"}
            )
            invoke(
                role, "settings", {**reviewed["settings"][role], "action": "prepare"}
            )
            invoke(role, "settings", reviewed["settings"][role])
        for role in roles:
            checks[role] = invoke(
                role, "finalize", finalize_request(reviewed, role, "check", {}, {})
            )
        for role in release_order:
            request = finalize_request(reviewed, role, "release", checks, released)
            final.peer_receipts(request, now())
            receipt = invoke(role, "finalize", request)
            held.remove(role)
            released[role] = receipt
            attest(adapter, reviewed, role, "new", now, hold=False)
        state["status"] = "complete"
        state["released"] = released
        persist(copy.deepcopy(state))
        return {
            "status": "PASS",
            "run_id": reviewed["run_id"],
            "verified_guests": len(roles),
            "refreshed_edges": 2,
            "refreshed_applications": len(reviewed["settings"]),
            "release_order": list(release_order),
            "automatic_retries": 0,
            "services_restarted": False,
        }
    except BaseException:
        state["status"] = "uncertain"
        state["last_confirmed_held_roles"] = sorted(held)
        state["hold_state_requires_live_reconciliation"] = True
        try:
            persist(copy.deepcopy(state))
        except BaseException:
            pass
        raise Uncertain(
            "Stop and reconcile current guest states; no automatic retry, restore or release."
        ) from None
