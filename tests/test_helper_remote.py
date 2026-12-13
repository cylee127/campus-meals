"""Whole local synthetic coordination, pinned observations and uncertainty stops."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
from test_helper_finalize import Lab

from deploy.maintenance import helper_finalize as final
from deploy.maintenance import helper_gate as gate
from deploy.maintenance import helper_remote as remote


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    return Lab(tmp_path)


def test_default_preview_never_uses_transport_or_journal(lab: Lab) -> None:
    result = remote.run(
        lab.plan, lab, lambda _: pytest.fail("journal"), now=lambda: 1000
    )
    assert result["status"] == "REVIEW_ONLY"
    assert not lab.calls and not lab.attestations


def test_attestation_uses_receive_time_after_network_delay(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [1000.0]
    original = lab.attest

    def delayed(role: str, plan: dict[str, Any]) -> dict[str, Any]:
        result = original(role, plan)
        clock[0] += 9
        result["observed_epoch"] = clock[0]
        return result

    monkeypatch.setattr(lab, "attest", delayed)
    remote.attest(lab, lab.plan, "ops-01", "old", lambda: clock[0], hold=False)
    assert clock[0] == 1009


def test_four_guest_coordination_uses_real_local_guards_and_releases_ops_last(
    lab: Lab,
) -> None:
    records: list[dict[str, Any]] = []
    result = remote.run(
        lab.plan,
        lab,
        records.append,
        archive=lab.archive,
        execute=True,
        now=lambda: 1000,
    )
    assert result["status"] == "PASS"
    assert [
        role
        for role, tool, action in lab.calls
        if tool == "update" and action == "stage"
    ] == list(final.ROLES)
    assert [
        role
        for role, tool, action in lab.calls
        if tool == "finalize" and action == "release"
    ] == list(final.RELEASE_ORDER)
    assert all(not gate.blocked(root) for root in lab.roots.values())
    assert records[-1]["status"] == "complete"
    assert "synthetic-only" not in repr(records)


@pytest.mark.parametrize(
    "field,value",
    [
        ("host_key_pin", "SHA256:" + "B" * 43),
        ("inventory_sha256", "b" * 64),
        ("packet_sha256", "b" * 64),
        ("management_immutable", False),
        ("observed_epoch", 0),
        ("maintenance_binding", {"unrelated": True}),
    ],
)
def test_wrong_or_stale_attestation_stops_before_mutation(
    lab: Lab, monkeypatch: pytest.MonkeyPatch, field: str, value: Any
) -> None:
    original = lab.attest

    def altered(role: str, plan: dict[str, Any]) -> dict[str, Any]:
        return {**original(role, plan), field: value}

    monkeypatch.setattr(lab, "attest", altered)
    with pytest.raises(remote.Uncertain):
        remote.run(
            lab.plan,
            lab,
            lambda _: None,
            archive=lab.archive,
            execute=True,
            now=lambda: 1000,
        )
    assert not lab.calls


def test_stage_response_loss_leaves_ops_hold_and_stops_before_other_stage(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = lab.invoke

    def interrupted(
        role: str, envelope: dict[str, Any], *, execute: bool
    ) -> dict[str, Any]:
        result = original(role, envelope, execute=execute)
        if envelope["request"]["action"] == "stage":
            raise TimeoutError("synthetic lost SSH response")
        return result

    monkeypatch.setattr(lab, "invoke", interrupted)
    with pytest.raises(remote.Uncertain):
        remote.run(
            lab.plan,
            lab,
            lambda _: None,
            archive=lab.archive,
            execute=True,
            now=lambda: 1000,
        )
    assert gate.blocked(lab.roots["ops-01"])
    assert [role for role, _, action in lab.calls if action == "stage"] == ["ops-01"]
    assert not any(action in {"restore", "release"} for _, _, action in lab.calls)


def test_missing_ops_hold_after_stage_prevents_next_guest_mutation(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = lab.attest

    def dishonest(role: str, plan: dict[str, Any]) -> dict[str, Any]:
        value = original(role, plan)
        if role == "ops-01" and value["maintenance_binding"] is not None:
            value["maintenance_binding"] = None
        return value

    monkeypatch.setattr(lab, "attest", dishonest)
    with pytest.raises(remote.Uncertain):
        remote.run(
            lab.plan,
            lab,
            lambda _: None,
            archive=lab.archive,
            execute=True,
            now=lambda: 1000,
        )
    assert [role for role, _, action in lab.calls if action == "stage"] == ["ops-01"]


def test_journal_failure_never_continues_or_rolls_back(lab: Lab) -> None:
    def persist(value: dict[str, Any]) -> None:
        if value["steps"] and value["steps"][-1]["action"] == "activate":
            raise OSError("synthetic journal failure")

    with pytest.raises(remote.Uncertain):
        remote.run(
            lab.plan, lab, persist, archive=lab.archive, execute=True, now=lambda: 1000
        )
    assert all(gate.blocked(root) for root in lab.roots.values())
    assert not any(
        action in {"activate", "restore", "release"} for _, _, action in lab.calls
    )


@pytest.mark.parametrize(
    "change",
    ["expired", "duplicate-vm", "missing-role", "wrong-network", "wrong-hostpin"],
)
def test_bad_plan_never_calls_executor(lab: Lab, change: str) -> None:
    plan = copy.deepcopy(lab.plan)
    if change == "expired":
        plan["expires_epoch"] = 999
    elif change == "duplicate-vm":
        plan["cohort"]["db-primary"]["expected_identity"]["vm_id"] = plan["cohort"][
            "ops-01"
        ]["expected_identity"]["vm_id"]
    elif change == "missing-role":
        del plan["cohort"]["db-primary"]
    elif change == "wrong-network":
        plan["cohort"]["db-primary"]["expected_identity"]["network_id"] = (
            "55555555-5555-4555-8555-555555555555"
        )
    else:
        plan["host_keys"]["ops-01"] = "accept-new"
    with pytest.raises((remote.Rejected, final.FinalizeRejected)):
        remote.run(plan, lab, lambda _: None, now=lambda: 1000)
    assert not lab.calls and not lab.attestations
