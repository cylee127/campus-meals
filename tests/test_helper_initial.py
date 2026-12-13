"""Replica bootstrap and five-host maintenance on synthetic local roots only."""

import copy
from pathlib import Path
from typing import Any

import pytest
from test_helper_finalize import Lab, bundle, put

from deploy.maintenance import helper_finalize as final
from deploy.maintenance import helper_gate as gate
from deploy.maintenance import helper_initial as initial
from deploy.maintenance import helper_remote as remote
from deploy.maintenance import helper_update as update


@pytest.fixture
def case(tmp_path: Path) -> tuple[Path, dict[str, Any], bytes, dict[str, Any]]:
    labroot = tmp_path / "lab"
    labroot.mkdir()
    lab = Lab(labroot, final.E_ROLES)
    value = lab.plan["cohort"]["db-replica"]
    _, _, archive = bundle("old")
    root = tmp_path / "fresh-replica"
    root.mkdir()
    put(root, "/etc/campus-meals/p7/replica-config", b"preserved synthetic config")
    request = {
        "action": "install",
        "update": value,
        "baseline_archive_sha256": update.sha(archive),
        "expires_epoch": 1800,
    }
    return root, request, archive, lab.observations["db-replica"]


def invoke(case: Any, action: str) -> dict[str, Any]:
    root, request, archive, observation = case
    return initial.execute(
        {**request, "action": action},
        archive,
        root=root,
        observer=lambda _: observation,
        now=lambda: 1000,
    )


def test_initial_install_verify_release_preserves_existing_state(case: Any) -> None:
    root = case[0]
    assert invoke(case, "inspect")["mutated"] is False
    assert invoke(case, "install")["maintenance_hold_retained"]
    assert gate.blocked(root)
    assert invoke(case, "verify")["protected_files_preserved"]
    assert invoke(case, "release")["maintenance_hold_retained"] is False
    assert not gate.blocked(root)
    with pytest.raises(update.UpdateError):
        invoke(case, "install")


def test_initial_remove_keeps_evidence_and_does_not_remove_db_config(case: Any) -> None:
    root = case[0]
    invoke(case, "install")
    assert invoke(case, "remove")["protected_files_preserved"]
    assert not (root / update.TREE.lstrip("/")).exists()
    assert not (root / update.IDENTITY.lstrip("/")).exists()
    assert (
        root / "etc/campus-meals/p7/replica-config"
    ).read_bytes() == b"preserved synthetic config"
    assert list((root / initial.STATE.lstrip("/")).glob("*/removed-tree"))


@pytest.mark.parametrize("change", ["role", "expiry", "archive", "host", "extra"])
def test_invalid_initial_request_cannot_create_installation(
    case: Any, change: str
) -> None:
    root, original, archive, observation = case
    request = copy.deepcopy(original)
    if change == "role":
        request["update"]["expected_identity"]["role"] = "ops-01"
    elif change == "expiry":
        request["expires_epoch"] = 999
    elif change == "archive":
        archive += b"changed"
    elif change == "host":
        observation["hostname"] = "protected-vm"
    else:
        request["command"] = "unreviewed"
    with pytest.raises((ValueError, update.UpdateError)):
        initial.execute(
            request,
            archive,
            root=root,
            observer=lambda _: observation,
            now=lambda: 1000,
        )
    assert not (root / update.TREE.lstrip("/")).exists()
    assert not gate.blocked(root)


def test_initial_config_change_keeps_hold_for_reconciliation(case: Any) -> None:
    invoke(case, "install")
    put(case[0], "/etc/campus-meals/p7/replica-config", b"changed")
    with pytest.raises(update.UpdateError):
        invoke(case, "release")
    assert gate.blocked(case[0])


def test_five_host_update_checks_replica_and_releases_ops_last(tmp_path: Path) -> None:
    lab = Lab(tmp_path, final.E_ROLES)
    result = remote.run(
        lab.plan,
        lab,
        lambda _: None,
        archive=lab.archive,
        execute=True,
        now=lambda: 1000,
    )
    assert result["verified_guests"] == 5
    assert result["release_order"] == list(reversed(final.E_ROLES))
    assert ("db-replica", "finalize", "check") in lab.calls
    assert all(not gate.blocked(root) for root in lab.roots.values())


@pytest.mark.parametrize(
    "roles", [("db-replica",), (*final.E_ROLES, "unrelated"), final.E_ROLES[:-1]]
)
def test_only_exact_four_or_five_host_cohort_is_accepted(
    roles: tuple[str, ...],
) -> None:
    with pytest.raises(final.FinalizeRejected):
        final.cohort_roles(dict.fromkeys(roles))


def test_app03_first_install_verify_and_remove_only_reviewed_files(case: Any) -> None:
    root, request, _, observation = case
    ident = request["update"]["expected_identity"]
    ident.update(role="app-03", hostname="campus-meals-app-03")
    observation.update(hostname=ident["hostname"])
    work = put(root, "/opt/campus-meals/p4/edge.yaml", b"same app config")
    assert invoke(case, "inspect")["role"] == "app-03"
    assert invoke(case, "install")["maintenance_hold_retained"]
    assert invoke(case, "verify")["boot_and_containers_preserved"]
    assert not invoke(case, "remove")["maintenance_hold_retained"]
    assert not gate.blocked(root)
    assert not (root / update.TREE.lstrip("/")).exists()
    assert not (root / update.IDENTITY.lstrip("/")).exists()
    assert work.read_bytes() == b"same app config"


def test_growth_bootstrap_and_fenced_update_on_six_guests(tmp_path: Path) -> None:
    lab = Lab(tmp_path, final.GROWTH_ROLES)
    assert (
        remote.run(lab.plan, lab, lambda _: pytest.fail(), now=lambda: 1000)[
            "transport_calls"
        ]
        == 0
    )
    role = "app-03"
    root = tmp_path / "fresh-app"
    root.mkdir()
    lab.roots[role] = root
    _, _, archive = bundle("old")
    req = {
        "update": {**lab.plan["cohort"][role], "run_id": "helper-update-initial-app03"},
        "baseline_archive_sha256": update.sha(archive),
        "expires_epoch": 1800,
    }
    subject = root, req, archive, lab.observations[role]
    for action in ("inspect", "install", "verify", "release"):
        assert invoke(subject, action)["role"] == role
    records = []
    result = remote.run(
        lab.plan,
        lab,
        records.append,
        archive=lab.archive,
        execute=True,
        now=lambda: 1000,
    )
    assert result["verified_guests"] == 6
    assert result["refreshed_applications"] == 3 and result["refreshed_edges"] == 2
    assert result["release_order"] == list(reversed(final.GROWTH_ROLES))
    assert all(not gate.blocked(p) for p in lab.roots.values())
    assert not (root / update.CREDENTIALS.lstrip("/")).exists()
    assert ("app-03", "settings", "verify") in lab.calls
    assert len(list((root / update.REFERENCES.lstrip("/")).glob("*.json"))) == 1
    assert "settings_fingerprint" not in repr(records)


@pytest.mark.parametrize(
    "issue",
    [
        "missing-replica",
        "missing-app-settings",
        "mismatched-release",
        "unknown-pin",
        "duplicate-instance",
    ],
)
def test_invalid_growth_review_has_no_effect(tmp_path: Path, issue: str) -> None:
    lab = Lab(tmp_path, final.GROWTH_ROLES)
    plan = lab.plan
    if issue == "missing-replica":
        del plan["cohort"]["db-replica"]
    elif issue == "missing-app-settings":
        del plan["settings"]["app-03"]
    elif issue == "mismatched-release":
        plan["settings"]["app-03"]["expected_version"] = "p4-" + "9" * 16
    elif issue == "unknown-pin":
        del plan["host_keys"]["app-03"]
    else:
        plan["cohort"]["db-primary"]["expected_identity"]["instance_id"] = plan[
            "cohort"
        ]["app-03"]["expected_identity"]["instance_id"]
    with pytest.raises((remote.Rejected, final.FinalizeRejected)):
        remote.run(plan, lab, lambda _: pytest.fail(), now=lambda: 1000)
    assert not lab.calls and not lab.attestations


def test_app03_reference_rollback_and_verified_reverse_release(tmp_path: Path) -> None:
    lab = Lab(tmp_path, final.GROWTH_ROLES)
    plan = lab.plan
    for role in final.GROWTH_ROLES:
        for action in ("stage", "activate", "verify"):
            lab.invoke(
                role,
                {
                    "tool": "update",
                    "request": {**plan["cohort"][role], "action": action},
                },
                execute=action != "verify",
            )
    app = "app-03"
    lab.invoke(
        app,
        {"tool": "settings", "request": {**plan["settings"][app], "action": "prepare"}},
        execute=True,
    )
    forward = lab.finalize(app, "check", {}, {})
    for role in reversed(final.GROWTH_ROLES):
        for action in ("restore", "verify"):
            response = lab.invoke(
                role,
                {
                    "tool": "update",
                    "request": {**plan["cohort"][role], "action": action},
                },
                execute=action != "verify",
            )
            assert response["phase"] == "restored"
            assert gate.blocked(lab.roots[role])
    root = lab.roots[app]
    assert not list((root / update.REFERENCES.lstrip("/")).glob("*.json"))
    assert (
        root / update.STATE.lstrip("/") / plan["run_id"] / "retired-e-reference.json"
    ).is_file()
    checks: dict[str, Any] = {}
    released: dict[str, Any] = {}

    def finish(role: str, action: str) -> dict[str, Any]:
        request = remote.finalize_request(
            plan,
            role,
            action,
            {} if action == "check" else checks,
            released,
            restored=True,
        )
        return lab.invoke(role, {"tool": "finalize", "request": request}, execute=True)

    for role in final.GROWTH_ROLES:
        checks[role] = finish(role, "check")
    original = checks[app]
    checks[app] = forward
    with pytest.raises(final.FinalizeRejected):
        finish(app, "release")
    checks[app] = original
    for role in reversed(final.GROWTH_ROLES):
        released[role] = finish(role, "release")
        assert not gate.blocked(lab.roots[role])


def test_app03_no_c_credentials_or_ingress_configuration(tmp_path: Path) -> None:
    lab = Lab(tmp_path, final.GROWTH_ROLES)
    root = lab.roots["app-03"]
    put(root, update.CREDENTIALS, b"not-a-credential")
    with pytest.raises(update.UpdateError, match="App-only"):
        update.protected_files(root, "app-03")
