"""Bound final verification and explicit maintenance release; no network client."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import uuid4

from deploy.maintenance import helper_gate as gate
from deploy.maintenance import helper_update as update
from deploy.maintenance import settings_refresh as refresh

ROLES = ("ops-01", "db-primary", "edge-app-01", "edge-app-02")
RELEASE_ORDER = tuple(reversed(ROLES))
E_ROLES = ("ops-01", "db-primary", "db-replica", "edge-app-01", "edge-app-02")
GROWTH_ROLES = (*E_ROLES, "app-03")
STATE = "/var/lib/campus-meals/helper-finalize"
MAX_AGE = 900
Loader = Callable[[dict[str, Any]], tuple[dict[str, Any], refresh.SnapshotGuest]]


class FinalizeRejected(RuntimeError):
    """Reject inconsistent completion evidence without revealing private values."""


class FinalizeUncertain(BaseException):
    """Reconcile actual hold and receipts; never retry, recover or unlock blindly."""


def require(value: bool) -> None:
    if not value:
        raise FinalizeRejected("Maintenance completion evidence does not match.")


def digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, allow_nan=False).encode()
    ).hexdigest()


def cohort_roles(cohort: object) -> tuple[str, ...]:
    require(isinstance(cohort, dict))
    assert isinstance(cohort, dict)
    if set(cohort) == set(ROLES):
        return ROLES
    if set(cohort) == set(GROWTH_ROLES):
        return GROWTH_ROLES
    require(set(cohort) == set(E_ROLES))
    return E_ROLES


def validate(value: object, packet_sha256: str) -> dict[str, Any]:
    fields = {
        "format",
        "action",
        "role",
        "run_id",
        "packet_sha256",
        "cohort",
        "settings",
        "checks",
        "released",
    }
    require(isinstance(value, dict))
    assert isinstance(value, dict)
    if "outcome" in value:
        require(
            value["outcome"] == "restored"
            and cohort_roles(value.get("cohort")) == GROWTH_ROLES
        )
        fields.add("outcome")
    require(
        set(value) == fields and type(value["format"]) is int and value["format"] == 1
    )
    require(
        value["action"] in {"check", "release", "status"}
        and value["role"] in cohort_roles(value["cohort"])
    )
    require(
        isinstance(packet_sha256, str)
        and update.HEX.fullmatch(packet_sha256) is not None
        and value["packet_sha256"] == packet_sha256
    )
    roles = cohort_roles(value["cohort"])
    pairs = set()
    ids = set()
    for role, request in value["cohort"].items():
        checked = update.validate(request)
        require(
            checked["action"] == "verify"
            and checked["run_id"] == value["run_id"]
            and checked["expected_identity"]["role"] == role
        )
        ids.add(checked["expected_identity"]["vm_id"])
        pairs.add(
            (
                checked["old_bundle_sha256"],
                checked["new_bundle_sha256"],
                checked["archive_sha256"],
            )
        )
    require(len(pairs) == 1 and len(ids) == len(roles))
    require(
        isinstance(value["settings"], dict)
        and set(value["settings"]) == refresh.APPLICATIONS.intersection(roles)
    )
    for role, request in value["settings"].items():
        checked = refresh.validate_request(request)
        previous = value["cohort"][role]
        expected = {
            **previous["expected_identity"],
            "bundle_sha256": previous["new_bundle_sha256"],
        }
        require(
            checked["action"] == "verify"
            and checked["run_id"] == value["run_id"]
            and checked["expected_identity"] == expected
            and checked["previous_bundle_sha256"] == previous["old_bundle_sha256"]
        )
    if roles == GROWTH_ROLES:
        require(
            len(
                {
                    (cfg["expected_image_id"], cfg["expected_version"])
                    for cfg in value["settings"].values()
                }
            )
            == 1
        )
        identities = [item["expected_identity"] for item in value["cohort"].values()]
        require(
            all(
                len({x[key] for x in identities}) == 1
                for key in ("account_id", "zone_id", "network_id")
            )
        )
        require(
            all(
                len({x[key] for x in identities}) == len(roles)
                for key in ("instance_id", "ip")
            )
        )
    require(isinstance(value["checks"], dict) and isinstance(value["released"], dict))
    return dict(value)


def cohort_digest(request: dict[str, Any]) -> str:
    return digest(
        {
            key: request[key]
            for key in (
                "format",
                "run_id",
                "packet_sha256",
                "cohort",
                "settings",
                "outcome",
            )
            if key in request
        }
    )


def arguments(
    root: Path, request: dict[str, Any]
) -> tuple[Path, str, dict[str, Any], str, str]:
    local = request["cohort"][request["role"]]
    return (
        root,
        request["run_id"],
        local["expected_identity"],
        local["old_bundle_sha256"],
        local["new_bundle_sha256"],
    )


def verification_path(request: dict[str, Any]) -> str:
    # An earlier forward verification can never authorize a restoration release.
    prefix = "/restored/" if request.get("outcome") == "restored" else "/"
    return STATE + prefix + str(request["run_id"])


def record(root: Path, request: dict[str, Any], name: str) -> dict[str, Any]:
    return update.json_object(
        update.private_file(root, verification_path(request) + "/" + name)
    )


def verify_local(
    root: Path,
    request: dict[str, Any],
    observer: Callable[[Path], dict[str, Any]],
    loader: Loader | None,
) -> dict[str, Any]:
    """Recheck the same completed update invariants while exclusive() is held."""
    local = request["cohort"][request["role"]]
    gate.require_hold(*arguments(root, request))
    work = update.STATE + "/" + request["run_id"]
    state = update.json_object(update.private_file(root, work + "/state.json"))
    before = update.json_object(update.private_file(root, work + "/before.json"))
    new_identity = {
        **local["expected_identity"],
        "bundle_sha256": local["new_bundle_sha256"],
    }
    require(
        state.get("status") == request.get("outcome", "active")
        and state.get("run_id") == request["run_id"]
        and state.get("old_identity") == local["expected_identity"]
        and state.get("new_identity") == new_identity
        and state.get("archive_sha256") == local["archive_sha256"]
    )
    restored = request.get("outcome") == "restored"
    active_identity = local["expected_identity"] if restored else new_identity
    require(
        update.json_object(update.private_file(root, update.IDENTITY))
        == active_identity
    )
    observed = observer(root)
    update.verify_observation(observed, active_identity)
    require(observed == before["observation"])
    update.verify_protected(
        before["protected"], update.protected_files(root, request["role"])
    )
    original = update.private_file(root, work + "/old-identity.json")
    require(
        update.sha(original) == before["original_identity_sha256"]
        and update.json_object(original) == local["expected_identity"]
    )
    update.verify_original_files(
        update.checked_tree(root, work + "/backup-tree", local["old_bundle_sha256"]),
        before,
    )
    installed = update.checked_tree(root, update.TREE, active_identity["bundle_sha256"])
    if restored:
        # Restoration omits executable bytecode but must preserve all source files and overrides.
        require(
            {n: update.sha(b) for n, b in installed.items() if "/__pycache__/" not in n}
            == {
                n: h
                for n, h in before["original_files"].items()
                if "/__pycache__/" not in n
            }
        )
        if request["role"] == "app-03":
            require(update.protected_files(root, "app-03") == before["protected"])
    result: dict[str, Any] = {
        "update_verified": True,
        "originals_preserved": True,
        "credentials_inactive": True,
        "settings_ref": None,
    }
    if not restored and request["role"] in refresh.APPLICATIONS:
        require(loader is not None)
        assert loader is not None
        settings = request["settings"][request["role"]]
        identity, guest = loader(settings)
        require(identity == new_identity)
        # This existing verifier is called under the same exclusive gate, avoiding
        # nested flock acquisition while preserving its complete journal checks.
        verified = refresh._run_locked(settings, root, guest)
        require(
            verified["status"] == "PASS"
            and verified["active_authorizations"] == 0
            and verified["created"] is False
        )
        result["settings_ref"] = verified["settings_ref"]
    return result


def receipt_base(request: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": "PASS",
        "role": request["role"],
        "run_id": request["run_id"],
        "packet_sha256": request["packet_sha256"],
        "cohort_sha256": cohort_digest(request),
    }


def peer_receipts(request: dict[str, Any], now: float) -> None:
    roles = cohort_roles(request["cohort"])
    require(set(request["checks"]) == set(roles))
    for role, receipt in request["checks"].items():
        expected = {**receipt_base(request), "role": role, "action": "check"}
        require(
            isinstance(receipt, dict)
            and set(receipt) == set(expected) | {"verification_id", "verified_epoch"}
        )
        require(all(receipt.get(key) == value for key, value in expected.items()))
        require(
            isinstance(receipt["verification_id"], str)
            and update.HEX.fullmatch(receipt["verification_id"]) is not None
        )
        require(
            type(receipt["verified_epoch"]) in (int, float)
            and 0 <= now - receipt["verified_epoch"] <= MAX_AGE
        )
    order = tuple(reversed(roles))
    preceding = order[: order.index(request["role"])]
    require(set(request["released"]) == set(preceding))
    for role, receipt in request["released"].items():
        expected = {
            **receipt_base(request),
            "role": role,
            "action": "status",
            "phase": "released",
            "hold_absent": True,
            "verification_id": request["checks"][role]["verification_id"],
        }
        require(receipt == expected)


def primitive_matches(root: Path, request: dict[str, Any]) -> bool:
    binding = gate.binding(*arguments(root, request)[1:])
    path = gate.STATE + "/helper-maintenance-finish-" + request["run_id"] + ".json"
    receipt = update.json_object(update.private_file(root, path))
    return receipt == {"status": "unlock_intent", "binding_sha256": digest(binding)}


def status(root: Path, request: dict[str, Any]) -> dict[str, Any]:
    checked = record(root, request, "verified.json")
    completed = record(root, request, "released.json")
    require(
        checked["cohort_sha256"] == cohort_digest(request)
        and completed == {"check": checked, "released": True}
    )
    require(primitive_matches(root, request))
    require(
        not gate.location(root, gate.MARKER).exists()
        and not gate.location(root, gate.OPERATION).exists()
    )
    return {
        **receipt_base(request),
        "action": "status",
        "phase": "released",
        "hold_absent": True,
        "verification_id": checked["verification_id"],
    }


def run(
    value: object,
    *,
    packet_sha256: str,
    root: Path = Path("/"),
    observer: Callable[[Path], dict[str, Any]] = update.production_observe,
    loader: Loader | None = None,
    now: Callable[[], float] = time.time,
) -> dict[str, Any]:
    request = validate(value, packet_sha256)
    if request["action"] == "status":
        return status(root, request)
    gate.require_hold(*arguments(root, request))
    with gate.exclusive(root):
        verified = verify_local(root, request, observer, loader)
        work = update.secure(root, verification_path(request))
        if request["action"] == "check":
            require(
                request["checks"] == {}
                and request["released"] == {}
                and not work.exists()
            )
            checked = {
                **receipt_base(request),
                "action": "check",
                "verification_id": uuid4().hex + uuid4().hex,
                "verified_epoch": now(),
            }
            try:
                work.mkdir(parents=True, mode=0o700, exist_ok=False)
                update.fsync_directory(work.parent)
                update.write_new(
                    work / "verified.json",
                    json.dumps(checked, sort_keys=True).encode(),
                    0o600,
                )
                update.write_new(
                    work / "local-verification.json",
                    json.dumps(verified, sort_keys=True).encode(),
                    0o600,
                )
            except BaseException:
                raise FinalizeUncertain(
                    "Check recording requires reconciliation."
                ) from None
            return checked
        peer_receipts(request, now())
        checked = record(root, request, "verified.json")
        require(checked == request["checks"][request["role"]])
        require(record(root, request, "local-verification.json") == verified)
        require(
            not (work / "release-intent.json").exists()
            and not (work / "released.json").exists()
        )
        try:
            update.write_new(
                work / "release-intent.json",
                json.dumps(
                    {
                        "check": checked,
                        "checks": request["checks"],
                        "released": request["released"],
                    },
                    sort_keys=True,
                ).encode(),
                0o600,
            )
            gate.release_hold(*arguments(root, request))
            require(primitive_matches(root, request) and not gate.blocked(root))
            update.write_new(
                work / "released.json",
                json.dumps(
                    {"check": checked, "released": True}, sort_keys=True
                ).encode(),
                0o600,
            )
            return status(root, request)
        except BaseException:
            raise FinalizeUncertain(
                "Release may already be complete; inspect actual hold and receipts."
            ) from None
