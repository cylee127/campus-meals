"""Apply exactly one reviewed ingress configuration per invocation."""

import hashlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from deploy.p4.release_settings import validate_reference
from deploy.remote.core import Gateway, RemoteError, RemoteUncertain, atomic_json
from deploy.remote.operations import EDGES


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def verify_result(value: dict[str, Any]) -> None:
    if set(value) != {"tls", "business", "sessions"} or not all(
        item is True for item in value.values()
    ):
        raise RemoteError("TLS, business and session verification must all succeed.")


def rollout_node(
    gateway: Gateway,
    *,
    role: str,
    candidate: str,
    expected_sha256: str,
    approved_candidate_sha256: str,
    settings_refs: dict[str, str],
    journal: Path,
    verify: Callable[[str], dict[str, Any]],
    first_receipt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The verifier must perform approved, real checks; booleans are not auto-filled.

    TLS assets are deliberately unchanged. This is a configuration reload path,
    not the old two-node TLS installation loop. A second invocation rechecks the
    first node so an intervening release cannot silently invalidate its receipt.
    """
    if role not in EDGES or sha(candidate) != approved_candidate_sha256:
        raise RemoteError("Only a reviewed project ingress candidate is allowed.")
    if journal.exists() or journal.is_symlink():
        raise RemoteError("Preserve previous ingress journals.")
    if not isinstance(settings_refs, dict) or set(settings_refs) != set(EDGES):
        raise RemoteError("Both reviewed edge settings references are required.")
    try:
        references = {node: validate_reference(settings_refs[node]) for node in EDGES}
    except ValueError:
        raise RemoteError("Invalid reviewed edge settings reference.") from None
    if len(set(references.values())) != len(EDGES):
        raise RemoteError("Each edge requires its own settings reference.")
    # The existing read-only guest snapshot validates role, VM and the current
    # settings fingerprint. Wrong but well-formed references fail before a lock.
    for node in EDGES:
        observed = gateway.request(
            node, "release.snapshot", {"settings_ref": references[node]}
        )
        if observed.get("settings_ref") != references[node]:
            raise RemoteError("The edge settings reference could not be verified.")
    state: dict[str, Any] = {
        "role": role,
        "status": "prepared",
        "candidate_sha256": sha(candidate),
        "before_sha256": expected_sha256,
        "tls_assets_changed": False,
    }
    with gateway.exclusive("ingress"):
        if role == EDGES[1]:
            if (
                not first_receipt
                or first_receipt.get("role") != EDGES[0]
                or first_receipt.get("status") != "committed"
            ):
                raise RemoteError(
                    "The first node must have a completed verification receipt."
                )
            first = gateway.request(
                EDGES[0], "release.config", {"settings_ref": references[EDGES[0]]}
            )
            if first.get("sha256") != first_receipt.get("candidate_sha256"):
                raise RemoteError("The first node changed after its verification.")
            verify_result(verify(EDGES[0]))
        original = gateway.request(
            role, "release.config", {"settings_ref": references[role]}
        )
        if (
            not isinstance(original.get("config"), str)
            or sha(original["config"]) != expected_sha256
            or original.get("sha256") != expected_sha256
        ):
            raise RemoteError("Ingress source configuration drifted.")
        atomic_json(journal, state)
        started = False
        try:
            started = True
            gateway.request(
                role,
                "release.reload",
                {
                    "expected": original["config"],
                    "desired": candidate,
                    "settings_ref": references[role],
                },
                mutate=True,
            )
            actual = gateway.request(
                role, "release.config", {"settings_ref": references[role]}
            )
            if actual.get("sha256") != sha(candidate):
                raise RemoteError("Ingress candidate was not confirmed.")
            verify_result(verify(role))
            state["status"] = "committed"
            atomic_json(journal, state)
        except RemoteUncertain:
            state["status"] = "unknown"
            atomic_json(journal, state)
            raise
        except Exception as error:
            state["status"] = "failed"
            state["error_type"] = type(error).__name__
            if started:
                try:
                    actual = gateway.request(
                        role, "release.config", {"settings_ref": references[role]}
                    )
                    current = actual.get("config")
                    if current not in (original["config"], candidate):
                        raise RemoteError(
                            "Concurrent edit prevents an automatic restore."
                        )
                    if current == candidate:
                        gateway.request(
                            role,
                            "release.reload",
                            {
                                "expected": candidate,
                                "desired": original["config"],
                                "settings_ref": references[role],
                            },
                            mutate=True,
                        )
                    verify_result(verify(role))
                    state["status"] = "restored"
                except RemoteUncertain:
                    state["status"] = "unknown"
                    atomic_json(journal, state)
                    raise
                except Exception:
                    state["status"] = "restore_failed"
            atomic_json(journal, state)
            raise RemoteError(
                "Ingress update failed; inspect the retained journal."
            ) from None
    return state
