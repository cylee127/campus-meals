"""Coordinate one guest command under the existing ops ingress operation lock.

The caller supplies an authenticated, host-key-pinned guest invocation. This
module deliberately neither uploads code nor chooses credentials or SSH targets.
"""

from collections.abc import Callable
from typing import Any

from deploy.p7.vip.lifecycle import EDGES, Rejected
from deploy.remote.core import Gateway, RemoteUncertain


def operate(
    gateway: Gateway,
    role: str,
    action: str,
    invoke: Callable[[], dict[str, Any]],
    verify: Callable[[str], dict[str, bool]],
) -> dict[str, Any]:
    """Retain ops hold on failure, lost acknowledgement or failed TLS/business check.

    Run edge 01 first, inspect its receipt and then separately review edge 02.
    There is intentionally no blind two-node batch or automatic retry.
    """
    if role not in EDGES or action not in ("install", "rollback"):
        raise Rejected(
            "Only one reviewed project edge installation or rollback is allowed."
        )
    gateway.ensure_identity(role)
    with gateway.exclusive("ingress"):
        try:
            result = invoke()
            expected = "installed-inactive" if action == "install" else "rolled-back"
            if (
                result.get("status") != "PASS"
                or result.get("phase") != expected
                or result.get("role") != role
            ):
                raise Rejected(
                    "Guest operation did not produce the exact completion receipt."
                )
            health = verify(role)
            if set(health) != {"tls", "business", "sessions"} or not all(
                v is True for v in health.values()
            ):
                raise Rejected(
                    "Real TLS, business and session checks must pass before releasing ops."
                )
        except BaseException:
            raise RemoteUncertain(
                "VIP operation needs reconciliation; preserve the ops lock."
            ) from None
    return result | {"verification": health, "ops_ingress_lock_used": True}
