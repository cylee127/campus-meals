"""Reviewed, guest-only replica replacement with a durable fail-closed journal.

Importing this module and the default CLI only describe the procedure. Real
execution requires an explicit flag, a fresh root-owned approval on the replica,
and the Linux guest adapter. There is deliberately no SSH transport here.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

from deploy.p8.conditions import operation_lock

OLD = "campus-meals-replica"
OLD_VOLUME = "campus-meals-replica-data"
DATABASES = ("campus_meals", "campus_meals_bench")
FILTERS = (r"campus\_meals.%", r"campus\_meals\_bench.%")
APPROVAL = Path("/etc/campus-meals/p7/replica-transition-approved.json")
STATE_ROOT = Path("/var/lib/campus-meals/replica-transition")
STEPS = ("preserve", "seed", "restart", "verify")
FINISHED = {
    "preserve": "preserved",
    "seed": "seeded",
    "restart": "restarted",
    "verify": "verified",
}


class TransitionError(ValueError):
    """A safe rejection; command bodies and stderr must never be included."""


@dataclass(frozen=True)
class Contract:
    run_id: str
    primary_host: str
    instance_id: str
    old_id: str
    image_id: str
    expires_at: int
    minimum_free_bytes: int

    @property
    def saved_name(self) -> str:
        return f"{OLD}-saved-{self.run_id}"

    @property
    def new_volume(self) -> str:
        return f"{OLD_VOLUME}-{self.run_id}"

    @classmethod
    def parse(
        cls, value: dict[str, Any], *, now: float, fresh: bool = True
    ) -> "Contract":
        fields = set(cls.__dataclass_fields__)
        if set(value) != fields | {"format", "reviewed", "maintenance"}:
            raise TransitionError("Unexpected approval fields.")
        if type(value["format"]) is not int or value["format"] != 1:
            raise TransitionError("Unsupported approval format.")
        maintenance = {
            "both_ingresses_blocked": True,
            "requests_drained": True,
            "backup_timers_paused": True,
            "source_ddl_and_writers_paused": True,
            "primary_preflight_passed": True,
            "project_operation_lock_held": True,
        }
        if (
            value["reviewed"] is not True
            or not isinstance(value["maintenance"], dict)
            or set(value["maintenance"]) != set(maintenance)
            or any(item is not True for item in value["maintenance"].values())
        ):
            raise TransitionError("A reviewed maintenance receipt is required.")
        if not isinstance(value["run_id"], str) or not re.fullmatch(
            r"align-[0-9]{8}T[0-9]{6}Z", value["run_id"]
        ):
            raise TransitionError("Invalid owned run identifier.")
        if not isinstance(value["primary_host"], str) or not isinstance(
            value["instance_id"], str
        ):
            raise TransitionError("Host and instance identities must be strings.")
        try:
            address = ipaddress.IPv4Address(value["primary_host"])
            identifier = str(UUID(value["instance_id"]))
        except (ValueError, TypeError, AttributeError):
            raise TransitionError("Invalid primary or replica identity.") from None
        private = any(
            address in ipaddress.IPv4Network(network)
            for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        )
        if not private or identifier != value["instance_id"]:
            raise TransitionError("Use the reviewed private IP and canonical UUID.")
        for key, pattern in (
            ("old_id", r"[0-9a-f]{64}"),
            ("image_id", r"sha256:[0-9a-f]{64}"),
        ):
            if not isinstance(value[key], str) or not re.fullmatch(pattern, value[key]):
                raise TransitionError("Pin the original container and local image.")
        if (
            type(value["expires_at"]) is not int
            or type(value["minimum_free_bytes"]) is not int
            or value["minimum_free_bytes"] < 2 * 1024**3
        ):
            raise TransitionError("Invalid deadline or free-space budget.")
        if fresh and not 0 < value["expires_at"] - now <= 1800:
            raise TransitionError("Approval must expire within the next 30 minutes.")
        return cls(**{key: value[key] for key in fields})


class Adapter(Protocol):
    def preflight(self, contract: Contract) -> dict[str, Any]: ...
    def preserve(self, contract: Contract, baseline: dict[str, Any]) -> None: ...
    def seed(self, contract: Contract, baseline: dict[str, Any]) -> None: ...
    def restart(self, contract: Contract, baseline: dict[str, Any]) -> None: ...
    def verify(
        self, contract: Contract, baseline: dict[str, Any]
    ) -> dict[str, Any]: ...
    def rollback(self, contract: Contract, baseline: dict[str, Any]) -> None: ...


def fingerprint(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def safe_path(path: Path) -> None:
    for candidate in (path, *path.parents):
        if candidate.is_symlink() or candidate.is_junction():
            raise TransitionError("Redirected approval or journal path refused.")


def read_private(path: Path, *, require_root: bool = False) -> dict[str, Any]:
    safe_path(path)
    info = path.stat()
    if not path.is_file() or info.st_size > 1024 * 1024:
        raise TransitionError("Invalid private receipt file.")
    if require_root and (info.st_uid != 0 or info.st_mode & 0o077):
        raise TransitionError("Approval and journal must be root-only.")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeError):
        raise TransitionError("Invalid private receipt JSON.") from None
    if not isinstance(value, dict):
        raise TransitionError("Receipt must be an object.")
    return value


def save_private(path: Path, value: dict[str, Any]) -> None:
    safe_path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=".journal-")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(name, 0o600)
        safe_path(path)
        os.replace(name, path)
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


class Controller:
    """Persist intent before every mutation. Retry requires explicit rollback."""

    def __init__(
        self,
        adapter: Adapter,
        journal: Path,
        *,
        now: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.adapter = adapter
        self.journal = journal
        self.now = now
        self.monotonic = monotonic
        # All run IDs share a lock, so two approved receipts cannot race the old DB.
        self.lock = journal.parent.parent / "replica-transition.lock"

    def execute(self, approved: dict[str, Any]) -> dict[str, Any]:
        contract = Contract.parse(approved, now=self.now())
        deadline = self.monotonic() + (contract.expires_at - self.now())
        safe_path(self.journal)
        with operation_lock(self.lock):
            if self.journal.exists():
                raise TransitionError(
                    "Existing run requires review; no automatic retry."
                )
            try:
                baseline = self.adapter.preflight(contract)
            except Exception:
                raise TransitionError(
                    "Preflight rejected; no transition started."
                ) from None
            state: dict[str, Any] = {
                "format": 1,
                "approval_sha256": fingerprint(approved),
                "contract": asdict(contract),
                "phase": "prepared",
                "baseline": baseline,
                "receipts": [],
                "needs_review": False,
            }
            save_private(self.journal, state)
            for action in STEPS:
                if self.monotonic() >= deadline or self.now() >= contract.expires_at:
                    state["needs_review"] = True
                    save_private(self.journal, state)
                    raise TransitionError(
                        "Maintenance deadline reached; review rollback."
                    )
                state["phase"] = action + "_pending"
                save_private(self.journal, state)
                try:
                    result = getattr(self.adapter, action)(contract, baseline)
                    if action == "verify":
                        if (
                            not isinstance(result, dict)
                            or result.get("verified") is not True
                        ):
                            raise TransitionError(
                                "Verification did not prove preservation."
                            )
                        state["verification"] = result
                except BaseException:
                    state["needs_review"] = True
                    save_private(self.journal, state)
                    # Do not leak subprocess stderr, SQL, or credentials in error text.
                    raise TransitionError(
                        "Transition stopped; keep maintenance and inspect the private journal."
                    ) from None
                state["phase"] = FINISHED[action]
                state["receipts"].append(action)
                save_private(self.journal, state)
            return self.summary(state)

    def rollback(self, approved: dict[str, Any]) -> dict[str, Any]:
        # Expiry stops forward changes, not recovery of this exact recorded run.
        contract = Contract.parse(approved, now=self.now(), fresh=False)
        with operation_lock(self.lock):
            state = read_private(self.journal)
            if (
                state.get("format") != 1
                or state.get("approval_sha256") != fingerprint(approved)
                or state.get("contract") != asdict(contract)
                or not isinstance(state.get("baseline"), dict)
                or state.get("phase")
                not in {
                    "prepared",
                    "preserve_pending",
                    "preserved",
                    "seed_pending",
                    "seeded",
                    "restart_pending",
                    "restarted",
                    "verify_pending",
                    "verified",
                }
            ):
                raise TransitionError(
                    "Rollback requires the exact recorded run and review."
                )
            state["phase"] = "rollback_pending"
            state["needs_review"] = True
            save_private(self.journal, state)
            try:
                self.adapter.rollback(contract, state["baseline"])
            except BaseException:
                raise TransitionError(
                    "Rollback completion is uncertain; keep maintenance and all volumes."
                ) from None
            state["phase"] = "rolled_back"
            state["needs_review"] = False
            save_private(self.journal, state)
            return self.summary(state)

    @staticmethod
    def summary(state: dict[str, Any]) -> dict[str, Any]:
        return {
            "phase": state["phase"],
            "needs_review": state["needs_review"],
            "old_volume_preserved": True,
            "service_reopened": False,
            "benchmark_new_write_test": "not_performed",
            "vm_reboot": False,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=("describe", "transition", "rollback"),
        nargs="?",
        default="describe",
    )
    parser.add_argument("--execute-reviewed", action="store_true")
    args = parser.parse_args()
    if args.action == "describe":
        print(
            json.dumps(
                {
                    "steps": STEPS,
                    "databases": DATABASES,
                    "filters": FILTERS,
                    "ssh": False,
                    "default_executes": False,
                }
            )
        )
        return
    try:
        if not args.execute_reviewed or sys.platform != "linux" or os.geteuid() != 0:
            raise TransitionError(
                "Execution requires the reviewed Linux guest and explicit flag."
            )
        approved = read_private(APPROVAL, require_root=True)
        contract = Contract.parse(
            approved, now=time.time(), fresh=args.action != "rollback"
        )
        journal = STATE_ROOT / contract.run_id / "journal.json"
        for directory in (STATE_ROOT, journal.parent):
            safe_path(directory)
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = directory.stat()
            if info.st_uid != 0 or info.st_mode & 0o077:
                raise TransitionError("Guest state directories must be root-only.")
        if journal.exists():
            read_private(journal, require_root=True)
        from deploy.p7.replica_transition_guest import GuestAdapter

        controller = Controller(GuestAdapter(), journal)
        result = (
            controller.execute(approved)
            if args.action == "transition"
            else controller.rollback(approved)
        )
        print(json.dumps(result, sort_keys=True))
    except (TransitionError, OSError, ValueError):
        print(
            "Replica transition rejected; review private guest state. No automatic retry.",
            file=sys.stderr,
        )
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
