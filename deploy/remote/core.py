"""Fixed actions, resource identity and a shared target-side operation lock."""

import base64
import copy
import hashlib
import ipaddress
import json
import os
import re
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID, uuid4

ROLES = ("edge-app-01", "edge-app-02", "db-primary", "db-replica", "ops-01")
EDGES = frozenset(ROLES[:2])
ALL = frozenset(ROLES)
GROWTH = ALL | {"app-03"}
APPLICATIONS = EDGES | {"app-03"}
RUN = re.compile(r"[a-z0-9][a-z0-9-]{7,63}\Z")


class RemoteError(RuntimeError):
    """A known rejection or failed read; messages contain no remote output."""


class RemoteRejected(RemoteError):
    """A fixed guest operation rejected its inputs before changing service state."""


class RemoteUncertain(BaseException):
    """Outcome or recording is untrusted: do not retry, roll back or unlock."""


# Actions are intentionally enumerated. An arbitrary command is never a payload.
ACTIONS: dict[str, tuple[frozenset[str], bool]] = {
    "identity": (GROWTH, False),
    "lock.acquire": (frozenset({"ops-01"}), True),
    "lock.assert": (frozenset({"ops-01"}), False),
    "lock.release": (frozenset({"ops-01"}), True),
    "release.preflight": (EDGES, False),
    "release.snapshot": (EDGES, False),
    "release.config": (EDGES, False),
    "release.ready": (EDGES, False),
    "release.archive": (EDGES, True),
    "release.reload": (EDGES, True),
    "release.replace": (EDGES, True),
    "release.business": (EDGES, True),
    "release.business_preflight": (EDGES, False),
    "release.data_capture": (frozenset({"db-primary"}), True),
    "release.data_verify": (frozenset({"db-primary"}), False),
    "e.preflight": (GROWTH, False),
    "e.snapshot": (APPLICATIONS, False),
    "e.approved": (APPLICATIONS, False),
    "e.work-digest": (frozenset({"db-primary"}), False),
    "e.idle": (frozenset({"db-primary"}), False),
    "e.verify": (APPLICATIONS, False),
    "e.replica": (frozenset({"db-replica"}), False),
    "e.benchmark-digest": (frozenset({"db-primary"}), False),
    "e.cache-verify": (APPLICATIONS, False),
    "e.block": (EDGES, True),
    "e.drain": (APPLICATIONS, True),
    "e.backup-pause": (frozenset({"ops-01"}), True),
    "e.backup-restore": (frozenset({"ops-01"}), True),
    "e.writer-fence": (frozenset({"db-primary"}), True),
    "e.writer-unfence": (frozenset({"db-primary"}), True),
    "e.switch": (APPLICATIONS, True),
    "e.resume": (APPLICATIONS, True),
    "e.restore": (frozenset({"db-primary"}), True),
    "e.cache-clear": (APPLICATIONS, True),
}


def uuid_value(value: Any) -> str:
    try:
        valid = isinstance(value, str) and str(UUID(value)) == value
    except ValueError:
        valid = False
    if not valid:
        raise RemoteError("Expected a canonical resource UUID.")
    return str(value)


def host_key(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}", value
    ):
        raise RemoteError("Use a pinned Ed25519 public host key.")
    try:
        blob = base64.b64decode(value.split()[1], validate=True)
    except ValueError:
        raise RemoteError("Invalid host key encoding.") from None
    if (
        blob
        != struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + blob[-32:]
        or len(blob) != 51
    ):
        raise RemoteError("Invalid Ed25519 host key.")
    return value


def validate_inventory(value: Any) -> dict[str, Any]:
    fields = {
        "format",
        "account_id",
        "zone_id",
        "network_id",
        "network_cidr",
        "protected_vm_ids",
        "protected_vm_ids_sha256",
        "hosts",
    }
    if (
        not isinstance(value, dict)
        or not fields <= set(value)
        or set(value) - fields - {"bundle_sha256", "app_count"}
        or type(value["format"]) is not int
        or value["format"] != 1
    ):
        raise RemoteError("Use the reviewed inventory format.")
    if "bundle_sha256" in value and (
        not isinstance(value["bundle_sha256"], str)
        or not re.fullmatch(r"[a-f0-9]{64}", value["bundle_sha256"])
    ):
        raise RemoteError("Invalid reviewed guest bundle hash.")
    for name in ("account_id", "zone_id", "network_id"):
        uuid_value(value[name])
    try:
        network = ipaddress.IPv4Network(value["network_cidr"], strict=True)
    except (ValueError, TypeError):
        raise RemoteError("Use the reviewed isolated IPv4 network.") from None
    rfc1918 = tuple(
        ipaddress.IPv4Network(cidr)
        for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    )
    if network.prefixlen != 24 or not any(
        network.subnet_of(block) for block in rfc1918
    ):
        raise RemoteError("Use the reviewed RFC1918 /24 network.")
    protected = value["protected_vm_ids"]
    if (
        not isinstance(protected, list)
        or not protected
        or not all(isinstance(item, str) for item in protected)
        or value["protected_vm_ids_sha256"]
        != hashlib.sha256("\n".join(sorted(protected)).encode("utf-8")).hexdigest()
    ):
        raise RemoteError("Use the complete reviewed inventory of protected VMs.")
    protected_ids = [uuid_value(item) for item in protected]
    if len(set(protected_ids)) != len(protected_ids):
        raise RemoteError("Duplicate protected resource identity.")
    hosts = value["hosts"]
    count = value.get("app_count", 2)
    if type(count) is not int or count not in (2, 3):
        raise RemoteError("Expected two or three reviewed applications.")
    if not isinstance(hosts, dict) or set(hosts) != (GROWTH if count == 3 else ALL):
        raise RemoteError("Project roles must match the reviewed application count.")
    vm_ids: set[str] = set()
    addresses: set[str] = set()
    for role, row in hosts.items():
        if not isinstance(row, dict) or set(row) != {
            "vm_id",
            "instance_id",
            "hostname",
            "ip",
            "host_key",
        }:
            raise RemoteError("Invalid host identity fields.")
        identifier = uuid_value(row["vm_id"])
        if identifier in protected_ids or identifier in vm_ids:
            raise RemoteError("Protected or duplicate VM identity.")
        vm_ids.add(identifier)
        if row["hostname"] != "campus-meals-" + role:
            raise RemoteError("The hostname does not match its project role.")
        if not isinstance(row["instance_id"], str) or not re.fullmatch(
            r"[A-Za-z0-9_.:-]{1,128}", row["instance_id"]
        ):
            raise RemoteError("Invalid guest instance identity.")
        try:
            address = ipaddress.IPv4Address(row["ip"])
        except (ValueError, TypeError):
            raise RemoteError("Invalid guest address.") from None
        if (
            address not in network
            or address in (network.network_address, network.broadcast_address)
            or str(address) in addresses
        ):
            raise RemoteError(
                "Guest addresses must be distinct and in the project network."
            )
        addresses.add(str(address))
        host_key(row["host_key"])
    return copy.deepcopy(value)


def expected_identity(inventory: dict[str, Any], role: str) -> dict[str, Any]:
    if role not in GROWTH or role not in inventory["hosts"]:
        raise RemoteError("Unknown project role.")
    host = inventory["hosts"][role]
    result = {
        "role": role,
        **{key: inventory[key] for key in ("account_id", "zone_id", "network_id")},
        **{key: host[key] for key in ("vm_id", "instance_id", "hostname", "ip")},
    }
    if "bundle_sha256" in inventory:
        result["bundle_sha256"] = inventory["bundle_sha256"]
    return result


def private_path(path: Path) -> Path:
    for parent in (path, *path.parents):
        if parent.is_symlink() or parent.is_junction():
            raise RemoteError("Private state cannot traverse links.")
    return path.resolve()


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path = private_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + uuid4().hex + ".part")
    descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, ensure_ascii=False, allow_nan=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class Transport(Protocol):
    def send(self, role: str, envelope: dict[str, Any]) -> dict[str, Any]: ...


class Gateway:
    def __init__(
        self,
        inventory: dict[str, Any],
        transport: Transport,
        journal: Path,
        run_id: str,
    ) -> None:
        self.inventory = validate_inventory(inventory)
        if not RUN.fullmatch(run_id):
            raise RemoteError("Invalid operation run ID.")
        self.transport = transport
        self.run_id = run_id
        self.journal = private_path(journal)
        if self.journal.exists():
            raise RemoteError("Preserve previous operation journals.")
        self.token: str | None = None
        self.operation: str | None = None
        self.uncertain = False
        self.held = False
        self.state: dict[str, Any] = {
            "format": 1,
            "run_id": run_id,
            "status": "new",
            "inventory_sha256": hashlib.sha256(
                json.dumps(self.inventory, sort_keys=True).encode()
            ).hexdigest(),
            "events": [],
        }

    def _mark_uncertain(self) -> None:
        # Memory is authoritative for stopping this process if storage is unavailable.
        self.uncertain = True
        self.state["status"] = "uncertain"
        try:
            atomic_json(self.journal, self.state)
        except BaseException:
            # Never mask the original safety exception or attempt a remote recovery.
            self.state["journal_failed"] = True

    def _persist(self) -> None:
        try:
            atomic_json(self.journal, self.state)
        except BaseException:
            self.state["journal_failed"] = True
            self._mark_uncertain()
            raise RemoteUncertain(
                "PC journal could not be persisted; reconcile before further action."
            ) from None

    def _event(self, role: str, action: str, status: str, request_id: str) -> None:
        self.state["events"].append(
            {"role": role, "action": action, "status": status, "request_id": request_id}
        )
        if status == "uncertain":
            self._mark_uncertain()
        else:
            self._persist()

    def _send(
        self, role: str, action: str, payload: dict[str, Any], mutate: bool
    ) -> dict[str, Any]:
        if self.uncertain:
            raise RemoteUncertain("This run requires operator reconciliation.")
        request_id = str(uuid4())
        packet = {
            "format": 1,
            "run_id": self.run_id,
            "request_id": request_id,
            "role": role,
            "action": action,
            "mutate": mutate,
            "expected": expected_identity(self.inventory, role),
            "payload": copy.deepcopy(payload),
            "token": self.token,
        }
        self._event(role, action, "requested", request_id)
        try:
            result = self.transport.send(role, packet)
            if not isinstance(result, dict):
                raise RemoteUncertain("Invalid remote response; inspect actual state.")
            if action == "lock.release":
                if result.get("owned") is not True:
                    raise RemoteUncertain("Lock release outcome cannot be verified.")
                # The guest already released it, even if the PC confirmation fails.
                self.token, self.operation = None, None
        except RemoteUncertain:
            self._event(role, action, "uncertain", request_id)
            raise
        except RemoteError:
            self._event(role, action, "rejected", request_id)
            raise
        except BaseException:
            self._event(role, action, "uncertain", request_id)
            raise RemoteUncertain(
                "Transport failed; inspect actual state before further action."
            ) from None
        self._event(role, action, "confirmed", request_id)
        return result

    def ensure_identity(self, role: str) -> dict[str, Any]:
        if self.uncertain:
            raise RemoteUncertain("This run requires operator reconciliation.")
        observed = self._send(role, "identity", {}, False)
        if observed != expected_identity(self.inventory, role):
            raise RemoteError(
                "Observed guest identity does not match the reviewed target."
            )
        return observed

    def request(
        self, role: str, action: str, payload: dict[str, Any], *, mutate: bool = False
    ) -> dict[str, Any]:
        if self.uncertain:
            raise RemoteUncertain("This run requires operator reconciliation.")
        if self.held and mutate:
            raise RemoteError("This operation requires review before further mutation.")
        if (
            action not in ACTIONS
            or role not in ACTIONS[action][0]
            or mutate != ACTIONS[action][1]
            or action.startswith("lock.")
            or action == "identity"
        ):
            raise RemoteError("Action, role or mutation classification is not allowed.")
        if not isinstance(payload, dict):
            raise RemoteError("A structured action payload is required.")
        self.ensure_identity(role)
        if mutate:
            if self.token is None or self.operation is None:
                raise RemoteError("Acquire the shared target lock before a mutation.")
            self.ensure_identity("ops-01")
            self._send("ops-01", "lock.assert", {"operation": self.operation}, False)
        return self._send(role, action, payload, mutate)

    def hold(self, reason: str) -> None:
        if self.uncertain:
            raise RemoteUncertain("This run requires operator reconciliation.")
        if not re.fullmatch(r"[a-z_]{1,40}", reason):
            raise RemoteError("Use a fixed non-sensitive hold reason.")
        self.held = True
        self.state["status"] = "review_required"
        self.state["hold_reason"] = reason
        self._persist()

    @contextmanager
    def exclusive(self, operation: str) -> Iterator[None]:
        if self.uncertain:
            raise RemoteUncertain("This run requires operator reconciliation.")
        if (
            operation not in {"release", "profile", "reset", "ingress"}
            or (
                self.inventory.get("app_count") == 3
                and operation not in {"profile", "reset"}
            )
            or self.token is not None
        ):
            raise RemoteError("Invalid or concurrent operation scope.")
        self.ensure_identity("ops-01")
        result = self._send("ops-01", "lock.acquire", {"operation": operation}, True)
        token = result.get("token")
        if not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{64}", token):
            self._mark_uncertain()
            raise RemoteUncertain("Lock acquisition outcome cannot be verified.")
        self.token, self.operation = token, operation
        self.state["status"] = "active"
        self._persist()
        try:
            yield
        except RemoteUncertain:
            self._mark_uncertain()
            raise
        except BaseException:
            # A controller must explicitly reconcile failure; do not unlock on error.
            self.state["status"] = "review_required"
            self._persist()
            raise
        else:
            if self.held:
                return
            self.ensure_identity("ops-01")
            self._send("ops-01", "lock.release", {"operation": operation}, True)
            self.state["status"] = "complete"
            self._persist()
