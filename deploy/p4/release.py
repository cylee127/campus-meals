"""Sequential application release and rollback; the CLI targets local fixtures only."""

import argparse
import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Protocol

from deploy.p4.release_manifest import validate_release_manifest
from deploy.p5.release_ingress import drain_config, restore_config, upstream_members
from deploy.remote.core import RemoteUncertain


class ReleaseError(RuntimeError):
    pass


def settings_identity(snapshot: dict[str, Any]) -> tuple[str, str]:
    """Remote references are opaque IDs; local fixtures retain file digests."""
    fields = [key for key in ("settings_ref", "settings_sha256") if key in snapshot]
    if len(fields) != 1 or not isinstance(snapshot[fields[0]], str):
        raise ReleaseError("Use one explicit settings identity contract.")
    return fields[0], snapshot[fields[0]]


class Backend(Protocol):
    apps: dict[str, dict[str, Any]]
    ingresses: dict[str, dict[str, Any]]
    lock_path: Path

    def preflight(self, manifest: dict[str, Any]) -> None: ...
    def snapshot(self, role: str) -> dict[str, Any]: ...
    def archive_settings(self, destination: Path) -> None: ...
    def config(self, role: str) -> str: ...
    def reload(self, role: str, expected: str, desired: str) -> None: ...
    def replace(self, role: str, image: str, version: str) -> None: ...
    def ready(self, role: str, image: str, version: str) -> None: ...
    def data(self) -> dict[str, Any]: ...


def write_json(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_suffix(path.suffix + ".part")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


@contextmanager
def release_lock(path: Path) -> Iterator[None]:
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as error:
        raise ReleaseError(
            "Another release is active; inspect the existing journal."
        ) from error
    preserve = False
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(str(os.getpid()).encode("ascii"))
        try:
            yield
        except RemoteUncertain:
            preserve = True
            raise
    finally:
        if not preserve:
            path.unlink()


class Controller:
    def __init__(self, backend: Backend, journal: Path) -> None:
        self.backend = backend
        self.journal = journal
        self.state: dict[str, Any] = {}
        self.quarantined = False

    def assert_reconciled(self) -> None:
        if self.quarantined:
            raise RemoteUncertain("This release requires operator reconciliation.")

    def record(self, action: str, role: str = "", **details: Any) -> None:
        self.assert_reconciled()
        self.state["events"].append(dict(action=action, role=role, **details))
        try:
            write_json(self.journal, self.state)
        except BaseException:
            self.state["journal_failed"] = True
            self.uncertain()
            raise RemoteUncertain(
                "Release journal could not be persisted; reconcile before further action."
            ) from None

    def verify_data(self) -> dict[str, Any]:
        """Local fixtures stay byte-strict; a remote backend verifies live anchors."""
        self.assert_reconciled()
        current = self.backend.data()
        verifier = getattr(self.backend, "verify_data", None)
        if verifier is None:
            if current != self.state["data_before"]:
                raise ReleaseError("Local fixture data preservation failed.")
        else:
            verifier(self.state["data_before"], current)
        return current

    def uncertain(self) -> None:
        if self.quarantined:
            return
        # A failed journal is never permission to recover, retry or unlock.
        # Keep the in-memory quarantine even if this best-effort write succeeds.
        self.quarantined = True
        self.state["status"] = "reconciliation_required"
        self.state.setdefault("events", []).append(
            dict(action="remote_outcome_unknown_no_automatic_recovery", role="")
        )
        try:
            write_json(self.journal, self.state)
        except BaseException:
            self.state["journal_failed"] = True

    def begin(
        self,
        manifest: dict[str, Any],
        *,
        business_targets: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.assert_reconciled()
        try:
            if self.journal.exists():
                raise ReleaseError(
                    "Use a new journal; existing release evidence is immutable."
                )
            self.backend.preflight(manifest)
            before = {role: self.backend.snapshot(role) for role in self.backend.apps}
            for role, row in before.items():
                self.backend.ready(role, row["image_id"], row["version"])
            business_preflight = getattr(self.backend, "preflight_business", None)
            if business_preflight is not None:
                for role in self.backend.apps:
                    target = (
                        manifest if business_targets is None else business_targets[role]
                    )
                    business_preflight(role, target["version"])
            configs = {
                role: self.backend.config(role) for role in self.backend.ingresses
            }
            addresses = [node["ip"] for node in self.backend.apps.values()]
            for config in configs.values():
                if not all(upstream_members(config, addresses).values()):
                    raise ReleaseError(
                        "Start with every expected application in both upstream pools."
                    )
            self.journal.parent.mkdir(parents=True, exist_ok=True)
            self.backend.archive_settings(self.journal.with_suffix(".settings"))
            self.state = dict(
                format=1,
                status="prepared",
                manifest=manifest,
                before=before,
                configs=configs,
                data_before=self.backend.data(),
                events=[],
            )
            self.record("preflight_passed")
        except RemoteUncertain:
            self.uncertain()
            raise

    def change_one(
        self, role: str, image: str, version: str, *, business_check: bool = True
    ) -> None:
        self.assert_reconciled()
        before = self.backend.snapshot(role)
        addresses = [node["ip"] for node in self.backend.apps.values()]
        address = self.backend.apps[role]["ip"]
        # Check remaining applications directly, never via a round-robin proxy.
        for peer in self.backend.apps:
            if peer != role:
                row = self.backend.snapshot(peer)
                self.backend.ready(peer, row["image_id"], row["version"])
        originals = {peer: self.backend.config(peer) for peer in self.backend.ingresses}
        drained = {
            peer: drain_config(config, address, addresses)
            for peer, config in originals.items()
        }
        changed: list[str] = []
        replacement_started = False
        try:
            for peer in self.backend.ingresses:
                self.record("drain_start", role, ingress=peer)
                self.backend.reload(peer, originals[peer], drained[peer])
                changed.append(peer)
                self.record("drained", role, ingress=peer)
            self.record("replace_start", role, image_id=image, version=version)
            replacement_started = True
            self.backend.replace(role, image, version)
            self.backend.ready(role, image, version)
            self.record("direct_ready", role, image_id=image, version=version)
            self.verify_data()
            verify_business = getattr(self.backend, "verify_business", None)
            if business_check and verify_business is not None:
                receipt = verify_business(role, image, version)
                expected = {
                    "status": "PASS",
                    "role": role,
                    "version": version,
                    "created_orders": 1,
                    "idempotent_retries": 1,
                    "cancelled_orders": 1,
                    "cancellation_confirmed": True,
                    "inventory_consistent": True,
                }
                if not isinstance(receipt, dict) or any(
                    type(receipt.get(key)) is not type(value)
                    or receipt.get(key) != value
                    for key, value in expected.items()
                ):
                    raise ReleaseError("Per-node business verification failed.")
                self.verify_data()
                result = {
                    key: value
                    for key, value in expected.items()
                    if key not in {"cancellation_confirmed", "inventory_consistent"}
                }
                result["inventory_restored"] = True
                self.record("business_verified", role, receipt=result)
            for peer in reversed(changed):
                desired = restore_config(
                    self.backend.config(peer), originals[peer], address, addresses
                )
                self.backend.reload(peer, drained[peer], desired)
        except RemoteUncertain:
            self.uncertain()
            raise
        except Exception as error:
            self.record("node_failed", role, error_type=type(error).__name__)
            try:
                if replacement_started:
                    # A rejoin can fail after another ingress has already rejoined.
                    # Drain both again before replacing the failed candidate.
                    for peer in self.backend.ingresses:
                        current = self.backend.config(peer)
                        if current not in (originals[peer], drained[peer]):
                            raise ReleaseError(
                                "Concurrent ingress edit prevents safe rollback."
                            )
                        # A failed reload may have restored only the file while
                        # older workers still serve it; confirm a new drained
                        # generation even when the on-disk text already matches.
                        self.backend.reload(peer, current, drained[peer])
                    self.backend.replace(role, before["image_id"], before["version"])
                    self.backend.ready(role, before["image_id"], before["version"])
                    self.record("node_restored", role, image_id=before["image_id"])
                self.verify_data()
                for peer in reversed(changed):
                    desired = restore_config(
                        self.backend.config(peer), originals[peer], address, addresses
                    )
                    self.backend.reload(peer, drained[peer], desired)
                self.record("node_recovery_complete", role)
            except RemoteUncertain:
                self.uncertain()
                raise
            except Exception as rollback_error:
                self.state["status"] = "rollback_failed"
                self.record(
                    "node_recovery_failed",
                    role,
                    error_type=type(rollback_error).__name__,
                )
                raise ReleaseError(
                    "Rollback could not be verified; keep the app excluded and inspect the journal."
                ) from rollback_error
            raise ReleaseError(
                "Node update failed and its previous release was restored."
            ) from error
        self.record("node_committed", role)

    def rollout(self, manifest: dict[str, Any]) -> dict[str, Any]:
        self.assert_reconciled()
        checked = validate_release_manifest(manifest)
        with release_lock(self.backend.lock_path):
            self.begin(checked)
            completed: list[str] = []
            try:
                for role in self.backend.apps:
                    self.change_one(role, checked["image_id"], checked["version"])
                    completed.append(role)
                self.state["data_after"] = self.verify_data()
                self.state["status"] = "committed"
                self.record("release_committed")
                return self.state
            except RemoteUncertain:
                self.uncertain()
                raise
            except Exception as error:
                if self.state["status"] != "rollback_failed":
                    try:
                        for role in reversed(completed):
                            previous = self.state["before"][role]
                            self.change_one(
                                role,
                                previous["image_id"],
                                previous["version"],
                                business_check=False,
                            )
                        self.state["status"] = "failed"
                        self.record(
                            "release_aborted_and_restored",
                            error_type=type(error).__name__,
                        )
                    except RemoteUncertain:
                        self.uncertain()
                        raise
                    except Exception as recovery_error:
                        self.state["status"] = "rollback_failed"
                        self.record(
                            "release_recovery_failed",
                            error_type=type(recovery_error).__name__,
                        )
                raise

    def rollback(self, previous: dict[str, Any]) -> dict[str, Any]:
        self.assert_reconciled()
        if previous.get("status") != "committed" or set(
            previous.get("before", {})
        ) != set(self.backend.apps):
            raise ReleaseError(
                "Rollback requires a committed journal for these application roles."
            )
        checked = validate_release_manifest(previous["manifest"])
        with release_lock(self.backend.lock_path):
            self.begin(checked, business_targets=previous["before"])
            for role in self.backend.apps:
                current = self.state["before"][role]
                if (
                    current["image_id"] != checked["image_id"]
                    or current["version"] != checked["version"]
                ):
                    raise ReleaseError(
                        "Current release differs from the rollback source journal."
                    )
                if settings_identity(previous["before"][role]) != settings_identity(
                    current
                ):
                    raise ReleaseError(
                        "Settings changed since the release; do not overwrite them."
                    )
            if previous["configs"] != self.state["configs"]:
                raise ReleaseError("Ingress settings changed since the source release.")
            try:
                for role in reversed(list(self.backend.apps)):
                    node = previous["before"][role]
                    if settings_identity(node) != settings_identity(
                        self.backend.snapshot(role)
                    ):
                        raise ReleaseError(
                            "Settings changed since the release; do not overwrite them."
                        )
                    self.change_one(role, node["image_id"], node["version"])
                self.state["data_after"] = self.verify_data()
                self.state["status"] = "rolled_back"
                self.record("rollback_committed")
                return self.state
            except RemoteUncertain:
                self.uncertain()
                raise
            except Exception as error:
                self.state["status"] = "rollback_failed"
                self.record("rollback_failed", error_type=type(error).__name__)
                raise


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--inventory", required=True, type=Path)
    cli.add_argument("--journal", required=True, type=Path)
    modes = cli.add_subparsers(dest="action", required=True)
    modes.add_parser("rollout").add_argument("--manifest", required=True, type=Path)
    modes.add_parser("rollback").add_argument(
        "--from-journal", required=True, type=Path
    )
    args = cli.parse_args()
    from deploy.p4.release_runtime import LocalDockerBackend

    try:
        backend = LocalDockerBackend(args.inventory)
        if not args.journal.resolve().is_relative_to(backend.root):
            raise ReleaseError(
                "Keep private journals and settings inside the fixture directory."
            )
        controller = Controller(backend, args.journal)
        if args.action == "rollout":
            result = controller.rollout(
                json.loads(args.manifest.read_text(encoding="utf-8"))
            )
        else:
            result = controller.rollback(
                json.loads(args.from_journal.read_text(encoding="utf-8"))
            )
        print(json.dumps({"status": result["status"], "events": len(result["events"])}))
    except RemoteUncertain:
        print(json.dumps({"status": "reconciliation_required"}))
        raise SystemExit(2) from None
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        print(json.dumps({"status": "error", "error_type": type(error).__name__}))
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
