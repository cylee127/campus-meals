"""Remote C adapter; transport execution must be explicitly supplied by its caller."""

import re
from pathlib import Path
from typing import Any

from deploy.p4.release import Controller, ReleaseError, write_json
from deploy.p4.release_manifest import validate_image_id, validate_release_manifest
from deploy.p4.release_settings import validate_reference
from deploy.p5.release_ingress import upstream_members
from deploy.remote.core import Gateway, RemoteUncertain, private_path

ROLES = ("edge-app-01", "edge-app-02")


def persist_evidence(path: Path, value: dict[str, Any]) -> None:
    """Recording failure must quarantine the run before any more remote calls."""
    try:
        write_json(path, value)
    except BaseException:
        raise RemoteUncertain(
            "Release evidence could not be persisted; reconcile before further action."
        ) from None


class RemoteReleaseBackend:
    def __init__(self, gateway: Gateway, directory: Path) -> None:
        self.gateway = gateway
        self.root = directory
        self.root.mkdir(parents=True, exist_ok=False)
        self.lock_path = self.root / "controller.lock"
        self.apps = {
            role: {"ip": gateway.inventory["hosts"][role]["ip"]} for role in ROLES
        }
        self.ingresses: dict[str, dict[str, Any]] = {role: {} for role in ROLES}
        self.captured = False
        self.settings_refs: dict[str, str] = {}

    def preflight(self, manifest: dict[str, Any]) -> None:
        manifest = validate_release_manifest(manifest)
        if manifest["format"] != 2:
            raise ReleaseError(
                "Remote releases require guest-private settings references."
            )
        self.settings_refs = dict(manifest["settings_refs"])
        for role in (*ROLES, "db-primary"):
            self.gateway.ensure_identity(role)
        for role in ROLES:
            row = self.gateway.request(
                role, "release.preflight", {"manifest": manifest}
            )
            if row["schema_sha256"] != manifest["schema_sha256"]:
                raise ReleaseError("Remote schema differs from the candidate.")
            if (
                row.get("settings_verified") is not True
                or row.get("settings_ref") != self.settings_refs[role]
            ):
                raise ReleaseError("Release settings do not match the reviewed hosts.")

    def reference(self, role: str) -> dict[str, str]:
        return {"settings_ref": self.settings_refs[role]}

    def preflight_business(self, role: str, version: str) -> None:
        receipt = self.gateway.request(
            role,
            "release.business_preflight",
            {"version": version, **self.reference(role)},
        )
        if (
            receipt.get("status") != "PASS"
            or receipt.get("role") != role
            or receipt.get("version") != version
            or receipt.get("scope_validated") is not True
        ):
            raise ReleaseError("Reviewed business verification scope is unavailable.")

    def verify_business(self, role: str, image: str, version: str) -> dict[str, Any]:
        self.ready(role, image, version)
        return self.gateway.request(
            role,
            "release.business",
            {"version": version, **self.reference(role)},
            mutate=True,
        )

    def snapshot(self, role: str) -> dict[str, Any]:
        return self.gateway.request(role, "release.snapshot", self.reference(role))

    def archive_settings(self, destination: Path) -> None:
        destination.mkdir(parents=True, exist_ok=False)
        for role in ROLES:
            receipt = self.gateway.request(
                role, "release.archive", self.reference(role), mutate=True
            )
            if (
                receipt.get("archive_verified") is not True
                or receipt.get("settings_ref") != self.settings_refs[role]
            ):
                raise ReleaseError("Guest archive was not verified.")
            # Secret bytes remain on their originating guest; only a receipt travels.
            persist_evidence(destination / f"{role}.json", receipt)

    def config(self, role: str) -> str:
        value = self.gateway.request(role, "release.config", self.reference(role))[
            "config"
        ]
        if not isinstance(value, str):
            raise ReleaseError("Invalid ingress configuration response.")
        return value

    def reload(self, role: str, expected: str, desired: str) -> None:
        row = self.gateway.request(
            role,
            "release.reload",
            {"expected": expected, "desired": desired, **self.reference(role)},
            mutate=True,
        )
        if row.get("drained") is not True:
            raise ReleaseError("Both ingress generations must be confirmed drained.")

    def replace(self, role: str, image: str, version: str) -> None:
        self.gateway.request(
            role,
            "release.replace",
            {"image_id": image, "version": version, **self.reference(role)},
            mutate=True,
        )

    def ready(self, role: str, image: str, version: str) -> None:
        row = self.gateway.request(
            role,
            "release.ready",
            {"image_id": image, "version": version, **self.reference(role)},
        )
        if row.get("ready") is not True:
            raise ReleaseError("Direct remote readiness was not verified.")

    def data(self) -> dict[str, Any]:
        action = "release.data_verify" if self.captured else "release.data_capture"
        row = self.gateway.request("db-primary", action, {}, mutate=not self.captured)
        self.captured = True
        return row

    def verify_data(self, before: dict[str, Any], after: dict[str, Any]) -> None:
        fixed = (
            "mode",
            "schema_sha256",
            "schema_live_sha256",
            "volume_identity",
            "checkpoint_ref",
            "protected_orders",
        )
        try:
            validate_reference(before.get("checkpoint_ref"))
            validate_reference(after.get("checkpoint_ref"))
        except ValueError:
            raise ReleaseError("Remote data checkpoint reference is missing.") from None
        if before.get("mode") != "live-anchors" or any(
            before.get(k) != after.get(k) for k in fixed
        ):
            raise ReleaseError("Remote data checkpoint identity changed.")
        if (
            after.get("preserved") is not True
            or type(after.get("inventory_mismatches")) is not int
            or after.get("inventory_mismatches") != 0
        ):
            raise ReleaseError("Remote business preservation failed.")


def execute(
    gateway: Gateway,
    directory: Path,
    manifest: dict[str, Any],
    *,
    previous: dict[str, Any] | None = None,
    result_path: Path | None = None,
) -> dict[str, Any]:
    """The caller owns authorization; this function never selects a transport."""
    # Reject malformed input before even acquiring the remote operation lock.
    # The controller repeats its state checks against fresh observations later.
    if directory.exists():
        raise ReleaseError("Use a new remote release output directory.")
    result_path = private_path(result_path or directory / "result.json")
    if result_path.exists() or result_path.parent not in {
        private_path(directory),
        private_path(directory.parent),
    }:
        raise ReleaseError("Use a new result file in the release output directory.")
    if previous is None:
        manifest = validate_release_manifest(manifest)
        if manifest["format"] != 2:
            raise ReleaseError("Remote release requires a format 2 manifest.")
    else:
        validate_rollback(previous, gateway.inventory)
    with gateway.exclusive("release"):
        backend = RemoteReleaseBackend(gateway, directory)
        controller = Controller(backend, directory / "release.json")
        result = (
            controller.rollout(manifest)
            if previous is None
            else controller.rollback(previous)
        )
        # Persist the caller's final result while the remote operation lock is held.
        # Successful controller evidence alone is not proof of a completed unlock.
        persist_evidence(result_path, result)
        return result


def validate_rollback(previous: dict[str, Any], inventory: dict[str, Any]) -> None:
    if (
        not isinstance(previous, dict)
        or type(previous.get("format")) is not int
        or previous.get("format") != 1
        or previous.get("status") != "committed"
        or not isinstance(previous.get("before"), dict)
        or set(previous["before"]) != set(ROLES)
        or not isinstance(previous.get("configs"), dict)
        or set(previous["configs"]) != set(ROLES)
    ):
        raise ReleaseError("Rollback requires a committed journal for both edge roles.")
    manifest = validate_release_manifest(previous.get("manifest"))
    if manifest["format"] != 2:
        raise ReleaseError("Remote rollback requires guest settings references.")
    addresses = [inventory["hosts"][role]["ip"] for role in ROLES]
    for role in ROLES:
        row = previous["before"][role]
        if not isinstance(row, dict) or set(row) != {
            "image_id",
            "version",
            "settings_ref",
        }:
            raise ReleaseError("Malformed rollback application snapshot.")
        validate_image_id(row["image_id"])
        if (
            not isinstance(row["version"], str)
            or re.fullmatch(r"p4-[a-f0-9]{16}", row["version"]) is None
            or row["settings_ref"] != manifest["settings_refs"][role]
        ):
            raise ReleaseError("Malformed rollback version or settings fingerprint.")
        config = previous["configs"][role]
        if (
            not isinstance(config, str)
            or not 1 <= len(config) <= 131072
            or not all(upstream_members(config, addresses).values())
        ):
            raise ReleaseError("Rollback journal must contain both active upstreams.")
