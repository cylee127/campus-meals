"""Two-ingress remote E adapter; transport is injected and never chosen implicitly."""

from pathlib import Path
from typing import Any

from deploy.p8.conditions import digest, validate_baseline, validate_profile
from deploy.p8.profile_transition import ROLES, Controller, ProfileError
from deploy.p8.reset_fixture import reset_benchmark
from deploy.remote.core import Gateway

HOSTS = (*ROLES, "db-primary", "db-replica", "ops-01")


class RemoteAlignmentBackend:
    """Every mutation goes through the common target lock and identity checks."""

    def __init__(self, gateway: Gateway, directory: Path) -> None:
        self.gateway = gateway
        self.applications: tuple[str, ...] = ROLES
        inventory = getattr(gateway, "inventory", {})
        if inventory.get("app_count") == 3:
            from deploy.remote.core import validate_inventory

            validate_inventory(inventory)
            self.applications = (*ROLES, "app-03")
        self.lock_path = directory / "e-controller.lock"
        self.target = ""
        self.blocked: set[str] = set()
        self.drained = False

    def read(
        self, role: str, action: str, payload: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return self.gateway.request(role, action, payload or {}, mutate=False)

    def change(
        self, role: str, action: str, payload: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return self.gateway.request(role, action, payload or {}, mutate=True)

    def preflight(self, target: str | dict[str, Any]) -> None:
        if isinstance(target, str):
            validate_profile(target)
            payload: dict[str, Any] = {"profile": target}
            self.target = target
        else:
            validate_baseline(target)
            payload = {"profile": "benchmark", "baseline": target}
            self.target = "benchmark"
        # No provisioning, grant changes, replica repair or staging is hidden
        # inside this complete read-only pass across all five targets.
        for role in (*self.applications, *HOSTS[2:]):
            response = self.read(role, "e.preflight", payload)
            if (
                role == "db-primary"
                and len(self.applications) == 3
                and response.get("writer_ips")
                != [self.gateway.inventory["hosts"][r]["ip"] for r in self.applications]
            ):
                raise ProfileError(
                    "All three writer addresses must match the reviewed inventory."
                )
            if response.get("ready") is not True:
                raise ProfileError("Remote E prerequisites need operator review.")

    def snapshot(self, role: str) -> dict[str, str]:
        value = self.read(role, "e.snapshot")
        if not all(isinstance(item, str) for item in value.values()):
            raise ProfileError("Invalid remote profile snapshot.")
        return {key: str(item) for key, item in value.items()}

    def approved_profile_settings(self, role: str, profile: str) -> str:
        validate_profile(profile)
        return digest(self.read(role, "e.approved", {"profile": profile})["sha256"])

    def work_digest(self) -> str:
        return digest(self.read("db-primary", "e.work-digest")["sha256"])

    def block(self) -> None:
        self.drained = False
        for role in ROLES:
            if self.change(role, "e.block").get("blocked") is not True:
                raise ProfileError("Both ingress barriers must be confirmed.")
            self.blocked.add(role)

    def drain(self) -> None:
        if self.blocked != set(ROLES):
            raise ProfileError("Both ingresses must be blocked first.")
        for role in self.applications:
            if self.change(role, "e.drain").get("idle") is not True:
                raise ProfileError("Ingress requests have not finished.")
        if self.change("ops-01", "e.backup-pause").get("idle") is not True:
            raise ProfileError("An active backup still overlaps maintenance.")
        if self.change("db-primary", "e.writer-fence").get("fenced") is not True:
            raise ProfileError("Registered database writers are not fenced.")
        self.assert_idle()
        self.drained = True

    def assert_idle(self) -> None:
        if self.read("db-primary", "e.idle").get("idle") is not True:
            raise ProfileError("Database transactions or unregistered writers exist.")

    def switch(self, role: str, profile: str) -> None:
        validate_profile(profile)
        self.require_barrier()
        self.change(role, "e.switch", {"profile": profile})

    def verify(self, role: str, profile: str) -> None:
        validate_profile(profile)
        if self.read(role, "e.verify", {"profile": profile}).get("ready") is not True:
            raise ProfileError("Remote application profile readiness failed.")

    def require_barrier(self) -> None:
        if self.blocked != set(ROLES) or not self.drained:
            raise ProfileError("Complete remote maintenance is required.")

    def restore_benchmark(self, baseline: dict[str, Any]) -> None:
        self.require_barrier()
        validate_baseline(baseline)
        self.assert_idle()
        self.change("db-primary", "e.restore", {"baseline": baseline})

    def wait_replica(self) -> None:
        for profile in ("work", "benchmark"):
            primary = self.read("db-primary", "e." + profile + "-digest")
            result = self.read(
                "db-replica",
                "e.replica",
                {
                    "profile": profile,
                    "file": primary["file"],
                    "position": primary["position"],
                    "sha256": digest(primary["sha256"]),
                },
            )
            if result.get("matched") is not True:
                raise ProfileError("Replica has not reached both verified databases.")

    def benchmark_digest(self) -> str:
        return digest(self.read("db-primary", "e.benchmark-digest")["sha256"])

    def clear_benchmark_cache(self) -> None:
        self.require_barrier()
        for role in self.applications:
            self.change(role, "e.cache-clear")

    def verify_benchmark_cache(self) -> None:
        for role in self.applications:
            if self.read(role, "e.cache-verify").get("benchmark_keys") != 0:
                raise ProfileError("Benchmark cache was not cleared on both apps.")

    def resume(self) -> None:
        self.require_barrier()
        snapshots = {role: self.snapshot(role) for role in self.applications}
        profiles = {value["profile"] for value in snapshots.values()}
        if len(profiles) != 1:
            raise ProfileError("Mixed application profiles cannot serve traffic.")
        profile = profiles.pop()
        for role in self.applications:
            self.verify(role, profile)
        self.wait_replica()
        self.change("db-primary", "e.writer-unfence")
        self.change("ops-01", "e.backup-restore")
        for role in (*self.applications[2:], *ROLES):
            self.change(role, "e.resume", {"profile": profile})
        self.blocked.clear()
        self.drained = False


def transition(
    gateway: Gateway, directory: Path, journal: Path, profile: str
) -> dict[str, Any]:
    validate_profile(profile)
    with gateway.exclusive("profile"):
        return Controller(
            RemoteAlignmentBackend(gateway, directory), journal
        ).transition(profile)


def reset(
    gateway: Gateway, directory: Path, journal: Path, baseline: dict[str, Any]
) -> dict[str, Any]:
    validate_baseline(baseline)
    with gateway.exclusive("reset"):
        backend = RemoteAlignmentBackend(gateway, directory)
        return reset_benchmark(
            backend,
            baseline,
            lock_path=backend.lock_path,
            journal_path=journal,
        )
