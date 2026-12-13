"""Offline P3-P7 review of supplied observations; never contacts a host."""

import argparse
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any

EDGES = ("edge-app-01", "edge-app-02")
ROLES = (*EDGES, "db-primary", "db-replica", "ops-01")
FILTERS = (r"campus\_meals.%", r"campus\_meals\_bench.%")
SHA = re.compile(r"[0-9a-f]{64}\Z")
OPS_STORAGE = "docker-named-volumes-v1"
OPS_PROJECT = "campus-meals-observe"
OPS_VOLUMES = {
    "campus-meals-observe-prometheus": ("prometheus_data", 65534),
    "campus-meals-observe-grafana": ("grafana_data", 472),
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def replica_preflight(observation: dict[str, Any]) -> None:
    """Pure check BEFORE calling a replica installer that has side effects."""
    require(
        set(observation)
        == {"filters", "read_only", "io_running", "sql_running", "grants_scoped"},
        "Use the sanitized replica observation contract.",
    )
    require(
        observation["filters"] == list(FILTERS),
        "Existing replication scope requires a separately reviewed migration.",
    )
    for key in ("read_only", "io_running", "sql_running", "grants_scoped"):
        require(observation[key] is True, "Replica or account scope is not ready.")


def volume_preflight(observation: dict[str, Any]) -> None:
    """Check supplied storage evidence without mounting or changing any device."""
    keys = {
        "hostname",
        "backend",
        "root_device",
        "data_device",
        "data_directory",
        "docker_root_directory",
        "free_bytes",
        "total_bytes",
        "paths_unredirected",
        "backups_private",
        "volumes",
        "autostart_verified",
        "recreate_verified",
        "reboot_verified",
    }
    require(set(observation) == keys, "Use the sanitized volume observation contract.")
    require(
        observation["hostname"] == "campus-meals-ops-01"
        and observation["backend"] == OPS_STORAGE,
        "The reviewed ops host and named-volume backend are required.",
    )
    require(
        observation["data_directory"] == "/srv/campus-meals-data"
        and observation["paths_unredirected"] is True
        and observation["backups_private"] is True,
        "Private ordinary project directories must be verified without redirects.",
    )
    require(
        all(
            isinstance(observation[k], str) and re.fullmatch(r"\d+:\d+", observation[k])
            for k in ("data_device", "root_device")
        )
        and observation["data_device"] == observation["root_device"],
        "Project backup storage must use the reviewed root filesystem.",
    )
    require(
        type(observation["free_bytes"]) is int
        and type(observation["total_bytes"]) is int
        and 4 * 1024**3 <= observation["free_bytes"] <= observation["total_bytes"]
        and observation["free_bytes"] * 100 >= observation["total_bytes"] * 15,
        "Root storage requires at least 4 GiB and 15 percent available space.",
    )
    docker_root = observation["docker_root_directory"]
    require(
        isinstance(docker_root, str)
        and docker_root.startswith("/")
        and docker_root != "/"
        and str(PurePosixPath(docker_root)) == docker_root
        and ".." not in PurePosixPath(docker_root).parts,
        "Use the verified canonical Docker root directory.",
    )
    volumes = observation["volumes"]
    require(
        isinstance(volumes, dict) and set(volumes) == set(OPS_VOLUMES),
        "Both explicit project named volumes are required.",
    )
    for name, (label, owner) in OPS_VOLUMES.items():
        row = volumes[name]
        require(
            isinstance(row, dict)
            and set(row)
            == {
                "driver",
                "options",
                "labels",
                "mountpoint",
                "device",
                "uid",
                "gid",
                "mode",
            },
            "Use sanitized named-volume observations.",
        )
        require(
            row["driver"] == "local"
            and row["options"] == {}
            and isinstance(row["labels"], dict)
            and row["labels"].get("com.docker.compose.project") == OPS_PROJECT
            and row["labels"].get("com.docker.compose.volume") == label
            and row["mountpoint"] == f"{docker_root}/volumes/{name}/_data"
            and row["device"] == observation["root_device"],
            "Named-volume identity, local driver and root-backed location must match.",
        )
        require(
            type(row["uid"]) is int
            and type(row["gid"]) is int
            and row["uid"] == row["gid"] == owner
            and row["mode"] == "0750",
            "Named-volume ownership and private permissions must be verified.",
        )
    require(
        all(
            observation[key] is True
            for key in ("autostart_verified", "recreate_verified", "reboot_verified")
        ),
        "Verify automatic startup and persistence after recreation and approved reboot.",
    )


def vip_preflight(observation: dict[str, Any]) -> None:
    require(
        set(observation)
        == {
            "reserved",
            "conflict_free",
            "transport",
            "multicast_verified",
            "unicast_verified",
            "fallback_reason",
            "parser_passed",
        },
        "Use the sanitized VIP observation contract.",
    )
    require(
        all(
            observation[k] is True
            for k in ("reserved", "conflict_free", "parser_passed")
        ),
        "VIP reservation, conflict check and parser evidence are required.",
    )
    if observation["transport"] == "multicast":
        require(
            observation["multicast_verified"] is True,
            "VRRP communication is unverified.",
        )
    else:
        require(
            observation["transport"] == "unicast"
            and observation["multicast_verified"] is False
            and observation["unicast_verified"] is True
            and observation["fallback_reason"] == "multicast-unavailable-verified",
            "Unicast requires observed multicast unavailability and a verified fallback.",
        )


def prepare_operations(document: dict[str, Any], *, now: datetime) -> dict[str, Any]:
    """Validate an operator's sanitized snapshot, without treating it as a live read."""
    require(now.tzinfo is not None, "Use timezone-aware observation times.")
    require(
        set(document)
        == {
            "format",
            "kind",
            "observed_at",
            "inventory_sha256",
            "protected_changes",
            "cloud_init",
            "volume",
            "replica",
            "vip",
            "security_reviewed",
        },
        "Only the reviewed, credential-free observation fields are accepted.",
    )
    require(
        type(document["format"]) is int and document["format"] == 2,
        "Unknown observation format.",
    )
    require(
        document["kind"] in ("synthetic", "operator-reviewed"),
        "Declare the observation kind.",
    )
    stamp = datetime.fromisoformat(document["observed_at"])
    require(stamp.tzinfo is not None, "Observation timestamp must include a timezone.")
    require(
        timedelta(0) <= now - stamp <= timedelta(minutes=15),
        "Stale or future observations cannot authorize a prepared operation.",
    )
    require(
        isinstance(document["inventory_sha256"], str)
        and bool(SHA.fullmatch(document["inventory_sha256"])),
        "Missing inventory digest.",
    )
    require(
        type(document["protected_changes"]) is int
        and document["protected_changes"] == 0,
        "Protected resources changed or are unverified.",
    )
    initial = document["cloud_init"]
    require(
        isinstance(initial, dict) and set(initial) == set(ROLES),
        "All five initialization observations are required.",
    )
    for row in initial.values():
        require(
            isinstance(row, dict)
            and set(row) == {"identity_verified", "state", "warning_reviewed"},
            "Invalid initialization observation.",
        )
        require(
            row["identity_verified"] is True
            and row["state"] == "done"
            and row["warning_reviewed"] is True,
            "Guest identity or initialization needs review.",
        )
    checks = (
        ("P6-storage", volume_preflight, document["volume"]),
        ("P7-replica", replica_preflight, document["replica"]),
        ("P7-vip", vip_preflight, document["vip"]),
    )
    result: dict[str, Any] = {
        "kind": document["kind"],
        "live_verified": False,
        "network_calls": 0,
        "inventory_sha256": document["inventory_sha256"],
        "steps": {},
        "operation_order": ["P3", "P4", "P5", "P6", "P7"],
        "execution_roles": {
            "reviewer": "user",
            "executor": "assistant-after-explicit-approval",
        },
        "requires_separate_user_approval": [
            "reboot",
            "terraform-apply-or-destroy",
            "production-fault",
        ],
    }
    for name, check, value in checks:
        try:
            require(isinstance(value, dict), "Missing reviewed observation.")
            check(value)
        except ValueError as error:
            result["steps"][name] = {"prepared": False, "reason": str(error)}
        else:
            result["steps"][name] = {"prepared": True}
    require(
        type(document["security_reviewed"]) is bool, "Security review must be explicit."
    )
    result["steps"]["P7-security-AI"] = {"prepared": document["security_reviewed"]}
    result["ready_for_live_review"] = document["kind"] == "operator-reviewed" and all(
        row["prepared"] for row in result["steps"].values()
    )
    # Even a complete document is never authority to run a remote mutation.
    result["execute_authorized"] = False
    return result


@dataclass
class IngressSequence:
    """One node per reviewed step; ambiguous outcomes require operator inspection."""

    expected: dict[str, str]
    candidate: dict[str, str]
    completed: list[str] = field(default_factory=list)
    active: str | None = None
    blocked: bool = False

    def __post_init__(self) -> None:
        for values in (self.expected, self.candidate):
            require(
                set(values) == set(EDGES), "Exactly two project ingresses are required."
            )
            require(
                all(isinstance(v, str) and SHA.fullmatch(v) for v in values.values()),
                "Use reviewed config hashes.",
            )
        self.expected = dict(self.expected)
        self.candidate = dict(self.candidate)

    def begin(
        self, role: str, observed: str, *, candidate_syntax_ok: bool
    ) -> dict[str, str]:
        require(
            not self.blocked and self.active is None, "An ingress step is unresolved."
        )
        require(
            len(self.completed) < 2 and role == EDGES[len(self.completed)],
            "Verify the first node before changing the second.",
        )
        require(
            observed == self.expected[role] and candidate_syntax_ok is True,
            "Configuration drift or invalid candidate.",
        )
        self.active = role
        return {
            "role": role,
            "expected_sha256": observed,
            "candidate_sha256": self.candidate[role],
        }

    def finish(
        self, role: str, *, actual: str, tls: bool, business: bool, sessions: bool
    ) -> None:
        require(
            self.active == role and not self.blocked, "No matching active ingress step."
        )
        if actual != self.candidate[role] or not all(
            value is True for value in (tls, business, sessions)
        ):
            self.blocked = True
            raise ValueError(
                "Node verification failed; restore and verify before proceeding."
            )
        self.completed.append(role)
        self.active = None

    def uncertain(self) -> None:
        self.blocked = True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observation", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    document = json.loads(args.observation.read_text(encoding="utf-8"))
    result = prepare_operations(document, now=datetime.now(timezone.utc))
    result["observation_sha256"] = hashlib.sha256(
        args.observation.read_bytes()
    ).hexdigest()
    with args.output.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


if __name__ == "__main__":
    main()
