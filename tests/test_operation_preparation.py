"""Offline observations must not turn into authority to mutate cloud resources."""

import copy
from datetime import datetime, timedelta, timezone

import pytest

from deploy.remote.operations import (
    EDGES,
    FILTERS,
    ROLES,
    IngressSequence,
    prepare_operations,
    replica_preflight,
    vip_preflight,
    volume_preflight,
)

NOW = datetime(2026, 12, 3, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def observation():
    return {
        "format": 2,
        "kind": "synthetic",
        "observed_at": NOW.isoformat(),
        "inventory_sha256": "a" * 64,
        "protected_changes": 0,
        "cloud_init": {
            role: {"identity_verified": True, "state": "done", "warning_reviewed": True}
            for role in ROLES
        },
        "volume": {
            "hostname": "campus-meals-ops-01",
            "backend": "docker-named-volumes-v1",
            "root_device": "252:0",
            "data_device": "252:0",
            "data_directory": "/srv/campus-meals-data",
            "docker_root_directory": "/var/lib/docker",
            "free_bytes": 8 * 1024**3,
            "total_bytes": 20 * 1024**3,
            "paths_unredirected": True,
            "backups_private": True,
            "volumes": {
                "campus-meals-observe-" + service: {
                    "driver": "local",
                    "options": {},
                    "labels": {
                        "com.docker.compose.project": "campus-meals-observe",
                        "com.docker.compose.volume": service + "_data",
                    },
                    "mountpoint": "/var/lib/docker/volumes/campus-meals-observe-"
                    + service
                    + "/_data",
                    "device": "252:0",
                    "uid": owner,
                    "gid": owner,
                    "mode": "0750",
                }
                for service, owner in (("prometheus", 65534), ("grafana", 472))
            },
            "autostart_verified": True,
            "recreate_verified": True,
            "reboot_verified": True,
        },
        "replica": {
            "filters": list(FILTERS),
            "read_only": True,
            "io_running": True,
            "sql_running": True,
            "grants_scoped": True,
        },
        "vip": {
            "reserved": True,
            "conflict_free": True,
            "transport": "multicast",
            "multicast_verified": True,
            "unicast_verified": False,
            "fallback_reason": "",
            "parser_passed": True,
        },
        "security_reviewed": True,
    }


def test_complete_synthetic_observation_never_authorizes_execution(observation):
    before = copy.deepcopy(observation)
    result = prepare_operations(observation, now=NOW)
    assert not result["execute_authorized"] and not result["live_verified"]
    assert not result["ready_for_live_review"]
    assert result["network_calls"] == 0
    assert observation == before


def test_operator_document_only_allows_further_review(observation):
    observation["kind"] = "operator-reviewed"
    result = prepare_operations(observation, now=NOW)
    assert result["ready_for_live_review"] and not result["execute_authorized"]
    assert result["network_calls"] == 0 and not result["live_verified"]
    assert result["execution_roles"] == {
        "reviewer": "user",
        "executor": "assistant-after-explicit-approval",
    }
    assert set(result["requires_separate_user_approval"]) == {
        "reboot",
        "terraform-apply-or-destroy",
        "production-fault",
    }


def test_legacy_disk_observation_cannot_be_silently_accepted(observation):
    observation["format"] = 1
    with pytest.raises(ValueError, match="format"):
        prepare_operations(observation, now=NOW)
    observation["format"] = 2
    observation["volume"]["uuid"] = "12345678-1234-1234-1234-123456789abc"
    with pytest.raises(ValueError, match="contract"):
        volume_preflight(observation["volume"])


@pytest.mark.parametrize("seconds", [-1, 901])
def test_future_or_stale_observation_is_rejected(observation, seconds):
    observation["observed_at"] = (NOW - timedelta(seconds=seconds)).isoformat()
    with pytest.raises(ValueError, match="Stale or future"):
        prepare_operations(observation, now=NOW)


@pytest.mark.parametrize("value", [1, -1, True, None])
def test_protected_change_count_must_be_explicit_zero(observation, value):
    observation["protected_changes"] = value
    with pytest.raises(ValueError, match="Protected"):
        prepare_operations(observation, now=NOW)


def test_unknown_fields_and_missing_guest_cannot_be_ignored(observation):
    observation["secret"] = "do-not-publish"
    with pytest.raises(ValueError, match="credential-free"):
        prepare_operations(observation, now=NOW)
    del observation["secret"]
    del observation["cloud_init"]["db-replica"]
    with pytest.raises(ValueError, match="five"):
        prepare_operations(observation, now=NOW)


@pytest.mark.parametrize(
    "key,value",
    [
        ("hostname", "campus-meals-db-primary"),
        ("backend", "ext4-dedicated"),
        ("data_device", "252:16"),
        ("root_device", "not-a-device"),
        ("data_directory", "/srv/another-project"),
        ("docker_root_directory", "/var/lib/docker/../other"),
        ("docker_root_directory", "/var//lib/docker"),
        ("free_bytes", 4 * 1024**3 - 1),
        ("free_bytes", True),
        ("total_bytes", 100 * 1024**3),
        ("paths_unredirected", False),
        ("backups_private", False),
        ("volumes", {}),
        ("autostart_verified", False),
        ("recreate_verified", False),
        ("reboot_verified", False),
    ],
)
def test_wrong_or_unverified_volume_blocks_dependent_work(observation, key, value):
    observation["volume"][key] = value
    with pytest.raises(ValueError):
        volume_preflight(observation["volume"])
    result = prepare_operations(observation, now=NOW)
    assert not result["steps"]["P6-storage"]["prepared"]


@pytest.mark.parametrize(
    "key,value",
    [
        ("driver", "nfs"),
        ("options", {"device": "/srv/other-project", "type": "none", "o": "bind"}),
        ("labels", {"com.docker.compose.project": "other-project"}),
        ("mountpoint", "/var/lib/docker/volumes/unreviewed/_data"),
        ("device", "252:16"),
        ("uid", 0),
        ("gid", 0),
        ("mode", "0777"),
    ],
)
def test_foreign_or_unprotected_named_volume_is_rejected(observation, key, value):
    observation["volume"]["volumes"]["campus-meals-observe-grafana"][key] = value
    with pytest.raises(ValueError):
        volume_preflight(observation["volume"])


def test_root_capacity_floor_and_ratio_are_both_required(observation):
    storage = observation["volume"]
    storage["free_bytes"] = 4 * 1024**3
    volume_preflight(storage)
    storage["total_bytes"] = 32 * 1024**3
    with pytest.raises(ValueError, match="15 percent"):
        volume_preflight(storage)
    storage["free_bytes"] = 6 * 1024**3
    volume_preflight(storage)


@pytest.mark.parametrize(
    "filters", [[FILTERS[0]], ["campus_meals.%", "campus_meals_bench.%"], ["%"]]
)
def test_replica_mismatch_is_rejected_without_provisioning(observation, filters):
    observation["replica"]["filters"] = filters
    before = copy.deepcopy(observation)
    with pytest.raises(ValueError, match="separately reviewed migration"):
        replica_preflight(observation["replica"])
    assert observation == before


@pytest.mark.parametrize(
    "key", ["read_only", "io_running", "sql_running", "grants_scoped"]
)
def test_replica_and_grants_must_all_be_ready(observation, key):
    observation["replica"][key] = False
    with pytest.raises(ValueError, match="not ready"):
        replica_preflight(observation["replica"])


def test_no_ping_response_does_not_establish_vip_reservation(observation):
    observation["vip"]["reserved"] = False
    with pytest.raises(ValueError, match="reservation"):
        vip_preflight(observation["vip"])


def test_unicast_needs_verified_fallback_reason(observation):
    row = observation["vip"]
    row["transport"] = "unicast"
    row["unicast_verified"] = True
    with pytest.raises(ValueError, match="Unicast"):
        vip_preflight(row)
    row["multicast_verified"] = False
    row["fallback_reason"] = "multicast-unavailable-verified"
    vip_preflight(row)


def sequence():
    return IngressSequence(
        dict.fromkeys(EDGES, "a" * 64), dict.fromkeys(EDGES, "b" * 64)
    )


def test_second_ingress_waits_for_first_business_and_tls_checks():
    rollout = sequence()
    with pytest.raises(ValueError, match="first node"):
        rollout.begin(EDGES[1], "a" * 64, candidate_syntax_ok=True)
    rollout.begin(EDGES[0], "a" * 64, candidate_syntax_ok=True)
    with pytest.raises(ValueError, match="unresolved"):
        rollout.begin(EDGES[1], "a" * 64, candidate_syntax_ok=True)
    rollout.finish(EDGES[0], actual="b" * 64, tls=True, business=True, sessions=True)
    rollout.begin(EDGES[1], "a" * 64, candidate_syntax_ok=True)
    rollout.finish(EDGES[1], actual="b" * 64, tls=True, business=True, sessions=True)
    assert rollout.completed == list(EDGES)


@pytest.mark.parametrize("field", ["tls", "business", "sessions"])
def test_failed_node_verification_keeps_next_node_untouched(field):
    rollout = sequence()
    rollout.begin(EDGES[0], "a" * 64, candidate_syntax_ok=True)
    checks = {"tls": True, "business": True, "sessions": True}
    checks[field] = False
    with pytest.raises(ValueError, match="verification failed"):
        rollout.finish(EDGES[0], actual="b" * 64, **checks)
    assert rollout.completed == [] and rollout.blocked
    with pytest.raises(ValueError):
        rollout.begin(EDGES[1], "a" * 64, candidate_syntax_ok=True)


def test_ambiguous_node_result_does_not_advance_or_retry():
    rollout = sequence()
    rollout.begin(EDGES[0], "a" * 64, candidate_syntax_ok=True)
    rollout.uncertain()
    with pytest.raises(ValueError, match="unresolved"):
        rollout.begin(EDGES[0], "a" * 64, candidate_syntax_ok=True)


@pytest.mark.parametrize("digest,syntax", [("c" * 64, True), ("a" * 64, False)])
def test_ingress_drift_or_invalid_candidate_is_rejected(digest, syntax):
    rollout = sequence()
    with pytest.raises(ValueError, match="drift"):
        rollout.begin(EDGES[0], digest, candidate_syntax_ok=syntax)
    assert rollout.active is None
