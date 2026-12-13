"""Reject incomplete or mislabeled rehearsal evidence without invoking Docker."""

from copy import deepcopy

import pytest

from deploy.p8.timing_manifest import APPS, Refused
from scenarios.local_drill import GATES, audit, validate_ids, validate_routes


def hits(size):
    return {name: {app: 60 // size for app in APPS[-size:]} for name in GATES}


def test_routes():
    validate_routes(hits(3), 3)
    validate_routes(hits(2), 2)
    with pytest.raises(Refused):
        validate_routes(hits(3), 2)
    with pytest.raises(Refused):
        validate_routes(hits(2), 3)
    raw = hits(2)
    raw[GATES[0]][APPS[-1]] -= 1
    with pytest.raises(Refused):
        validate_routes(raw, 2)


@pytest.mark.parametrize("rows", [[0, 1], [False, 1], [1, 1], [1, 2, 3], ["one", 2]])
def test_acknowledgements(rows):
    with pytest.raises(Refused):
        validate_ids(rows, 2)


def synthetic():
    steps = [
        "snapshot_start",
        "snapshot_finish",
        "impact",
        "both_blocked",
        "restored",
        "replication",
        "reopened",
        "checked",
        "backup_verified",
    ]
    before = list(range(1, 11))
    after = list(range(13, 23))
    return dict(
        scope="internal-docker",
        cloud_mutations=0,
        cleanup=True,
        work_unchanged=True,
        preserved_source=True,
        primary_replica_match=True,
        violations=0,
        source_rows=66,
        work_rows=66,
        routes=[hits(3), hits(2), hits(3)],
        readiness=[{g: {app: 4 for app in APPS} for g in GATES} for _ in range(2)],
        transitions=[{g: 6 for g in GATES} for _ in range(2)],
        seed=dict(
            accepted=before,
            collected=5,
            cancelled=5,
            replays=10,
            corners=["51장국밥", "경성카츠", "포포 420", "광뚝", "비비고고"],
        ),
        after=dict(accepted=[11, 12], replays=2, cancelled=2),
        recover=dict(accepted=after, replays=10, cancelled=10),
        restored_ids=before,
        omitted=[11, 12],
        final_ids=before + after,
        db_counts=[20, 20, 50, 5, 15],
        source_counts=[12, 12, 34, 5, 7],
        elapsed_ms={k: 10 * i for i, k in enumerate(steps, 1)},
        rpo_ms=20,
        rto_ms=50,
        missing_orders=2,
        post_backup_verified=True,
        first_digest_matches=True,
        source_detached=True,
        replica_io_sql=True,
    )


@pytest.mark.parametrize(
    "change",
    [
        dict(scope="cloud"),
        dict(cloud_mutations=1),
        dict(cleanup=False),
        dict(preserved_source=False),
        dict(work_unchanged=False),
        dict(primary_replica_match=False),
        dict(violations=1),
        dict(source_rows=0),
        dict(work_rows=0),
        dict(routes=[hits(3), hits(3), hits(3)]),
        dict(transitions=[{GATES[0]: 9}] * 2),
        dict(readiness=[]),
        dict(readiness=[{g: {"unready": 12} for g in GATES}] * 2),
        dict(readiness=[hits(3)] * 2),
        dict(readiness=[{g: {app: 6 for app in APPS[1:]} for g in GATES}] * 2),
        dict(omitted=[11]),
        dict(restored_ids=[]),
        dict(final_ids=[]),
        dict(rpo_ms=19),
        dict(rto_ms=12),
        dict(missing_orders=0),
        dict(post_backup_verified=False),
        dict(source_detached=False),
        dict(replica_io_sql=False),
        dict(first_digest_matches=False),
    ],
)
def test_verify(change):
    data = synthetic()
    audit(data)
    with pytest.raises(Refused):
        audit({**data, **change})


def test_prevent_id_reuse_and_wrong_clock():
    data = synthetic()
    bad = deepcopy(data)
    bad["recover"]["accepted"][0] = 12
    with pytest.raises(Refused):
        audit(bad)
    data["elapsed_ms"]["restored"] = 1
    with pytest.raises(Refused):
        audit(data)
