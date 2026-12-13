"""Recheck the public run summary in an extracted submission. No engine or credentials."""

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "evidence/final/local-stack.json"
DB = "campus_meals"
BENCH = DB + "_bench"

# Exact run-time and submission digests for the two renamed catalog inputs.
CATALOG_DIGESTS = {
    "app/data/active-corners.json": (
        "c8eb9c1ec5f978c92990d9f7eb0528d8abf42110da1a2d2d6de4108ce7abacf5",
        "a950ef2febaaf62f8dc31575cdba73c11d38804e659839e1a87075601423ed25",
        1,
    ),
    "app/data/jukjeon-menus.csv": (
        "85e85fbeccf6504c15f89b223557c598042ab29f56208c8e2484ad559b7f7868",
        "61dda39c786e23b66287b00c7ce9c68780e7036b2bf6c2426d6696b1b4ea7339",
        19,
    ),
}


def verify_input(rel: str, data: bytes, signature: str) -> None:
    """Reconstruct the measured input in memory only for the archived run."""
    entry = CATALOG_DIGESTS.get(rel)
    if entry and signature == entry[0]:
        label = "포포 420".encode()
        assert hashlib.sha256(data).hexdigest() == entry[1]
        assert data.count(label) == entry[2]
        data = data.replace(label, label.replace(b" ", b""))
    assert hashlib.sha256(data).hexdigest() == signature


def check(report: dict[str, Any]) -> None:
    if not __debug__:
        raise ValueError("run without -O")
    names = {
        "writer",
        "follower",
        "app1",
        "app2",
        "standby",
        "cache",
        "edge1",
        "edge2",
        "probe",
    }
    targets = {f'docker_container.node["{k}"]' for k in names} | {
        "docker_network.private",
        'docker_volume.data["writer"]',
        'docker_volume.data["follower"]',
    }
    assert report["targets"] == sorted(targets)
    assert report["scope"] == "isolated local Docker"
    files = report["configuration"]
    assert {
        "main.tf",
        "edge.conf",
        ".terraform.lock.hcl",
        "check/promotion.py",
        "app/schema.sql",
    } <= set(files)
    for rel, sig in files.items():
        path = (
            ROOT / rel
            if rel.startswith("app/")
            else ROOT / "reproduction/promotion.py"
            if rel == "check/promotion.py"
            else Path(__file__).parent / rel
        )
        assert path.resolve().is_relative_to(ROOT)
        verify_input(rel, path.read_bytes(), sig)
    src = hashlib.sha256(
        json.dumps(files, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()
    assert report["source_sha256"] == src
    assert (
        report["first_attempt"]["created"] == 11
        and report["first_attempt"]["exit"] == 1
    )
    assert (
        report["repair"]["create"] == ["cache"] and report["repair"]["unchanged"] == 11
    )
    assert report["repair"]["source_sha256"] == src
    plans = report["plans"]
    assert [p["action"] for p in plans] == ["create", "no-op", "delete"] * 2
    assert len({p["sha256"] for p in plans}) == 6
    for i, p in enumerate(plans):
        assert p["targets"] == sorted(targets)
        assert re.fullmatch("[a-f0-9]{64}", p["sha256"])
        assert p["changes"] == p["replacements"] == p["drift"] == 0
        if i > 0:
            assert p["source"] == src
            assert datetime.fromisoformat(p["utc"]) > datetime.fromisoformat(
                plans[i - 1]["utc"]
            )
    assert (
        plans[1]["identities"]
        == plans[2]["identities"]
        != plans[4]["identities"]
        == plans[5]["identities"]
    )
    assert report["new_ids"] == {"containers": 9, "network": 1}
    assert report["second_create_s"] > 0
    assert report["after_first_delete"] == 0
    first, second = report["first"], report["second"]
    archive = first["archive"]
    assert (
        archive["checked_plaintext"]
        and archive["tamper_blocked"]
        and archive["unchanged"]
    )
    assert first["workflow"]["ledger"] == archive["ledger"] == second["restored"]
    assert sum(row["tables"] for row in second["restored"].values()) == 16
    assert second["restore_through_workflow_s"] >= second["restore_into_two_s"] > 0
    for run in (first, second):
        flow = run["workflow"]
        assert flow["apps"] == ["app1", "app2"] and flow["edges"] == 2
        assert flow["student"] and flow["staff"] and flow["cache"] == "HIT"
        assert flow["states"]["1"] == "CANCELLED" and flow["states"]["2"] == "PICKED_UP"
        assert (
            flow["new_order"] == 201
            and flow["retry"] == 200
            and flow["menu_corners"] == 5
        )
    assert second["workflow"]["states"]["3"] == "PLACED"
    faults = report["faults"]
    for kind in ("app", "cache", "edge"):
        trial = faults[kind]
        assert trial["ledger_verified"] and trial["result"]["retry"] == 200
        assert trial["recovery"]["cache"] == "HIT" and trial["stop_through_check_s"] > 0
    assert (
        faults["edge"]["result"]["fallback"] == "edge2"
        and faults["app"]["result"]["remaining"] == "app2"
    )
    assert (
        faults["cache"]["result"]["cache"] == ""
        and faults["cache_regression"]["result"]["cache"] == "BYPASS"
    )
    assert faults["cache_regression"]["unchanged"]
    lag = faults["lag"]
    assert lag["lag_refused"] and lag["live_writer_refused"] and lag["offset_match"]
    assert lag["confirmed"] == 4 and faults["promoted"]["upper_s"] > 0
    promoted = faults["promoted"]["checks"]
    assert (
        promoted["old_unreachable"]
        and promoted["refenced"]
        and promoted["all_confirmed"]
    )
    assert (
        promoted["session"]
        and promoted["primary_http"] == 503
        and promoted["new_order_confirmed"]
    )
    hand = faults["handback"]
    assert (
        hand["forward_sync"]
        and hand["reverse_sync"]
        and hand["temporary_grant_removed"]
    )
    assert hand["http"] == promoted["http"] == [200, 201, 200]
    assert hand["after"] == report["final"]["after"]
    assert report["final"]["changes"] == report["final"]["drift"] == 0
    assert report["interfaces"]["mac_only"] == 4 and report["interfaces"]["state_only"]
    for count, ledger in enumerate(
        [
            archive["ledger"],
            second["workflow"]["ledger"],
            lag["ledger"],
            promoted["after"],
            hand["after"],
        ],
        2,
    ):
        assert ledger[DB]["orders"] == ledger[DB]["requests"] == count
        assert ledger[DB]["used"] == count - 1 and ledger[DB]["events"] == count + 4
        assert (
            ledger[BENCH] == archive["ledger"][BENCH] and ledger[BENCH]["orders"] == 0
        )
    assert (
        report["cloud"]["before"]
        == report["cloud"]["after"]
        == dict(vm_delta=0, volumes=14, networks=3, public_ips=2, rules=8, egress=7)
    )
    assert report["cloud"]["project"] == 7
    assert report["cloud"]["diff"] == 0
    retirement = report["retired"]
    assert retirement["managed"] == 0 and retirement["protected_equal"]
    assert (
        retirement["local_archive_retained"]
        and not retirement["private_inputs_in_archive"]
    )
    assert retirement["external_files_removed"] == 0
    assert len(report["deletions"]) == 2
    builds = report["test_builds"]
    assert len(builds) == 2
    for item in builds:
        a, b = item["previous"], item["current"]
        assert a["manifest"] == b["manifest"] and a["config"] == b["config"]
        assert (
            a["attestation manifest"] != b["attestation manifest"]
            and a["manifest list"] != b["manifest list"]
        )
    for i, rec in enumerate(report["deletions"]):
        assert rec["approved_after_plan"] and rec["plan"] == plans[3 * i + 2]["sha256"]
        assert not rec["ids"] and rec["apply_s"] > 0
        assert (
            datetime.fromisoformat(plans[3 * i + 2]["utc"])
            < datetime.fromisoformat(rec["started"])
            < datetime.fromisoformat(rec["utc"])
        )


if __name__ == "__main__":
    saved = json.loads(EVIDENCE.read_bytes())
    check(saved)
    print(
        "Records verified: 12 local objects, 16 restored tables, 6 orders, zero inventory errors"
    )
    print("Verified actual local deletion count:", len(saved["deletions"]))
    print("Offline arithmetic and source checks only. No cloud request or replay.")
