"""Recalculate the submitted outage evidence offline. No Docker, credentials or requests."""

from __future__ import annotations

import csv
import hashlib
import itertools
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
EV = ROOT / "evidence/final"
REBOOT = ROOT / "evidence/ops-reboot-20261209"
Record = dict[str, Any]


def read(p: Path) -> Record:
    return dict(json.loads(p.read_bytes()))


def stamp(s: str) -> datetime:
    result = datetime.fromisoformat(s)
    assert result.tzinfo is not None
    return result


def continuity(file: Path, times: Record, summary: Record) -> dict[str, int]:
    with file.open(encoding="utf-8", newline="") as src:
        rows = list(csv.DictReader(src))
    at = [stamp(r["utc"]) for r in rows]
    assert len(set(at)) == len(rows) == summary["https_observations"] == 254
    assert at == sorted(at)
    assert summary["https_failed_observations"] == 0
    assert all(
        r["ready_a"] == r["ready_b"] == "200" and r["tls_verified"] == "1" for r in rows
    )
    assert sum(int(r["additional_get_200"]) for r in rows) == 4
    assert all(int(r["additional_get_200"]) == 0 for r in rows[1:])
    start = stamp(times["requested_utc"])
    ssh = stamp(times["first_new_boot_ssh_observation_utc"])
    done = stamp(times["data_and_services_verified_utc"])
    assert at[0] < start < ssh < done < at[-1]
    a = sum(start <= t <= ssh for t in at)
    b = sum(start <= t <= done for t in at)
    assert (a, b) == (11, 17)
    return dict(
        rounds=len(rows), ready_gets=2 * len(rows), through_ssh=a, through_checks=b
    )


def validate_case(item: Record, i: int, ref: Record) -> None:
    expected = ["edge1"] + ({5: ["app1"], 6: ["edge2"]}.get(i, []))
    assert item["index"] == i and item["stop"] == expected
    times = [
        stamp(item[x])
        for x in [
            "start_utc",
            "probe_utc",
            "observed_utc",
            "restarted_utc",
            "complete_utc",
        ]
    ]
    assert times == sorted(times) and len(set(times)) == len(times)
    for k in ("preflight", "health"):
        assert item[k] == dict(both_apps=True, both_edges=True, sessions=True)
    rec = item["http"]
    assert rec["result"] == [201] + [200] * 9 and rec["order"] == i + 1
    assert rec["staff_read"] and rec["sessions"]
    assert rec["apps"] == (["app2"] if i == 5 else ["app1", "app2"])
    assert rec["path"] == ("edge1" if i == 6 else "edge2")
    assert rec["first_failed_connections"] == int(i < 6)
    assert rec["total_failed_connections"] == 10 * int(i < 6)
    for seq in (rec["ended_ns"], rec["observed_unix_ns"]):
        assert len(seq) == 10 and 0 < seq[0] and seq == sorted(set(seq))
    assert item["through_ten_ns"] < 90_000_000_000
    assert 0 < item["down_ns"] <= item["before_probe_ns"]
    assert item["through_ten_ns"] >= item["before_probe_ns"] + rec["ended_ns"][-1]
    assert ("closed" in item) == (i == 6)
    if i == 6:
        block = item["closed"]
        assert block["accepted"] is False and block["ledger_unchanged"] is True
        assert (
            block["failed_connections"] == 2 and 0 < block["failed_ns"] < 18_000_000_000
        )
        assert times[0] < stamp(item["restart_first_utc"]) < times[1]
    assert item["ledger"]["campus_meals_bench"] == ref["campus_meals_bench"]
    db = item["ledger"]["campus_meals"]
    assert db["orders"] == db["requests"] == i + 1 and db["used"] == i
    assert db["tables"] == 8 and db["events"] == i + 5 and db["sessions"] == 2
    assert re.fullmatch("[a-f0-9]{64}", db["sha256"])


def verify(data: Record) -> None:
    if not __debug__:
        raise ValueError("run without -O")
    assert (
        data["deployment"] == "isolated local Docker"
        and data["production_mutations"] == 0
    )
    for kind, file in [("client", "client.py"), ("driver", "drill.py")]:
        assert (
            data["sources"][kind]
            == hashlib.sha256(Path(__file__).with_name(file).read_bytes()).hexdigest()
        )
    prev = read(EV / "local-stack.json")
    for k in ("create", "no-op", "delete"):
        item = data["plans"][k]
        assert (
            item["action"] == k
            and item["targets"] == prev["targets"]
            and len(item["targets"]) == 12
        )
        assert item["changes"] == item["drift"] == item["replacements"] == 0
        assert item["source"] == prev["source_sha256"]
        assert re.fullmatch("[a-f0-9]{64}", item["sha256"])
    plans = data["plans"]
    assert plans["delete"]["identities"] == plans["no-op"]["identities"]
    start = stamp(plans["create"]["utc"])
    end = stamp(plans["delete"]["utc"])
    assert start < stamp(plans["no-op"]["utc"]) < stamp(data["cases"][0]["start_utc"])
    assert data["restore"]["ledger_verified"] and data["restore"]["exact_ips"]
    assert data["archive"]["checked_plaintext"] and data["archive"]["tamper_blocked"]
    assert (
        data["archive"]["unchanged"]
        and data["archive"]["ledger"] == data["cases"][-1]["ledger"]
    )
    assert data["initial"]["campus_meals"]["orders"] == 2
    assert data["initial"]["campus_meals_bench"]["orders"] == 0
    assert len(data["cases"]) == 5
    last = start
    for i, item in enumerate(data["cases"], 2):
        validate_case(item, i, data["initial"])
        assert last < stamp(item["start_utc"])
        last = stamp(item["complete_utc"])
    assert last < stamp(data["restore"]["utc"]) < stamp(data["archive"]["utc"]) < end
    rows = data["gates"]["table"]
    assert (
        len(rows) == 32
        and data["gates"]["allowed"] == 1
        and not data["gates"]["real_promotion"]
    )
    for r, case in zip(rows, itertools.product([0, 1], repeat=5), strict=True):
        assert r["inputs"] == list(case) and r["allowed"] == (case == (1, 0, 1, 1, 1))
    retired = data["retirement"]
    if retired["executed"]:
        assert retired["approved_after_plan"] and retired["managed_after"] == 0
        assert retired["plan"] == plans["delete"]["sha256"]
        assert end < stamp(retired["started_utc"]) < stamp(retired["utc"])
        assert retired["prior_resources_equal"] is True
    else:
        assert retired == {"executed": False}
    assert (
        continuity(
            EV / "ops-continuity.csv",
            read(REBOOT / "reboot-timing.json"),
            read(REBOOT / "verification-summary.json"),
        )
        == data["ops"]
    )
    print(
        "PASS 5 cases, 7 orders, 6 consumed, 254 HTTPS rounds, 32 promotion decisions"
    )
    print("Recorded local cleanup:", retired["executed"])


if __name__ == "__main__":
    verify(read(EV / "availability-checks.json"))
