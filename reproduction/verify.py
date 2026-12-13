"""Offline checks for the redacted lab receipts. Does not call Terraform or Docker."""

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE.parent / "evidence" / "final"


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_lab(report: dict[str, Any]) -> None:
    baseline = report["protected"]
    check(
        baseline
        == {
            "vm_delta": 0,
            "volumes": 14,
            "networks": 3,
            "public_ips": 2,
            "rules": 8,
            "egress": 7,
        },
        "baseline",
    )
    check(
        report["project_vms"] == 7 and report["production_state_digest_equal"] is True,
        "protected scope",
    )
    files = report["source_manifest"]
    src = {item["path"]: item["sha256"] for item in files}
    check(len(src) == len(files), "duplicate file")
    check(
        set(src)
        == {
            "main.tf",
            "credentials.tf",
            "terraform.tfvars.example",
            ".terraform.lock.hcl",
            "tests/repro.tftest.hcl",
            "guest/probe.py",
            "guest/report.py",
            "guest/repro.service",
            "guest/repro-check.service",
        },
        "source paths",
    )
    check(all(sha(HERE / "terraform" / n) == v for n, v in src.items()), "source bytes")
    check(
        hashlib.sha256(json.dumps(src, sort_keys=True).encode()).hexdigest()
        == report["source_sha256"],
        "source manifest",
    )
    one, two = report["cycles"]
    check(
        one["plans"][0]["guest_payload_sha256"]
        == two["plans"][0]["guest_payload_sha256"],
        "payload",
    )
    check(
        all(
            one["identity_digest"][k] != two["identity_digest"][k]
            for k in ("vms", "networks", "volumes")
        ),
        "recreated identities",
    )
    check(
        one["console"]["boot_sha256_prefix"] != two["console"]["boot_sha256_prefix"],
        "boot",
    )
    used = one["plans"][0]["pre"]["used"]
    check(used["vm_delta"] == 0, "initial VM usage delta")
    extra = {
        "cpu": 1,
        "memory": 2048,
        "primarystorage": 20,
        "vm_delta": 1,
        "network": 1,
        "volume": 1,
        "ip": 1,
    }
    active = {
        k: v + int(k in ("vm_delta", "volumes", "networks", "public_ips"))
        for k, v in baseline.items()
    }
    seen = set()
    last = None
    for idx, cycle in enumerate((one, two), 1):
        check(
            cycle["cycle"] == idx and cycle["empty_lab_state"] is True,
            "cycle and state",
        )
        create, idle, drop = cycle["plans"]
        check(drop["operator_approved_after_plan"] is True, "approval record")
        for plan, action in zip(
            (create, idle, drop), ("create", "no-op", "delete"), strict=True
        ):
            check(
                plan["actions"]
                == {
                    "cloudstack_instance.lab": action,
                    "cloudstack_network.lab": action,
                },
                "planned targets",
            )
            check(
                all(
                    plan[k] == 0
                    for k in ("drift", "protected", "replacements", "updates")
                ),
                "plan scope",
            )
            check(
                bool(re.fullmatch("[0-9a-f]{64}", plan["sha256"]))
                and plan["sha256"] not in seen,
                "distinct plan",
            )
            seen.add(plan["sha256"])
            stamp = datetime.fromisoformat(plan["utc"])
            check(last is None or last < stamp, "chronology")
            last = stamp
            if action != "no-op":
                begin, end = map(datetime.fromisoformat, (plan["start"], plan["end"]))
                check(
                    stamp <= begin < end
                    and abs((end - begin).total_seconds() - plan["elapsed_s"]) < 0.1,
                    "duration",
                )
                last = end
        for snap, running in (
            (create["pre"], False),
            (cycle["live"], True),
            (drop["pre"], True),
            (cycle["returned"], False),
        ):
            check(
                snap["existing_changed"] == snap["existing_missing"] == 0,
                "protected inventory",
            )
            check(snap["total"] == (active if running else baseline), "resource count")
            check(
                snap["used"] == {k: used[k] + int(running) * extra[k] for k in extra},
                "usage",
            )
        check(
            last is not None
            and last <= datetime.fromisoformat(cycle["returned"]["utc"]),
            "release verification",
        )
        last = datetime.fromisoformat(cycle["returned"]["utc"])
        shot = cycle["console"]
        name = f"repro-console-{idx}.png"
        check(
            shot["file"] == name and sha(EVIDENCE / name) == shot["sha256"], "capture"
        )
        expected = dict(
            status="PASS",
            healthz=200,
            menu=200,
            order=201,
            retry=200,
            empty=409,
            stock=0,
            orders=1,
        )
        check(
            shot["cloud_init_done"] is True
            and all(shot[k] == v for k, v in expected.items()),
            "console transcription",
        )


def verify_switch(report: dict[str, Any]) -> None:
    keys = report["code_sha256"]
    check(
        set(keys) == {"promotion.py", "verify-promotion.sh"}
        and all(sha(HERE / n) == v for n, v in keys.items()),
        "switch harness",
    )
    first, *runs = report["attempts"]
    check(first["status"] == "STOP" and len(runs) >= 2, "failure and retests")
    for trial in runs:
        check(
            trial["status"] == "PASS" and trial["old_primary_denied"] == 1290,
            "primary read-only",
        )
        check(
            all(
                trial[k] is True
                for k in (
                    "positions_equal",
                    "session_preserved",
                    "writer_stopped_and_unreachable",
                    "prior_replica_read_only",
                )
            ),
            "fencing and catchup",
        )
        check(
            trial["confirmed_lost"] == 0
            and trial["confirmed_before"] == 1
            and trial["verified_tables"] == 8,
            "ledger",
        )
        check(
            trial["http_codes"] == [201, 200, 201, 200]
            and 0 <= trial["sync_s"] <= trial["fence_to_new_201_s"],
            "retry and timing",
        )
        check(
            trial["final"]
            == dict(
                orders=2, requests=2, events=2, sessions=1, supply=30, remaining=28
            ),
            "inventory",
        )


if __name__ == "__main__":
    verify_lab(json.loads((EVIDENCE / "reproduction.json").read_bytes()))
    verify_switch(json.loads((EVIDENCE / "promotion.json").read_bytes()))
    print(
        "PASS 2 isolated lab cycles, inventory and hashes, local promotion and ledger"
    )
    print(
        "Compare the two console images visually. This checks records, not the live cloud."
    )
