"""Bounded availability rehearsal. Requires a reviewed new first-generation local lab."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from reproduction.availability.client import decisions
from reproduction.local_stack.experiment import backup, probe
from reproduction.local_stack.lifecycle import (
    HOME,
    LABEL,
    Lab,
    Record,
    digest,
    docker,
    invoke,
    packed,
    read,
    safe,
    save,
    utc,
    validate,
)

HERE = Path(__file__).resolve().parent
CASES = {
    2: ("edge1",),
    3: ("edge1",),
    4: ("edge1",),
    5: ("edge1", "app1"),
    6: ("edge1", "edge2"),
}
LAUNCH = """
import json,sys,tempfile,runpy
from pathlib import Path
with tempfile.TemporaryDirectory(dir="/dev/shm") as path:
    code=json.load(sys.stdin)
    for name in ("live_guest.py","check.py"):
        Path(path,name).write_text(code[name],encoding="utf8")
    sys.path.insert(0,path)
    runpy.run_path(str(Path(path,"check.py")),run_name="__main__")
"""


def call(box: Lab, mode: str, index: int) -> Record:
    assert mode in {"normal", "closed", "edge", "pair", "return"}
    payload = {
        "live_guest.py": (HOME / "guest.py").read_text("utf8"),
        "check.py": (HERE / "client.py").read_text("utf8"),
    }
    identity = box.inspect("probe")["Id"]
    out = invoke(
        "docker",
        "exec",
        "-i",
        identity,
        "python",
        "-B",
        "-c",
        LAUNCH,
        mode,
        str(index),
        data=packed(payload),
        timeout=38,
    )
    return dict(json.loads(out))


def healthy(box: Lab) -> Record:
    for attempt in range(6):
        try:
            return call(box, "normal", 0)
        except RuntimeError:
            if attempt == 5:
                raise
            time.sleep(1)
    raise TimeoutError("probe")


def inspect_target(box: Lab, role: str) -> str:
    assert role in {"edge1", "edge2", "app1"}
    obj = box.inspect(role)
    assert obj["HostConfig"]["RestartPolicy"]["Name"] in {"no", ""}
    assert obj["State"]["Running"]
    return str(obj["Id"])


def running(box: Lab, role: str, identity: str) -> bool:
    assert role in {"edge1", "edge2", "app1"}
    assert identity == box.ids()[f'docker_container.node["{role}"]']
    item = json.loads(docker("container", "inspect", identity))[0]
    assert item["Config"]["Labels"][LABEL] == box.name
    assert item["Name"] == "/" + box.name + "-" + role
    return bool(item["State"]["Running"])


def restart(box: Lab, role: str, identity: str) -> None:
    if not running(box, role, identity):
        docker("start", identity)
    assert running(box, role, identity)


def validate_ledger(base: Record, now: Record, count: int) -> None:
    db = now["campus_meals"]
    assert now["campus_meals_bench"] == base["campus_meals_bench"]
    assert db["orders"] == db["requests"] == count
    assert db["used"] == count - 1 and db["events"] == count + 4
    assert db["sessions"] == 2


def exercise(box: Lab, index: int) -> None:
    assert index in CASES and (box.d / "1-no-op.json").is_file()
    assert not (box.d / "1-delete.tfplan").exists()
    path = box.d / f"case-{index}.json"
    assert not path.exists()
    before = read(box.d / "first.json")["ledger"]
    if index > 2:
        before = read(box.d / f"case-{index - 1}.json")["ledger"]
    box.verify(True)
    assert before == probe(box, "compare")
    validate_ledger(before, before, index)
    normal = healthy(box)
    controls = {name: inspect_target(box, name) for name in CASES[index]}
    label = "edge" if index < 5 else ("pair" if index == 5 else "return")
    case: Record = dict(
        index=index, preflight=normal, stop=list(controls), start_utc=utc()
    )
    start = time.monotonic_ns()
    try:
        for role, identity in controls.items():
            docker("stop", "--time", "2", identity)
            assert not running(box, role, identity)
        case["down_ns"] = time.monotonic_ns() - start
        if index == 6:
            case["closed"] = call(box, "closed", 6)
            assert before == probe(box, "compare")
            case["restart_first_utc"] = utc()
            restart(box, "edge1", controls["edge1"])
            assert not running(box, "edge2", controls["edge2"])
        case["probe_utc"] = utc()
        case["before_probe_ns"] = time.monotonic_ns() - start
        case["http"] = call(box, label, index)
        case["through_ten_ns"] = time.monotonic_ns() - start
        case["observed_utc"] = utc()
        assert case["http"]["first_failed_connections"] == int(index < 6)
        assert case["through_ten_ns"] < 90_000_000_000
    except Exception as exc:
        save(
            box.d / f"case-{index}-halt-{time.monotonic_ns()}.json",
            dict(case=case, error=type(exc).__name__, utc=utc()),
        )
        raise
    finally:
        errors = []
        for role, identity in controls.items():
            try:
                restart(box, role, identity)
            except Exception:
                errors.append(role)
        if errors:
            raise RuntimeError("recovery required", errors)
    case["restarted_utc"] = utc()
    case["health"] = healthy(box)
    box.verify(True)
    case["ledger"] = probe(box, "compare")
    validate_ledger(before, case["ledger"], index + 1)
    case["complete_utc"] = utc()
    save(path, case)
    print(
        "PASS",
        index,
        case["http"]["apps"],
        "connections failed",
        case["http"]["total_failed_connections"],
        "orders",
        index + 1,
        "elapsed to confirm 10 responses (s)",
        round(case["through_ten_ns"] / 1e9, 3),
        flush=True,
    )


def check_drift(box: Lab, data: Record) -> int:
    assert not data.get("resource_changes") and not data.get("errored")
    allowed = {f'docker_container.node["{k}"]': k for k in ("edge1", "edge2", "app1")}
    seen = set()
    for change in data.get("resource_drift", []):
        name = change["address"]
        assert name in allowed and name not in seen
        seen.add(name)
        c = change["change"]
        old, new = c["before"], c["after"]
        assert c["actions"] == ["update"] and old["id"] == new["id"] == box.ids()[name]
        assert set(old) == set(new) and {k for k in old if old[k] != new[k]} == {
            "network_data"
        }
        (a,) = old["network_data"]
        (b,) = new["network_data"]
        assert set(a) == set(b) and {k for k in a if a[k] != b[k]} == {"mac_address"}
        live = box.inspect(allowed[name])["NetworkSettings"]["Networks"][box.name]
        assert live["NetworkID"] == box.ids()["docker_network.private"]
        assert a["network_name"] == b["network_name"] == box.name
        assert (
            live["MacAddress"] == b["mac_address"]
            and live["IPAddress"] == b["ip_address"]
        )
    return len(seen)


def realign(box: Lab) -> None:
    """Recover the exact app1/edge1 address permutation seen on Docker Desktop."""
    import ipaddress

    box.verify(True)
    assert not (box.d / "1-verified.json").exists()
    assert not (box.d / "alignment-start.json").exists()
    path = box.d / "availability-refresh.tfplan"
    plan = json.loads(box.tf("show", "-json", str(path)))
    assert not plan.get("resource_changes") and not plan.get("errored")
    changes = {c["address"]: c["change"] for c in plan["resource_drift"]}
    assert set(changes) == {
        f'docker_container.node["{r}"]' for r in ("edge1", "edge2", "app1")
    }
    addresses: dict[str, tuple[str, str]] = {}
    for role in ("edge1", "edge2", "app1"):
        name = f'docker_container.node["{role}"]'
        change = changes[name]
        old, new = change["before"], change["after"]
        assert (
            change["actions"] == ["update"]
            and old["id"] == new["id"] == box.ids()[name]
        )
        assert set(old) == set(new) and {k for k in old if old[k] != new[k]} == {
            "network_data"
        }
        (a,) = old["network_data"]
        (b,) = new["network_data"]
        fields = {"mac_address"} if role == "edge2" else {"ip_address", "mac_address"}
        assert set(a) == set(b) and {k for k in a if a[k] != b[k]} == fields
        live = box.inspect(role)["NetworkSettings"]["Networks"][box.name]
        assert live["NetworkID"] == box.ids()["docker_network.private"]
        assert (
            live["IPAddress"] == b["ip_address"]
            and live["MacAddress"] == b["mac_address"]
        )
        addresses[role] = (a["ip_address"], b["ip_address"])
    assert addresses["app1"] == addresses["edge1"][::-1]
    assert ipaddress.IPv4Address(addresses["app1"][0]) < ipaddress.IPv4Address(
        addresses["edge1"][0]
    )
    ledger = read(box.d / "case-6.json")["ledger"]
    assert ledger == probe(box, "compare")
    targets = {role: inspect_target(box, role) for role in ("app1", "edge1")}
    save(
        box.d / "alignment-start.json",
        dict(
            failed_refresh=digest(path.read_bytes()),
            utc=utc(),
            permutation=list(targets),
        ),
    )
    try:
        for role in ("edge1", "app1"):
            docker("stop", "--time", "2", targets[role])
            assert not running(box, role, targets[role])
    finally:
        try:
            restart(box, "app1", targets["app1"])
        finally:
            restart(box, "edge1", targets["edge1"])
    for role, expected in addresses.items():
        assert (
            box.inspect(role)["NetworkSettings"]["Networks"][box.name]["IPAddress"]
            == expected[0]
        )
    box.verify(True)
    health = healthy(box)
    assert ledger == probe(box, "compare")
    save(
        box.d / "alignment-done.json",
        dict(health=health, exact_ips=True, ledger_verified=True, utc=utc()),
    )
    print("Recovered original IPs for both roles, same application sessions and ledger")


def finish(box: Lab) -> None:
    box.verify(True)
    assert not (box.d / "1-verified.json").exists()
    ledger = read(box.d / "case-6.json")["ledger"]
    assert probe(box, "compare") == ledger
    validate_ledger(read(box.d / "first.json")["ledger"], ledger, 7)
    assert healthy(box)["sessions"]
    ids = box.ids()
    f = box.d / (
        "availability-recheck.tfplan"
        if (box.d / "alignment-done.json").is_file()
        else "availability-refresh.tfplan"
    )
    assert not f.exists()
    box.tf(
        "plan",
        "-refresh-only",
        "-input=false",
        "-no-color",
        "-var-file=args.tfvars.json",
        "-out=" + str(f),
    )
    sig = digest(f.read_bytes())
    count = check_drift(box, json.loads(box.tf("show", "-json", str(f))))
    assert digest(f.read_bytes()) == sig
    if count:
        box.tf("apply", "-no-color", "-input=false", str(f))
    assert box.ids() == ids
    op = box.d / "availability-end.tfplan"
    assert not op.exists()
    box.tf(
        "plan",
        "-input=false",
        "-no-color",
        "-var-file=args.tfvars.json",
        "-out=" + str(op),
    )
    validate(
        json.loads(box.tf("show", "-json", str(op))),
        box.name,
        "no-op",
        ids,
        box.check()["inputs"]["images"],
    )
    receipt = backup(box)
    assert receipt["ledger"] == ledger == probe(box, "compare")
    box.verify(True)
    results = decisions()
    assert results["allowed"] == 1
    proof = dict(
        archive=receipt,
        workflow=dict(ledger=ledger, stages=5),
        gates=results,
        state_only_macs=count,
        unchanged_ids=True,
        end_plan=digest(op.read_bytes()),
        utc=utc(),
    )
    save(box.d / "1-verified.json", proof)
    print(
        "PASS backup verified, 7 orders, unchanged IDs, MACs updated",
        count,
        "no changes in final plan, 31/32 predicate inputs rejected",
    )


def main() -> None:
    if not __debug__ or len(sys.argv) != 3:
        raise ValueError("expected isolated lab and phase")
    box = Lab(sys.argv[1])
    box.check()
    if sys.argv[2] == "finish":
        finish(box)
    elif sys.argv[2] == "realign":
        realign(box)
    elif sys.argv[2] == "normal":
        box.verify(True)
        print(healthy(box))
    else:
        exercise(box, int(sys.argv[2]))


if __name__ == "__main__":
    safe(main)
