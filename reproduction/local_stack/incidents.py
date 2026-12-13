"""Bounded synthetic failover, fenced by the dedicated Docker engine and ledger checks."""

from __future__ import annotations

import json
import sys
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING or __package__:
    from reproduction.local_stack.experiment import DBS, probe, sql
    from reproduction.local_stack.lifecycle import (
        Lab,
        Record,
        digest,
        docker,
        read,
        safe,
        save,
        utc,
    )
else:
    from experiment import DBS, probe, sql
    from lifecycle import Lab, Record, digest, docker, read, safe, save, utc


def owned(lab: Lab, role: str) -> str:
    assert role in {"edge1", "app1", "cache", "writer"}
    node = lab.inspect(role)
    assert node["HostConfig"]["RestartPolicy"]["Name"] in ("no", "")
    assert node["State"]["Running"]
    return str(node["Id"])


def down(lab: Lab, role: str, uid: str) -> None:
    assert lab.inspect(role)["Id"] == uid
    assert (
        docker(
            "inspect", "--type", "container", "-f", "{{.State.Running}}", uid
        ).strip()
        == b"false"
    )


def web(lab: Lab) -> None:
    lab.verify(True)
    ledger = read(lab.d / "2-restore.json")["workflow"]["ledger"]
    assert ledger == probe(lab, "compare")
    for name, role in (("edge", "edge1"), ("app", "app1"), ("cache", "cache")):
        dest = lab.d / (name + ".json")
        if dest.exists():
            assert read(dest)["ledger_verified"] and ledger == probe(lab, "compare")
            continue
        uid = owned(lab, role)
        start = time.monotonic()
        docker("stop", "-t", "8", uid)
        try:
            down(lab, role, uid)
            result = probe(lab, name)
            through = time.monotonic()
        finally:
            docker("start", uid)
        # Allow upstream fail_timeout and Docker DNS to refresh.
        time.sleep(4)
        healthy = probe(lab, "healthy")
        assert ledger == probe(lab, "compare")
        record = dict(
            utc=utc(),
            target=role,
            result=result,
            recovery=healthy,
            ledger_verified=True,
            stop_through_check_s=round(through - start, 3),
        )
        save(dest, record)
        print("verified", name, record["stop_through_check_s"], flush=True)


def failover(lab: Lab) -> None:
    lab.verify(True)
    assert all(
        read(lab.d / (name + ".json"))["ledger_verified"]
        for name in ("edge", "app", "cache")
    )
    gate = lab.d / "lag.json"
    if not gate.exists():
        save(gate, probe(lab, "lag"))
    proof = read(gate)
    assert proof["live_writer_refused"] and proof["lag_refused"]
    assert proof["ledger"] == probe(lab, "compare")
    uid = owned(lab, "writer")
    save(lab.d / "fault-start.json", dict(utc=utc(), before=proof["confirmed"]))
    start = time.monotonic()
    docker("kill", "--signal=KILL", uid)
    down(lab, "writer", uid)
    assert lab.inspect("writer")["State"]["ExitCode"] == 137
    switched = probe(lab, "promote", "stopped-no-restart")
    elapsed = round(time.monotonic() - start, 3)
    assert switched["refenced"] and switched["new_order_confirmed"]
    # Includes process launch, rejection checks, order and retry and re-fencing.
    save(lab.d / "promoted.json", dict(utc=utc(), upper_s=elapsed, checks=switched))
    print("switched and refenced", elapsed, "seconds", flush=True)


def recover(lab: Lab) -> None:
    assert not (lab.d / "handback.json").exists()
    checked = read(lab.d / "promoted.json")["checks"]
    assert (
        checked["refenced"]
        and sql(lab, "follower", b"SELECT @@read_only;").strip() == b"1"
    )
    node = lab.inspect("writer")
    if not node["State"]["Running"]:
        down(lab, "writer", node["Id"])
        docker("start", node["Id"])
    for _ in range(45):
        # Wait for crash recovery before checking fencing.
        state = json.loads(docker("inspect", "--type", "container", node["Id"]))[0][
            "State"
        ]
        if state.get("Health", {}).get("Status") == "starting":
            time.sleep(1)
            continue
        try:
            response = sql(
                lab, "writer", b"SET GLOBAL read_only=ON; SELECT @@read_only;"
            )
        except RuntimeError:
            time.sleep(1)
            continue
        assert response.strip() == b"1"
        break
    else:
        raise TimeoutError("primary recovery blocked")
    save(lab.d / "handback.json", probe(lab, "handback"))


def verify_restart(lab: Lab, plan: Record) -> int:
    """Reject all differences except kernel-assigned MACs on the four restarted interfaces."""
    assert not plan.get("resource_changes") and not plan.get("errored")
    allowed = {
        f'docker_container.node["{name}"]': name
        for name in ("edge1", "app1", "writer", "cache")
    }
    seen: set[str] = set()
    for item in plan.get("resource_drift", []):
        name = item["address"]
        assert name in allowed and name not in seen
        seen.add(name)
        change = item["change"]
        assert change["actions"] == ["update"]
        a, b = change["before"], change["after"]
        assert set(a) == set(b) and {k for k in a if a[k] != b[k]} == {"network_data"}
        assert a["id"] == b["id"] == lab.ids()[name]
        (old,) = a["network_data"]
        (new,) = b["network_data"]
        assert set(old) == set(new) and {k for k in old if old[k] != new[k]} == {
            "mac_address"
        }
        assert old["network_name"] == new["network_name"] == lab.name
        live = lab.inspect(allowed[name])["NetworkSettings"]["Networks"][lab.name]
        assert (
            live["MacAddress"] == new["mac_address"]
            and live["IPAddress"] == new["ip_address"]
        )
        assert live["NetworkID"] == lab.ids()["docker_network.private"]
    return len(seen)


def refresh_interfaces(lab: Lab) -> None:
    lab.verify(True)
    assert read(lab.d / "handback.json")["forward_sync"]
    path = lab.d / "2-network-read.tfplan"
    assert not path.exists()
    ids = lab.ids()
    lab.tf(
        "plan",
        "-refresh-only",
        "-input=false",
        "-no-color",
        "-var-file=args.tfvars.json",
        "-out=" + str(path),
    )
    sig = digest(path.read_bytes())
    count = verify_restart(lab, json.loads(lab.tf("show", "-json", str(path))))
    assert sig == digest(path.read_bytes())
    if count:
        lab.tf("apply", "-no-color", "-input=false", str(path))
    assert lab.ids() == ids
    save(
        lab.d / "interfaces.json",
        dict(utc=utc(), state_only=True, mac_only=count, ids_preserved=True, plan=sig),
    )
    print("read back interface MACs only", count)


def close(lab: Lab) -> None:
    lab.verify(True)
    result = read(lab.d / "handback.json")
    base = read(lab.d / "2-restore.json")
    assert result["after"] == probe(lab, "compare")
    assert result["after"][DBS[1]] == base["restored"][DBS[1]]
    assert result["forward_sync"] and result["temporary_grant_removed"]
    assert result["after"][DBS[0]]["used"] == 5
    health = probe(lab, "healthy")
    prior = read(lab.d / "2-no-op.json")
    assert prior["action"] == "no-op"
    if not (lab.d / "interfaces.json").exists():
        refresh_interfaces(lab)
    tmp = lab.d / "2-post-refresh.tfplan"
    assert not tmp.exists()
    lab.tf(
        "plan",
        "-input=false",
        "-no-color",
        "-var-file=args.tfvars.json",
        "-out=" + str(tmp),
    )
    plan = json.loads(lab.tf("show", "-json", str(tmp)))
    assert not plan.get("resource_drift")
    assert {r["address"]: r["change"]["actions"] for r in plan["resource_changes"]} == {
        k: ["no-op"] for k in lab.ids()
    }
    save(
        lab.d / "2-verified.json",
        dict(utc=utc(), after=result["after"], health=health, changes=0, drift=0),
    )
    print("verified healthy, replicated, both ledgers checked, no drift")


def main() -> None:
    lab = Lab(sys.argv[1])
    lab.check()
    assert (lab.d / "2-restore.json").exists() and not (
        lab.d / "2-verified.json"
    ).exists()
    {"web": web, "failover": failover, "recover": recover, "close": close}[sys.argv[2]](
        lab
    )


if __name__ == "__main__":
    safe(main)
