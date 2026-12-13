"""Pinned project SSH transport; user approved W3 step 3, no activation."""

import base64
import datetime as dt
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(__file__).resolve().parent
OUT = ROOT / "evidence/w3-install-20261211"
spec = importlib.util.spec_from_file_location("probe", WORK / "readiness/probe.py")
assert spec and spec.loader
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def main() -> int:
    role, action, label = sys.argv[1:]
    assert role in {"edge-app-01", "edge-app-02"} and action in {
        "preflight",
        "download",
        "receive",
        "install",
        "configure",
        "diagnose",
        "verify",
    }
    assert re.fullmatch(r"[a-z0-9-]{1,80}", label)
    destination = OUT / (label + ".json")
    assert not destination.exists()
    inv = probe.read(WORK / "readiness/inventory-before.private.json")
    assert probe.read(OUT / "readiness/protection-before.json")["status"] == "PASS"
    config = probe.validate_connection(inv)
    request = probe.request_for(inv, role, "vip")
    request.update(
        action=action, approval_scope="user-approved-W3-step3-inactive-install"
    )
    checked = (
        probe.read(OUT / ("preflight-" + role + ".json"))
        if action in {"receive", "configure"}
        else {}
    )
    if action == "receive":
        request["packages"] = {}
        for name, metadata in checked["package_metadata"].items():
            blob = (WORK / "packages" / (name + ".deb")).read_bytes()
            assert len(blob) == int(metadata["Size"])
            assert hashlib.sha256(blob).hexdigest() == metadata["SHA256"]
            request["packages"][name] = base64.b64encode(blob).decode("ascii")
    if action == "configure":
        reviewed = probe.read(OUT / "comparison.json")
        assert reviewed["status"] == "READY_FOR_TEMPORARY_REVIEW"
        assert reviewed["execute_authorized"] is False
        request.update(
            checker=(ROOT / "deploy/p7/vip/check-ingress.py").read_text(),
            improved=reviewed["configurations"][role],
            baseline=reviewed["baseline_configurations"][role],
            candidate_nginx_sha256=checked["candidate_nginx_sha256"],
        )
    components = {
        "backup": (
            ROOT / ".local/day-prep-20261211/readiness/backup_guest.py"
        ).read_text(),
        "patch": (ROOT / "deploy/p7/vip/ingress_patch.py").read_text(),
    }
    source = (WORK / "guest.py").read_text()
    script = (
        "exec(compile("
        + repr(source)
        + ",'reviewed-w3-step3','exec'),{'__name__':'__main__','REQUEST':"
        + repr(request)
        + ",'COMPONENTS':"
        + repr(components)
        + "})\n"
    )
    ssh, env = probe.ssh_runtime()
    result = subprocess.run(
        [
            ssh,
            "-F",
            config.relative_to(ROOT).as_posix(),
            role,
            "sudo",
            "-n",
            "/usr/bin/python3",
            "-I",
            "-B",
            "-",
        ],
        input=script.encode(),
        capture_output=True,
        cwd=ROOT,
        env=env,
        timeout=240,
    )
    try:
        value = probe.check_output(json.loads(result.stdout))
    except Exception:
        value = {"status": "STOPPED", "raw_details_withheld": True}
    value.update(
        role=role,
        action=action,
        exit_code=result.returncode,
        pc_finished_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
        source_sha256=hashlib.sha256(source.encode()).hexdigest(),
        component_sha256={
            k: hashlib.sha256(v.encode()).hexdigest() for k, v in components.items()
        },
    )
    with destination.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")
    print(
        json.dumps(
            {
                k: value.get(k)
                for k in ("status", "role", "action", "exit_code", "error_type")
            }
        )
    )
    return 0 if result.returncode == 0 and value["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
