"""Root guest CLI; installation leaves Keepalived disabled/inactive. No SSH client.

Use under the existing ops ingress operation lock, one reviewed edge at a time.
The whole reviewed source tree must be root-owned and not writable by other users.
"""

import argparse
import json
import os
from pathlib import Path

from deploy.maintenance import helper_gate as gate
from deploy.p7.vip.lifecycle import Controller, Rejected, Uncertain, digest, load_packet
from deploy.p7.vip.system import LinuxBackend


def bundle_digest() -> str:
    root = Path(__file__).resolve().parents[3]
    names = sorted(
        path.relative_to(root).as_posix() for path in (root / "deploy").rglob("*.py")
    )
    names.append("deploy/p7/vip/keepalived.conf.in")
    return digest({name: (root / name).read_bytes().hex() for name in names})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=("inspect", "install", "rollback", "bundle-digest")
    )
    parser.add_argument("--run-id")
    parser.add_argument("--packet", type=Path)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--bundle-sha256")
    args = parser.parse_args()
    if args.action == "bundle-digest":
        print(json.dumps({"bundle_sha256": bundle_digest()}))
        return
    if os.name == "nt" or os.geteuid() != 0 or not args.run_id:
        raise Rejected(
            "Guest operations require Linux root and an exact run identifier."
        )
    # Inspect code ownership as well as the packet; do not trust a writable bundle.
    source = Path(__file__).resolve().parents[3]
    for path in source.glob("deploy/**/*.py"):
        gate.location(Path("/"), str(path))
    backend = LinuxBackend(args.run_id)
    controller = Controller(backend)
    if args.action == "inspect":
        print(json.dumps(controller.inspect(), sort_keys=True))
        return
    if not args.execute or not args.packet or args.bundle_sha256 != bundle_digest():
        raise Rejected(
            "Explicit execution, reviewed bundle and a private packet are required."
        )
    path = gate.location(Path("/"), str(args.packet.absolute()), private_file=True)
    packet = load_packet(path)
    if args.action == "install" and (
        packet.get("run_id") != args.run_id
        or packet.get("bundle_sha256") != bundle_digest()
    ):
        raise Rejected("Packet run or reviewed bundle differs.")
    with gate.exclusive(Path("/")):
        result = (
            controller.install(packet)
            if args.action == "install"
            else controller.rollback(packet)
        )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Uncertain:
        print(
            json.dumps({"status": "UNCERTAIN", "action": "preserve-hold-and-inspect"})
        )
        raise SystemExit(3) from None
    except (Exception, KeyboardInterrupt):
        print(json.dumps({"status": "BLOCKED", "raw_error_withheld": True}))
        raise SystemExit(2) from None
