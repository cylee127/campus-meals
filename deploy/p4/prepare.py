"""Create service-role topology and synthetic demo credentials in ignored storage."""

import ipaddress
import json
import re
import secrets
import sys
from pathlib import Path
from uuid import UUID

app_only = sys.argv[2:] == ["--app-03-only"]
if (not app_only and len(sys.argv) != 2) or not re.fullmatch(
    r"p4-[0-9a-f]{16}", sys.argv[1]
):
    sys.exit("Expected a validated p4 release version.")

base = {"edge-app-01", "edge-app-02", "db-primary", "db-replica", "ops-01"}
inventory = json.load(sys.stdin)
roles = set(inventory)
if (
    not base <= roles <= base | {"app-03", "loadgen-01", "restore-db"}
    or {"loadgen-01", "restore-db"} <= roles
):
    sys.exit("Unexpected project profile.")
target = Path(".local/p4")
target.mkdir(parents=True, exist_ok=True)
addresses = {
    role: ipaddress.IPv4Address(inventory[role]["private_ip"]) for role in roles
}
if len(set(addresses.values())) != len(roles) or not all(
    ip.is_private for ip in addresses.values()
):
    sys.exit("Unexpected inventory addresses.")
if any(inventory[role]["name"] != f"campus-meals-{role}" for role in roles):
    sys.exit("Inventory names do not belong to campus-meals.")
identities = {role: str(UUID(inventory[role]["id"])) for role in roles}
if len(set(identities.values())) != len(roles):
    sys.exit("Duplicate guest identity.")
if app_only and roles != base | {"app-03", "loadgen-01"}:
    sys.exit("Expected the seven-node project.")
selected = (
    {"app-03"}
    if app_only
    else roles & {"edge-app-01", "edge-app-02", "db-primary", "app-03"}
)
for role in sorted(selected):
    addr = addresses[role]
    name = inventory[role]["name"]
    content = (
        f"ROLE={role}\nNODE_NAME={name}\nAPP_NODE={role}\nNODE_IP={addr}\n"
        f"NODE_UUID={identities[role]}\n"
        f"EDGE1_IP={addresses['edge-app-01']}\nEDGE2_IP={addresses['edge-app-02']}\n"
        f"PRIMARY_IP={addresses['db-primary']}\nREPLICA_IP={addresses['db-replica']}\n"
        f"OPS_IP={addresses['ops-01']}\nAPP3_IP={addresses.get('app-03', '')}\n"
        f"APP_VERSION={sys.argv[1]}\n"
    )
    (target / f"{role}.env").write_text(content, encoding="ascii", newline="\n")
if app_only:
    sys.exit(0)
if "app-03" not in roles:
    (target / "app-03.env").unlink(missing_ok=True)
for name in ("runtime-db", "student", "staff"):
    path = target / name
    try:
        with path.open("x", encoding="ascii", newline="\n") as out:
            out.write(secrets.token_hex(32) + "\n")
    except FileExistsError:
        pass
    if not re.fullmatch(r"[0-9a-f]{64}", path.read_text(encoding="ascii").strip()):
        sys.exit("Invalid existing credential file. Inspect this run locally.")
