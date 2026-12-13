"""Fixed C guest actions. No arbitrary command, SQL, host or path is accepted."""

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.request import urlopen

from deploy.p4.release import ReleaseError
from deploy.p4.release_manifest import validate_image_id, validate_release_manifest
from deploy.p4.release_preservation import TABLES, fingerprint, verify_anchors
from deploy.p4.release_runtime import PROCESS_PROBE
from deploy.p4.release_settings import (
    create_reference,
    validate_reference,
    verify_reference,
)
from deploy.remote.core import RemoteRejected, RemoteUncertain

if TYPE_CHECKING:
    from deploy.remote.guest import GuestContext

EDGE_ROLES = {"edge-app-01", "edge-app-02"}
SELECTS = {
    "users": "id,username,role",
    "restaurants": "id,name",
    "menus": "id,restaurant_id,name",
    "daily_inventory": "id,menu_id,service_date",
    "orders": "id,user_id,inventory_id,quantity,unit_price_won,created_at",
    "idempotency_requests": "user_id,SHA2(request_key,256) AS key_hash,inventory_id,quantity,order_id",
    "order_events": "order_id,status,created_at",
}
LEDGER_SQL = (
    "SELECT COUNT(*) FROM daily_inventory i LEFT JOIN "
    "(SELECT inventory_id,SUM(quantity) sold FROM orders WHERE status<>'CANCELLED' "
    "GROUP BY inventory_id) o ON o.inventory_id=i.id "
    "WHERE i.remaining<0 OR i.remaining>i.supply "
    "OR i.supply<>i.remaining+COALESCE(o.sold,0);"
)


class Guest:
    def __init__(self, context: "GuestContext") -> None:
        self.context = context
        self.role = context.role
        self.root = context.root
        self.settings_ref: str | None = None

    def path(self, absolute: str) -> Path:
        path = self.root / absolute.lstrip("/")
        for candidate in (path, *path.parents):
            if candidate.is_symlink() or candidate.is_junction():
                raise ReleaseError("Release paths cannot traverse links.")
        return path

    def run(
        self,
        args: list[str],
        *,
        data: str | None = None,
        mutate: bool = False,
        timeout: float = 45,
    ) -> str:
        try:
            result = subprocess.run(
                args,
                input=data,
                text=True,
                capture_output=True,
                encoding="utf-8",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            if mutate:
                raise RemoteUncertain(
                    "Guest mutation result needs reconciliation."
                ) from None
            raise ReleaseError("Read-only guest observation timed out.") from None
        if result.returncode:
            if mutate:
                raise RemoteUncertain("Guest mutation result needs reconciliation.")
            raise ReleaseError("Guest observation failed; inspect privately.")
        return result.stdout

    def docker(self, *args: str, mutate: bool = False) -> str:
        return self.run(["docker", *args], mutate=mutate)

    def container(self, name: str) -> dict[str, Any]:
        row: dict[str, Any] = json.loads(self.docker("container", "inspect", name))[0]
        if row["HostConfig"].get("Privileged"):
            raise ReleaseError("Unexpected privileged service container.")
        if name == "campus-meals-web":
            labels = row["Config"].get("Labels", {})
            env = dict(
                value.split("=", 1) for value in row["Config"]["Env"] if "=" in value
            )
            if (
                labels.get("com.docker.compose.project") != "campus-meals-edge"
                or labels.get("com.docker.compose.service") != "web"
                or env.get("APP_NODE") != self.role
                or row["Config"].get("User") != "65534:65534"
            ):
                raise ReleaseError("Unexpected application container ownership.")
        if (
            name == "campus-meals-ingress"
            and row["Config"].get("Labels", {}).get("campus-meals.role") != self.role
        ):
            raise ReleaseError("Unexpected ingress container ownership.")
        if name == "campus-meals-primary":
            mounts = [m for m in row["Mounts"] if m["Destination"] == "/var/lib/mysql"]
            if len(mounts) != 1 or mounts[0].get("Name") != "campus-meals-primary-data":
                raise ReleaseError("Unexpected primary data volume.")
        return row

    def settings(self) -> dict[str, str]:
        return {
            name: hashlib.sha256(self.path(path).read_bytes()).hexdigest()
            for name, path in {
                "compose": "/opt/campus-meals/p4/edge.yaml",
                "environment": "/etc/campus-meals/p4/network.env",
                "db_secret": "/etc/campus-meals/p4/runtime-db",
            }.items()
        }

    def private_snapshot(self) -> dict[str, Any]:
        """Sensitive fingerprints are for guest-local comparison only."""
        row = self.container("campus-meals-web")
        env = dict(
            value.split("=", 1) for value in row["Config"]["Env"] if "=" in value
        )
        network = dict(
            line.split("=", 1)
            for line in self.path("/etc/campus-meals/p4/network.env")
            .read_text(encoding="ascii")
            .splitlines()
            if "=" in line and not line.startswith("#")
        )
        expected = {
            "DB_NAME": "campus_meals",
            "DB_HOST": network.get("PRIMARY_IP"),
            "DB_USER": "meals_runtime",
            "DB_PASSWORD_FILE": "/run/secrets/runtime-db",
            "REDIS_URL": "redis://127.0.0.1:6379/0",
            "APP_NODE": self.role,
            "TRUST_EDGE_PROXY": "1",
            "SESSION_COOKIE_SECURE": "1",
        }
        if not expected["DB_HOST"] or any(
            env.get(key) != value for key, value in expected.items()
        ):
            raise ReleaseError("Release requires the approved work profile.")
        secrets = [
            mount
            for mount in row["Mounts"]
            if mount["Destination"] == "/run/secrets/runtime-db"
        ]
        if len(secrets) != 1 or (
            secrets[0].get("Source") != "/etc/campus-meals/p4/runtime-db"
            or secrets[0].get("RW") is not False
        ):
            raise ReleaseError("Unexpected application secret mount.")
        image = validate_image_id(row["Image"])
        version = env["APP_VERSION"]
        override = self.path("/opt/campus-meals/remote/release-override.json")
        if override.exists() and json.loads(override.read_text(encoding="utf-8")) != {
            "services": {
                "web": {"image": image, "environment": {"APP_VERSION": version}}
            }
        }:
            raise ReleaseError(
                "The release override differs from the running application."
            )
        runtime = {
            "environment": {
                key: value for key, value in env.items() if key != "APP_VERSION"
            },
            "command": row["Config"].get("Cmd"),
            "entrypoint": row["Config"].get("Entrypoint"),
            "user": row["Config"].get("User"),
            "mounts": row["Mounts"],
            "security": {
                key: row["HostConfig"].get(key)
                for key in (
                    "ReadonlyRootfs",
                    "NetworkMode",
                    "CapDrop",
                    "SecurityOpt",
                    "Tmpfs",
                )
            },
        }
        return {
            "image_id": image,
            "version": version,
            "settings_sha256": fingerprint(
                {"files": self.settings(), "runtime": runtime}
            ),
        }

    def prepare_settings_reference(self) -> str:
        """Explicit future privileged preparation; never called by a read RPC."""
        current = self.private_snapshot()
        return create_reference(
            self.root,
            self.role,
            self.context.inventory_identity,
            current["settings_sha256"],
        )

    def snapshot(self) -> dict[str, Any]:
        try:
            reference = validate_reference(self.settings_ref)
            current = self.private_snapshot()
            verify_reference(
                self.root,
                reference,
                self.role,
                self.context.inventory_identity,
                current["settings_sha256"],
            )
        except (OSError, ValueError, TypeError, KeyError):
            raise ReleaseError(
                "Guest settings reference could not be verified."
            ) from None
        return {
            "image_id": current["image_id"],
            "version": current["version"],
            "settings_ref": reference,
        }

    def atomic(self, path: Path, value: str) -> None:
        self.path(str(path.relative_to(self.root)))
        temporary = path.with_name(path.name + ".release-next")
        if temporary.exists():
            raise ReleaseError("Preserve interrupted candidate files for review.")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output:
            output.write(value)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)

    def config(self) -> str:
        self.container("campus-meals-ingress")
        return self.path("/etc/campus-meals/ingress/nginx.conf").read_text(
            encoding="utf-8"
        )

    def processes(self) -> tuple[set[str], set[str]]:
        master: set[str] = set()
        workers: set[str] = set()
        for line in self.docker(
            "exec", "campus-meals-ingress", "sh", "-c", PROCESS_PROBE
        ).splitlines():
            kind, pid, birth = line.split()
            (master if kind == "master" else workers).add(f"{pid}:{birth}")
        if len(master) != 1:
            raise ReleaseError("Expected exactly one stable ingress master.")
        return master, workers

    def reload(self, expected: str, desired: str) -> dict[str, Any]:
        if any(
            not isinstance(value, str) or not 1 <= len(value) <= 131072
            for value in (expected, desired)
        ):
            raise ReleaseError("Invalid ingress candidate size.")
        if self.config() != expected:
            raise ReleaseError("Ingress was edited outside this operation.")
        try:
            candidate = self.path("/etc/campus-meals/ingress/release-candidate.conf")
            self.atomic(candidate, desired)
            self.docker(
                "exec",
                "campus-meals-ingress",
                "nginx",
                "-c",
                "/etc/campus-ingress/release-candidate.conf",
                "-t",
            )
            master, old = self.processes()
            if not old:
                raise ReleaseError("No live ingress workers before reload.")
        except Exception:
            # The live configuration has not changed. A confirmed precondition
            # rejection allows the controller to rejoin any prior drained peer.
            raise RemoteRejected(
                "Ingress candidate rejected before activation."
            ) from None
        path = self.path("/etc/campus-meals/ingress/nginx.conf")
        # Recheck after syntax validation, immediately before replacing the file.
        if self.config() != expected:
            raise ReleaseError("Ingress changed during candidate validation.")
        self.atomic(path, desired)
        self.docker(
            "exec",
            "campus-meals-ingress",
            "nginx",
            "-c",
            "/etc/campus-ingress/nginx.conf",
            "-s",
            "reload",
            mutate=True,
        )
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            actual_master, workers = self.processes()
            if actual_master != master:
                raise RemoteUncertain(
                    "Ingress master changed; reconcile before further work."
                )
            if workers and not workers.intersection(old):
                return {
                    "sha256": hashlib.sha256(desired.encode()).hexdigest(),
                    "drained": True,
                }
            time.sleep(0.1)
        # Reload may still complete later; neither retry nor auto rollback is safe.
        raise RemoteUncertain(
            "Ingress drain exceeded its deadline; state needs review."
        )

    def replace(self, image: str, version: str) -> dict[str, Any]:
        validate_image_id(image)
        if not isinstance(version, str) or not re.fullmatch(
            r"p4-[a-f0-9]{16}", version
        ):
            raise ReleaseError("Invalid candidate version.")
        before = self.snapshot()
        redis = self.container("campus-meals-redis")["Id"]
        self.docker("image", "inspect", image)
        override = self.path("/opt/campus-meals/remote/release-override.json")
        override.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.atomic(
            override,
            json.dumps(
                {
                    "services": {
                        "web": {"image": image, "environment": {"APP_VERSION": version}}
                    }
                }
            ),
        )
        self.docker(
            "compose",
            "-p",
            "campus-meals-edge",
            "--env-file",
            str(self.path("/etc/campus-meals/p4/network.env")),
            "-f",
            str(self.path("/opt/campus-meals/p4/edge.yaml")),
            "-f",
            str(override),
            "up",
            "-d",
            "--no-deps",
            "--force-recreate",
            "--pull",
            "never",
            "web",
            mutate=True,
        )
        after = self.snapshot()
        if (
            after["image_id"] != image
            or after["version"] != version
            or before["settings_ref"] != after["settings_ref"]
            or self.container("campus-meals-redis")["Id"] != redis
        ):
            raise RemoteUncertain(
                "Replacement or preserved settings need reconciliation."
            )
        return after

    def ready(self, image: str, version: str) -> dict[str, Any]:
        row = self.snapshot()
        if row["image_id"] != image or row["version"] != version:
            raise ReleaseError("Actual release differs from the expected version.")
        address = self.context.inventory_identity["ip"]
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                with urlopen(f"http://{address}:15050/readyz", timeout=2) as response:
                    body = json.load(response)
                    if (
                        response.status == 200
                        and body.get("status") == "ready"
                        and response.headers.get("X-App-Node") == self.role
                        and response.headers.get("X-App-Version") == version
                    ):
                        return {"ready": True, "node": self.role, "version": version}
            except (OSError, ValueError):
                pass
            time.sleep(0.1)
        raise ReleaseError("Direct readiness did not recover within its deadline.")

    def sql(self, statement: str) -> str:
        # Credentials are read only inside the DB container and never returned.
        return self.run(
            [
                "docker",
                "exec",
                "-i",
                "campus-meals-primary",
                "sh",
                "-ec",
                'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot -NB --batch --raw campus_meals',
            ],
            data=statement,
            timeout=120,
        )

    def database(self) -> dict[str, Any]:
        container = self.container("campus-meals-primary")
        volume = [
            m for m in container["Mounts"] if m["Destination"] == "/var/lib/mysql"
        ][0]
        # One consistent transaction: the captured approved IDs are not a high-water range.
        statements = [
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ; SET TRANSACTION READ ONLY; "
            "START TRANSACTION WITH CONSISTENT SNAPSHOT;"
        ]
        for table, columns in SELECTS.items():
            fields = []
            for column in (
                columns.split(",")
                if "SHA2" not in columns
                else (
                    "user_id",
                    "SHA2(request_key,256) AS key_hash",
                    "inventory_id",
                    "quantity",
                    "order_id",
                )
            ):
                expression, _, alias = column.partition(" AS ")
                fields += ["'" + (alias or expression) + "'", expression]
            where = (
                " WHERE order_id IS NOT NULL" if table == "idempotency_requests" else ""
            )
            statements.append(
                f"SELECT JSON_OBJECT('table','{table}','row',JSON_OBJECT({','.join(fields)})) FROM `{table}`{where};"
            )
        statements += [
            "SELECT JSON_OBJECT('table','statuses','id',id,'status',status) FROM orders;",
            "SELECT JSON_OBJECT('table','ledger','violations',COUNT(*)) FROM daily_inventory i LEFT JOIN "
            "(SELECT inventory_id,SUM(quantity) sold FROM orders WHERE status<>'CANCELLED' GROUP BY inventory_id) o "
            "ON o.inventory_id=i.id WHERE i.remaining<0 OR i.remaining>i.supply "
            "OR i.supply<>i.remaining+COALESCE(o.sold,0);",
            "COMMIT;",
        ]
        anchors: dict[str, dict[str, str]] = {table: {} for table in SELECTS}
        statuses: dict[str, str] = {}
        violations: int | None = None
        for line in self.sql("\n".join(statements)).splitlines():
            item = json.loads(line)
            table = item["table"]
            if table == "ledger":
                violations = int(item["violations"])
            elif table == "statuses":
                statuses[str(item["id"])] = item["status"]
            else:
                row = item["row"]
                key = (
                    str(row["id"])
                    if "id" in row
                    else fingerprint(
                        [row["user_id"], row["key_hash"]]
                        if table == "idempotency_requests"
                        else [row["order_id"], row["status"]]
                    )
                )
                anchors[table][key] = fingerprint(row)
        if violations != 0:
            raise ReleaseError("The live business ledger is inconsistent.")
        definitions = {}
        actual_tables = set(self.sql("SHOW TABLES;").splitlines())
        if actual_tables != set(TABLES):
            raise ReleaseError("Unexpected business schema table set.")
        for table in TABLES:
            definition = self.sql(f"SHOW CREATE TABLE `{table}`;")
            definitions[table] = re.sub(r" AUTO_INCREMENT=\d+", "", definition)
        return {
            "anchors": anchors,
            "statuses": statuses,
            "inventory_mismatches": 0,
            "schema_live_sha256": fingerprint(definitions),
            "schema_sha256": hashlib.sha256(
                self.path("/opt/campus-meals/p4/schema.sql").read_bytes()
            ).hexdigest(),
            "volume_identity": fingerprint(
                {k: volume.get(k) for k in ("Type", "Name", "Source", "Destination")}
            ),
        }

    def data(self, capture: bool) -> dict[str, Any]:
        path = self.path(
            f"/var/lib/campus-meals/remote/releases/{self.context.run_id}/data-checkpoint.json"
        )
        current = self.database()
        if capture:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if path.exists():
                raise ReleaseError("Preserve the existing release checkpoint.")
            current["checkpoint_ref"] = secrets.token_hex(32)
            self.atomic(path, json.dumps(current, sort_keys=True))
            before = current
        else:
            before = json.loads(path.read_text(encoding="utf-8"))
        result = verify_anchors(before, current)
        result.pop("anchor_sha256")
        result["checkpoint_ref"] = validate_reference(before["checkpoint_ref"])
        return result

    def archive(self) -> dict[str, Any]:
        self.snapshot()
        folder = self.path(
            f"/var/lib/campus-meals/remote/releases/{self.context.run_id}/settings"
        )
        folder.mkdir(parents=True, exist_ok=False, mode=0o700)
        files = {
            "edge.yaml": "/opt/campus-meals/p4/edge.yaml",
            "network.env": "/etc/campus-meals/p4/network.env",
            "runtime-db": "/etc/campus-meals/p4/runtime-db",
            "nginx.conf": "/etc/campus-meals/ingress/nginx.conf",
        }
        override = "/opt/campus-meals/remote/release-override.json"
        if self.path(override).exists():
            files["release-override.json"] = override
        for name, absolute in files.items():
            source = self.path(absolute)
            shutil.copyfile(source, folder / name)
            (folder / name).chmod(0o600)
            if source.read_bytes() != (folder / name).read_bytes():
                raise ReleaseError(
                    "Guest settings archive did not preserve its source."
                )
        return {
            "guest_archive": f"releases/{self.context.run_id}/settings",
            "settings_ref": self.settings_ref,
            "files_verified_on_guest": len(files),
            "archive_verified": True,
        }


def dispatch(action: str, payload: dict[str, Any], guest: Guest) -> dict[str, Any]:
    context = guest.context
    fields = {
        "release.preflight": {"manifest"},
        "release.snapshot": set(),
        "release.config": set(),
        "release.reload": {"expected", "desired"},
        "release.replace": {"image_id", "version"},
        "release.ready": {"image_id", "version"},
        "release.business": {"version"},
        "release.business_preflight": {"version"},
        "release.archive": set(),
        "release.data_capture": set(),
        "release.data_verify": set(),
    }
    for name in fields:
        if name not in {
            "release.preflight",
            "release.data_capture",
            "release.data_verify",
        }:
            fields[name].add("settings_ref")
    if action not in fields or set(payload) != fields[action]:
        raise ReleaseError("Unknown release action or fields.")
    is_data = action in {"release.data_capture", "release.data_verify"}
    if (is_data and context.role != "db-primary") or (
        not is_data and context.role not in EDGE_ROLES
    ):
        raise ReleaseError("Release action does not belong to this guest role.")
    if is_data:
        return guest.data(action == "release.data_capture")
    if action != "release.preflight":
        guest.settings_ref = validate_reference(payload["settings_ref"])
        # Every edge action is bound to the same reviewed, unchanged settings.
        guest.snapshot()
    if action == "release.snapshot":
        return guest.snapshot()
    if action == "release.config":
        value = guest.config()
        return {"config": value, "sha256": hashlib.sha256(value.encode()).hexdigest()}
    if action == "release.archive":
        return guest.archive()
    if action == "release.reload":
        return guest.reload(payload["expected"], payload["desired"])
    if action == "release.replace":
        return guest.replace(payload["image_id"], payload["version"])
    if action == "release.ready":
        return guest.ready(payload["image_id"], payload["version"])
    if action in {"release.business", "release.business_preflight"}:
        from deploy.p4.release_business import preflight_business, run_business

        callback = run_business if action == "release.business" else preflight_business
        return callback(context, payload["version"])
    manifest = validate_release_manifest(payload["manifest"])
    if manifest["format"] != 2:
        raise ReleaseError("Remote release requires guest settings references.")
    guest.settings_ref = manifest["settings_refs"][context.role]
    guest.snapshot()
    image = json.loads(guest.docker("image", "inspect", manifest["image_id"]))[0]
    if (
        image["Config"].get("Labels", {}).get("campus-meals.source-sha256")
        != manifest["source_sha256"]
    ):
        raise ReleaseError("Candidate image is not bound to its source manifest.")
    return {
        "settings_ref": guest.settings_ref,
        "settings_verified": True,
        "schema_sha256": hashlib.sha256(
            guest.path("/opt/campus-meals/p4/schema.sql").read_bytes()
        ).hexdigest(),
    }


def handle(
    action: str, payload: dict[str, Any], context: "GuestContext"
) -> dict[str, Any]:
    return dispatch(action, payload, Guest(context))
