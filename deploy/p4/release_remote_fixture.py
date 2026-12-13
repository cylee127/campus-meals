"""Exercise remote orchestration through owned local Docker, never SSH."""

import argparse
import base64
import hashlib
import json
import secrets
import struct
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from deploy.p4.local_release_fixture import Fixture
from deploy.p4.release import ReleaseError
from deploy.p4.release_business import Client, authorization, workflow
from deploy.p4.release_guest import Guest, dispatch
from deploy.p4.release_manifest import validate_release_manifest
from deploy.p4.release_remote import execute
from deploy.p4.release_runtime import LocalDockerBackend
from deploy.p4.release_settings import validate_reference
from deploy.remote.core import Gateway, RemoteError, RemoteUncertain, expected_identity
from deploy.remote.guest import GuestContext

HTTP_PROBE = """import base64,http.client,json,sys
request=json.load(sys.stdin)
connection=http.client.HTTPConnection(sys.argv[1],15050,timeout=8)
try:
    connection.request(request['method'],request['path'],body=request['body'],headers=request['headers'])
    response=connection.getresponse()
    content=response.read(2000001)
    assert len(content)<=2000000
    print(json.dumps({'status':response.status,'headers':response.getheaders(),'content':base64.b64encode(content).decode()}))
finally:
    connection.close()
"""


def inventory(fixture: Fixture) -> dict[str, Any]:
    wire = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + b"t" * 32
    network = json.loads(fixture.docker("network", "inspect", fixture.network))[0]
    roles = ("edge-app-01", "edge-app-02", "db-primary", "db-replica", "ops-01")
    first_ip = fixture.inventory["apps"][roles[0]]["ip"]
    prefix = first_ip.rsplit(".", 1)[0]
    protected_ids = [str(uuid4()) for _ in range(3)]
    return {
        "format": 1,
        "account_id": str(uuid4()),
        "zone_id": str(uuid4()),
        "network_id": str(uuid4()),
        "network_cidr": network["IPAM"]["Config"][0]["Subnet"],
        "protected_vm_ids": protected_ids,
        "protected_vm_ids_sha256": hashlib.sha256(
            "\n".join(sorted(protected_ids)).encode("utf-8")
        ).hexdigest(),
        "hosts": {
            role: {
                "vm_id": str(uuid4()),
                "instance_id": str(uuid4()),
                "hostname": "campus-meals-" + role,
                "ip": fixture.inventory["apps"][role]["ip"]
                if role in fixture.inventory["apps"]
                else f"{prefix}.{80 + i}",
                "host_key": "ssh-ed25519 " + base64.b64encode(wire).decode(),
            }
            for i, role in enumerate(roles)
        },
    }


class FixtureGuest(Guest):
    """Run the production guest handlers against an owned local fixture.

    Only deployment paths, Docker context/container names and the synthetic DB
    credential source differ. SQL/checkpoint and ingress/drain code is unchanged.
    Web replacement keeps the stricter, isolated existing Compose fixture driver.
    """

    def __init__(
        self, context: GuestContext, backend: LocalDockerBackend, fixture: Fixture
    ) -> None:
        super().__init__(context)
        self.backend = backend
        self.fixture = fixture

    def path(self, absolute: str) -> Path:
        if absolute.startswith("/var/lib/campus-meals/remote/releases/"):
            # Real guests have separate filesystems; emulate those private
            # release directories while sharing one disposable fixture root.
            return super().path(f"/guests/{self.role}{absolute}")
        if absolute.startswith("/etc/campus-meals/ingress/"):
            config = self.backend.file(self.backend.ingresses[self.role]["config_path"])
            return config.parent / Path(absolute).name
        if absolute == "/opt/campus-meals/p4/schema.sql":
            return self.fixture.repo / "app/schema.sql"
        if self.role in self.backend.apps:
            mapped = {
                "/opt/campus-meals/p4/edge.yaml": self.backend.apps[self.role][
                    "settings_path"
                ],
                "/etc/campus-meals/p4/network.env": self.backend.apps[self.role][
                    "env_path"
                ],
                "/etc/campus-meals/p4/runtime-db": str(
                    self.fixture.directory / "db.env"
                ),
            }
            if absolute in mapped:
                return self.backend.file(mapped[absolute])
        return super().path(absolute)

    def private_snapshot(self) -> dict[str, Any]:
        # The isolated fixture uses inline synthetic environment credentials;
        # production profile/secret mount semantics are tested separately.
        return self.backend.snapshot(self.role)

    def container(self, name: str) -> dict[str, Any]:
        names = {
            "campus-meals-primary": self.fixture.run_id + "-db",
            "campus-meals-ingress": self.backend.ingresses.get(self.role, {}).get(
                "container"
            ),
        }
        mapped = names.get(name)
        if not isinstance(mapped, str) or not mapped:
            raise RemoteError("Unsupported fixture guest container.")
        return self.backend.container(mapped)

    def docker(self, *args: str, mutate: bool = False) -> str:
        self.backend.check_network()
        self.container("campus-meals-ingress")
        mapped = tuple(
            self.backend.ingresses[self.role]["container"]
            if value == "campus-meals-ingress"
            else value
            for value in args
        )
        try:
            return self.backend.docker(*mapped)
        except Exception:
            if mutate:
                raise RemoteUncertain(
                    "Fixture guest mutation needs reconciliation."
                ) from None
            raise

    def sql(self, statement: str) -> str:
        self.backend.check_network()
        self.container("campus-meals-primary")
        return self.run(
            [
                "docker",
                "--context",
                "desktop-linux",
                "exec",
                "-i",
                self.fixture.run_id + "-db",
                "sh",
                "-ec",
                'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec mariadb -uroot -NB --batch --raw campus_meals_release_test',
            ],
            data=statement,
            timeout=120,
        )


class DockerFixtureTransport:
    """Emulate the guest boundary, delegate effects to the existing owned driver.

    This tests the remote adapter, protocol, controller, production ingress/SQL
    guest actions and real HTTP/SQL/Docker effects. It does not prove production
    filesystem, sudo, SSH or host-network Compose semantics.
    """

    def __init__(self, fixture: Fixture, document: dict[str, Any]) -> None:
        self.fixture = fixture
        self.document = document
        self.backend = LocalDockerBackend(fixture.directory / "inventory.json")
        self.owner: dict[str, Any] | None = None
        self.writes: list[dict[str, Any]] = []
        self.business_receipts: list[dict[str, Any]] = []
        self.business_scopes: dict[tuple[str, str], dict[str, Any]] = {}
        self.rpc_calls = 0
        self.settings_refs = {
            role: self.guest(role, "fixture-prepare-0001").prepare_settings_reference()
            for role in self.backend.apps
        }

    def guest(self, role: str, run_id: str, token: str | None = None) -> FixtureGuest:
        return FixtureGuest(
            GuestContext(
                role=role,
                root=self.fixture.directory,
                inventory_identity=expected_identity(self.document, role),
                run_id=run_id,
                token=token,
            ),
            self.backend,
            self.fixture,
        )

    def manifest(self, variant: str) -> dict[str, Any]:
        value = dict(self.fixture.manifests[variant])
        value["format"] = 2
        value.pop("settings_sha256")
        value["settings_refs"] = dict(self.settings_refs)
        return validate_release_manifest(value)

    def business_scope(
        self, role: str, run_id: str, version: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        key = (role, run_id)
        if key not in self.business_scopes:
            selected = self.fixture.client("business-scope")
            self.business_scopes[key] = {
                "format": 1,
                "synthetic_student": {
                    **selected["student"],
                    "password": self.fixture.secret_values[2],
                },
                "authorizations": {
                    run_id: {
                        **selected["inventory"],
                        "operation": "rollback" if "rollback" in run_id else "release",
                        "role": role,
                        "vm_id": self.document["hosts"][role]["vm_id"],
                        "version": version,
                        "quantity": 1,
                        "max_orders": 1,
                        "expires_epoch": time.time() + 600,
                    }
                },
            }
        return authorization(
            self.business_scopes[key],
            role,
            run_id,
            self.document["hosts"][role]["vm_id"],
            version,
            time.time(),
        )

    def business(self, guest: FixtureGuest, version: str) -> dict[str, Any]:
        student, scope = self.business_scope(guest.role, guest.context.run_id, version)

        def http(
            method: str, path: str, body: bytes | None, headers: dict[str, str]
        ) -> tuple[int, list[tuple[str, str]], bytes]:
            self.backend.check_network()
            self.backend.container(self.backend.client)
            # The fixed target comes from the labelled, isolated fixture, not
            # from the business request. Synthetic secrets travel on stdin.
            value = json.loads(
                guest.run(
                    [
                        "docker",
                        "--context",
                        "desktop-linux",
                        "exec",
                        "-i",
                        self.backend.client,
                        "python",
                        "-c",
                        HTTP_PROBE,
                        self.backend.apps[guest.role]["ip"],
                    ],
                    data=json.dumps(
                        {
                            "method": method,
                            "path": path,
                            "body": body.decode() if body is not None else None,
                            "headers": headers,
                        }
                    ),
                    mutate=method != "GET",
                )
            )
            return (
                int(value["status"]),
                [(str(k), str(v)) for k, v in value["headers"]],
                base64.b64decode(value["content"], validate=True),
            )

        result = workflow(
            Client(guest.role, version, http),
            student,
            scope,
            self.fixture.directory / "business" / guest.context.run_id / guest.role,
            guest.context.run_id,
        )
        self.business_receipts.append(result)
        return result

    def send(self, role: str, envelope: dict[str, Any]) -> dict[str, Any]:
        self.rpc_calls += 1
        action, payload = envelope["action"], envelope["payload"]
        if action == "identity":
            self.backend.check_network()
            return expected_identity(self.document, role)
        if action == "lock.acquire":
            if self.owner is not None:
                raise RemoteError("Another target operation owns this fixture.")
            self.owner = {"run_id": envelope["run_id"], "token": secrets.token_hex(32)}
            return {"token": self.owner["token"]}
        if action in {"lock.assert", "lock.release"}:
            if self.owner != {"run_id": envelope["run_id"], "token": envelope["token"]}:
                raise RemoteError("Wrong fixture operation owner.")
            if action == "lock.release":
                self.owner = None
            return {"owned": True}
        if action == "release.preflight":
            local_manifest = dict(payload["manifest"])
            local_manifest["format"] = 1
            local_manifest.pop("settings_refs")
            local_manifest["settings_sha256"] = self.fixture.manifests["v1"][
                "settings_sha256"
            ]
            self.backend.preflight(local_manifest)
        if action in {
            "release.preflight",
            "release.snapshot",
            "release.archive",
            "release.config",
            "release.reload",
            "release.data_capture",
            "release.data_verify",
        }:
            return dispatch(
                action,
                payload,
                self.guest(role, envelope["run_id"], envelope.get("token")),
            )
        fields = {
            "release.replace": {"image_id", "version", "settings_ref"},
            "release.ready": {"image_id", "version", "settings_ref"},
            "release.business": {"version", "settings_ref"},
            "release.business_preflight": {"version", "settings_ref"},
        }
        if (
            role not in self.backend.apps
            or action not in fields
            or set(payload) != fields[action]
        ):
            raise RemoteError("Unknown fixture action or payload fields.")
        guest = self.guest(role, envelope["run_id"], envelope.get("token"))
        guest.settings_ref = validate_reference(payload["settings_ref"])
        current = guest.snapshot()
        if action == "release.business_preflight":
            self.business_scope(role, envelope["run_id"], payload["version"])
            return {
                "status": "PASS",
                "role": role,
                "version": payload["version"],
                "scope_validated": True,
            }
        if action == "release.business":
            if current["version"] != payload["version"]:
                raise ReleaseError("Fixture business gate requires the replaced app.")
            return self.business(guest, payload["version"])
        if action == "release.replace":
            self.backend.replace(role, payload["image_id"], payload["version"])
            # A real accepted order while this app is excluded uses the other app.
            row = self.fixture.client("place-live-order")
            if row["response_node"] == role:
                raise RuntimeError("Traffic reached the excluded application.")
            self.writes.append(row)
            return guest.snapshot()
        if action == "release.ready":
            self.backend.ready(role, payload["image_id"], payload["version"])
            return {"ready": True}
        raise RemoteError("Unknown fixture action.")


def run(directory: Path) -> dict[str, Any]:
    fixture = Fixture(directory)
    try:
        fixture.prepare()
        document = inventory(fixture)
        transport = DockerFixtureTransport(fixture, document)
        protected = {
            name: fixture.inspect(fixture.run_id + "-" + name)["Id"]
            for name in ("db", "redis", "client")
        }
        gateway = Gateway(
            document,
            transport,
            directory / "gateway-upgrade.json",
            "remote-c-upgrade-" + uuid4().hex[:12],
        )
        upgraded = execute(
            gateway, directory / "remote-upgrade", transport.manifest("v2")
        )
        assert upgraded["status"] == "committed" and transport.owner is None
        gateway = Gateway(
            document,
            transport,
            directory / "gateway-rollback.json",
            "remote-c-rollback-" + uuid4().hex[:12],
        )
        rolled = execute(
            gateway,
            directory / "remote-rollback",
            transport.manifest("v2"),
            previous=upgraded,
        )
        assert rolled["status"] == "rolled_back" and transport.owner is None
        assert len(transport.writes) == 4 and all(
            row["existing_session_reused"] for row in transport.writes
        )
        assert len(transport.business_receipts) == 4 and all(
            row["cancellation_confirmed"] and row["inventory_consistent"]
            for row in transport.business_receipts
        )
        for name, identifier in protected.items():
            assert fixture.inspect(fixture.run_id + "-" + name)["Id"] == identifier
        result = {
            "passed": True,
            "ssh_calls": 0,
            "cloud_api_calls": 0,
            "actual_apps_upgraded_and_rolled_back": 2,
            "actual_ingresses": 2,
            "accepted_orders_during_exclusion": len(transport.writes),
            "candidate_business_orders_created_retried_cancelled": len(
                transport.business_receipts
            ),
            "guest_private_settings_references": True,
            "guest_private_data_checkpoints": True,
            "prior_order_and_session_preserved": True,
            "inventory_mismatches": 0,
            "protected_local_services_unchanged": len(protected),
            "rpc_calls": transport.rpc_calls,
            "production_guest_ingress_and_sql_handlers": True,
            "boundary": "Remote adapter, guest ingress/SQL handlers and owned local Docker effects; production SSH/sudo/filesystem/host-network Compose pending.",
        }
        (directory / "remote-result.json").write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8"
        )
        print(json.dumps(result), flush=True)
        return result
    finally:
        fixture.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    run(args.output.resolve())


if __name__ == "__main__":
    main()
