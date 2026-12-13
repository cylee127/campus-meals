"""Pinned SSH upload and fixed RPC for reviewed VIP maintenance, disabled by default."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from deploy.p7.vip import rpc, stage
from deploy.p7.vip.lifecycle import validate as validate_install
from deploy.remote.core import (
    Gateway,
    RemoteError,
    RemoteUncertain,
    atomic_json,
    private_path,
)
from deploy.remote.transport import SshTransport, ssh_runtime


class VipSSH:
    def __init__(
        self, connection: SshTransport, journal: Path, *, enabled: bool = False
    ):
        self.connection = connection
        self.journal = private_path(journal)
        self.enabled = enabled
        self.uncertain = False

    def identity(self, role: str) -> dict[str, Any]:
        if self.connection.inventory is None or role not in (
            "edge-app-01",
            "edge-app-02",
        ):
            raise RemoteError("Bind a reviewed project edge inventory.")
        node = self.connection.inventory["hosts"][role]
        return {
            **{key: node[key] for key in ("vm_id", "hostname", "ip")},
            "network_id": self.connection.inventory["network_id"],
        }

    def check(
        self,
        role: str,
        identity: dict[str, Any],
        gateway: Gateway | None,
        *,
        mutate: bool,
    ) -> None:
        if not self.enabled or not self.connection.enabled or self.uncertain:
            raise RemoteError("VIP transport is disabled or requires reconciliation.")
        self.connection.verify_settings()
        if identity != self.identity(role):
            raise RemoteError("VIP request differs from the pinned SSH inventory.")
        if mutate and (
            gateway is None
            or gateway.token is None
            or gateway.operation != "ingress"
            or gateway.inventory != self.connection.inventory
            or gateway.uncertain
            or gateway.held
        ):
            raise RemoteError("Acquire the matching ops ingress lock first.")

    def _send(
        self, role: str, command: str, data: str, request_id: str, action: str
    ) -> dict[str, Any]:
        if not self.enabled or not self.connection.enabled or self.uncertain:
            raise RemoteError("VIP transport is disabled or uncertain.")
        if len(data.encode()) > stage.LIMIT * 3:
            raise RemoteError("Oversized SSH request.")
        path = private_path(self.journal / (request_id + ".json"))
        if path.exists():
            raise RemoteError("Preserve the existing SSH request journal.")
        record = {
            "request_id": request_id,
            "role": role,
            "action": action,
            "request_sha256": stage.sha(data.encode()),
            "phase": "intent",
        }
        atomic_json(path, record)
        executable, environment = ssh_runtime()
        try:
            process = self.connection.runner(
                [
                    executable,
                    "-F",
                    "ssh.conf",
                    "-T",
                    "-oForwardAgent=no",
                    "-oUpdateHostKeys=no",
                    role,
                    command,
                ],
                input=data,
                text=True,
                capture_output=True,
                check=False,
                timeout=self.connection.timeout,
                cwd=self.connection.config.parent,
                env=environment,
            )
            if len(process.stdout) > 2_000_000:
                raise ValueError
            response = json.loads(process.stdout)
            if (
                process.returncode != 0
                or not isinstance(response, dict)
                or set(response) != {"request_id", "ok", "result"}
                or response["request_id"] != request_id
                or response["ok"] is not True
                or not isinstance(response["result"], dict)
            ):
                raise ValueError
            record.update(phase="complete", response_sha256=stage.digest(response))
            atomic_json(path, record)
            return dict(response["result"])
        except BaseException:
            self.uncertain = True
            # Keep the original intent if recording the ambiguity also fails.
            try:
                atomic_json(path, record | {"phase": "uncertain"})
            except BaseException:
                pass
            raise RemoteUncertain(
                "VIP SSH outcome is uncertain; preserve ops and guest journals, never replay."
            ) from None

    def upload(
        self, review: dict[str, Any], archive: bytes, gateway: Gateway
    ) -> dict[str, Any]:
        stage.validate(review, time.time())
        self.check(review["role"], review["identity"], gateway, mutate=True)
        files = stage.unpack(archive, review["archive_sha256"], review["bundle_sha256"])
        source = files["deploy/p7/vip/stage.py"]
        if stage.sha(source) != review["bootstrap_sha256"]:
            raise RemoteError("Reviewed bootstrap differs.")
        envelope: dict[str, Any] = {
            "request_id": str(uuid4()),
            "review": review,
            "archive_base64": base64.b64encode(archive).decode(),
        }
        script = (
            "import json\nnamespace={'__name__':'reviewed_vip_bootstrap'}\n"
            + "exec(compile("
            + repr(source.decode())
            + ",'reviewed-vip-stage','exec'),namespace)\n"
            + "envelope=json.loads("
            + repr(json.dumps(envelope, allow_nan=False))
            + ")\n"
            + "try:\n print(json.dumps(namespace['bootstrap'](envelope,"
            + repr(review["bootstrap_sha256"])
            + ")))\n"
            + "except BaseException:\n print(json.dumps({'request_id':envelope['request_id'],'ok':False,'uncertain':True}))\n raise SystemExit(3)\n"
        )
        result = self._send(
            review["role"],
            "sudo -n /usr/bin/python3 -I -B -",
            script,
            envelope["request_id"],
            "stage",
        )
        if any(
            result.get(k) != v
            for k, v in {
                "status": "PASS",
                "phase": "staged",
                "role": review["role"],
                "bundle_sha256": review["bundle_sha256"],
                "service_changes": 0,
            }.items()
        ):
            self.uncertain = True
            raise RemoteUncertain(
                "Staging completion receipt differs; inspect without replay."
            )
        return result

    def invoke(
        self,
        role: str,
        action: str,
        run_id: str,
        bundle: str,
        payload: dict[str, Any],
        gateway: Gateway | None = None,
    ) -> dict[str, Any]:
        envelope: dict[str, Any] = {
            "format": 1,
            "request_id": str(uuid4()),
            "role": role,
            "action": action,
            "run_id": run_id,
            "identity": self.identity(role),
            "bundle_sha256": bundle,
            "payload": payload,
            "execute": action != "inspect",
        }
        rpc.validate(envelope)
        if action == "install":
            validate_install(payload, time.time())
        self.check(role, envelope["identity"], gateway, mutate=action != "inspect")
        command = (
            "sudo -n /usr/bin/python3 -I -B "
            + stage.PREFIX
            + "/"
            + bundle
            + "/deploy/p7/vip/rpc.py"
        )
        return self._send(
            role,
            command,
            json.dumps(envelope, allow_nan=False),
            envelope["request_id"],
            action,
        )
