"""Real HTTPS reads plus the existing explicitly authorized guest business trial.

Credentials remain on the edge. The business helper checks login, one order,
same-key retry, cancellation and logout against the direct app listener.
HTTPS ingress checks are reported separately, never as an HTTPS order trial.
"""

import http.client
import ipaddress
import json
import re
import socket
import ssl
from pathlib import Path
from typing import Any

from deploy.p4.release_settings import validate_reference
from deploy.p7.vip.stage import sha
from deploy.remote.core import Gateway, RemoteError


class Verifier:
    def __init__(self, gateway: Gateway, settings: dict[str, Any], ca: Path):
        if set(settings) != {
            "address",
            "ports",
            "ca_sha256",
            "settings_refs",
            "version",
            "business_authorized",
        }:
            raise RemoteError("Use exact reviewed verification settings.")
        address = ipaddress.IPv4Address(settings["address"])
        if address.is_loopback or address.is_multicast or address.is_unspecified:
            raise RemoteError("Invalid reviewed HTTPS address.")
        if (
            settings["ports"] != {"edge-app-01": 443, "edge-app-02": 8443}
            or not re.fullmatch(r"p4-[a-f0-9]{16}", settings["version"])
            or settings["business_authorized"] is not True
            or set(settings["settings_refs"]) != {"edge-app-01", "edge-app-02"}
        ):
            raise RemoteError(
                "Verify the two project contacts and explicit synthetic business scope."
            )
        for value in settings["settings_refs"].values():
            validate_reference(value)
        if sha(ca.read_bytes()) != settings["ca_sha256"]:
            raise RemoteError("Reviewed CA differs.")
        self.gateway, self.settings, self.ca = gateway, settings, ca

    def tls(self, role: str) -> bool:
        if sha(self.ca.read_bytes()) != self.settings["ca_sha256"]:
            raise RemoteError("CA changed since review.")
        context = ssl.create_default_context(cafile=str(self.ca))
        address, port = self.settings["address"], self.settings["ports"][role]

        class Pinned(http.client.HTTPSConnection):
            def connect(self) -> None:
                self.sock = context.wrap_socket(
                    socket.create_connection((address, port), timeout=8),
                    server_hostname="campus-meals.test",
                )

        connection = Pinned("campus-meals.test", port, timeout=8, context=context)
        try:
            connection.request("GET", "/readyz", headers={"Host": "campus-meals.test"})
            response = connection.getresponse()
            body = response.read(65537)
            if (
                response.status != 200
                or len(body) > 65536
                or json.loads(body).get("status") != "ready"
                or response.getheader("X-Meals-Ingress") != role
            ):
                raise RemoteError(
                    "HTTPS hostname, ingress identity or readiness failed."
                )
        finally:
            connection.close()
        return True

    def preflight(self, role: str) -> None:
        self.tls(role)
        result = self.gateway.request(
            role,
            "release.business_preflight",
            {
                "version": self.settings["version"],
                "settings_ref": self.settings["settings_refs"][role],
            },
        )
        if any(
            result.get(k) != v
            for k, v in {
                "status": "PASS",
                "role": role,
                "version": self.settings["version"],
                "scope_validated": True,
            }.items()
        ):
            raise RemoteError("Existing guest business authorization is not ready.")

    def __call__(self, role: str) -> dict[str, bool]:
        self.tls(role)
        result = self.gateway.request(
            role,
            "release.business",
            {
                "version": self.settings["version"],
                "settings_ref": self.settings["settings_refs"][role],
            },
            mutate=True,
        )
        expected = {
            "status": "PASS",
            "role": role,
            "version": self.settings["version"],
            "created_orders": 1,
            "idempotent_retries": 1,
            "cancelled_orders": 1,
            "cancellation_confirmed": True,
            "inventory_consistent": True,
        }
        if any(
            type(result.get(k)) is not type(v) or result.get(k) != v
            for k, v in expected.items()
        ):
            raise RemoteError("The real business and session cleanup receipt failed.")
        # Existing reviewed helper returns PASS only after successful logout.
        self.tls(role)
        return {"tls": True, "business": True, "sessions": True}
