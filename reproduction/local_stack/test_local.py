"""No Docker or Terraform daemon is contacted by these tests."""

from __future__ import annotations

import itertools
import unittest
from unittest.mock import Mock, patch

from reproduction.local_stack.guest import Client, gates, incident
from reproduction.local_stack.incidents import verify_restart
from reproduction.local_stack.lifecycle import (
    LABEL,
    ROLES,
    TARGETS,
    Lab,
    Record,
    normalization,
    protected,
    validate,
)
from reproduction.local_stack.verify_result import CATALOG_DIGESTS, ROOT, verify_input


def fixture() -> Record:
    changes = []
    for name, role in TARGETS.items():
        before: Record = {
            "id": name,
            "name": "lab" + ("-" + role if role else ""),
            "labels": [{"label": LABEL, "value": "lab"}],
            "internal": True,
            "networks_advanced": [{"name": "lab"}],
            "mounts": [],
            "image": ROLES.get(role),
        }
        changes.append(
            dict(
                address=name,
                mode="managed",
                provider_name="registry.terraform.io/kreuzwerker/docker",
                change=dict(actions=["delete"], before=before),
            )
        )
    return {"resource_changes": changes}


def examine(data: Record) -> None:
    validate(
        data, "lab", "delete", {k: k for k in TARGETS}, {v: v for v in ROLES.values()}
    )


class CatalogEvidence(unittest.TestCase):
    def test_submission_and_archived_inputs(self) -> None:
        for rel, (archived, submitted, _) in CATALOG_DIGESTS.items():
            with self.subTest(path=rel):
                data = (ROOT / rel).read_bytes()
                verify_input(rel, data, submitted)
                verify_input(rel, data, archived)
                with self.assertRaises(AssertionError):
                    verify_input(rel, data + b" ", archived)
                with self.assertRaises(AssertionError):
                    verify_input("other.csv", data, archived)
                with self.assertRaises(AssertionError):
                    verify_input(rel, data, "0" * 64)


class Guards(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = fixture()
        self.first = self.plan["resource_changes"][0]
        self.obj = self.first["change"]["before"]

    def test_exact(self) -> None:
        self.assertEqual(len(TARGETS), 12)
        examine(self.plan)

    def test_duplicate(self) -> None:
        self.plan["resource_changes"].append(self.first)
        self.assertRaises(AssertionError, examine, self.plan)

    def test_missing(self) -> None:
        self.plan["resource_changes"].pop()
        self.assertRaises(AssertionError, examine, self.plan)

    def test_destructive_replace(self) -> None:
        self.first["change"]["actions"] = ["delete", "create"]
        self.assertRaises(AssertionError, examine, self.plan)

    def test_foreign_address(self) -> None:
        self.first["address"] = "cloudstack_instance.untouchable"
        self.assertRaises(AssertionError, examine, self.plan)

    def test_substituted_identity(self) -> None:
        self.obj["id"] = "different"
        self.assertRaises(AssertionError, examine, self.plan)

    def test_drift(self) -> None:
        self.plan["resource_drift"] = [self.first]
        self.assertRaises(AssertionError, examine, self.plan)

    def test_unmarked(self) -> None:
        self.obj["labels"] = []
        self.assertRaises(AssertionError, examine, self.plan)

    def test_public_port(self) -> None:
        self.obj["ports"] = [1]
        self.assertRaises(AssertionError, examine, self.plan)

    def test_foreign_network(self) -> None:
        self.obj["networks_advanced"] = [{"name": "other"}]
        self.assertRaises(AssertionError, examine, self.plan)

    def test_mount(self) -> None:
        self.obj["mounts"] = [
            dict(type="bind", read_only=True, source="/var/run/docker.sock")
        ]
        self.assertRaises(AssertionError, examine, self.plan)

    def test_cloud_provider(self) -> None:
        self.first["provider_name"] = "registry.terraform.io/cloudstack/cloudstack"
        self.assertRaises(AssertionError, examine, self.plan)

    def test_protected(self) -> None:
        baseline = {"containers": ["fixture"]}
        self.assertRaises(
            AssertionError, protected, baseline, {"containers": []}, False
        )
        self.assertRaises(
            AssertionError,
            protected,
            baseline,
            {"containers": ["fixture", "foreign"]},
            True,
        )

    def test_wrong_workspace(self) -> None:
        self.assertRaises(ValueError, Lab, "../terraform")

    def test_refresh_retains_addresses(self) -> None:
        self.first["change"] = dict(
            actions=["update"],
            before=dict(id="a", dns=None),
            after=dict(id="a", dns=[]),
        )
        normalization(dict(resource_drift=[self.first]))
        self.first["change"]["after"]["dns"] = ["foreign"]
        self.assertRaises(
            AssertionError, normalization, dict(resource_drift=[self.first])
        )

    def test_only_mac_can_vary(self) -> None:
        lab = Mock()
        lab.name = "lab"
        lab.ids.return_value = {
            self.first["address"]: "id",
            "docker_network.private": "net",
        }
        lab.inspect.return_value = {
            "NetworkSettings": {
                "Networks": {
                    "lab": dict(MacAddress="new", IPAddress="address", NetworkID="net")
                }
            }
        }
        data = {"network_name": "lab", "mac_address": "old", "ip_address": "address"}
        nxt = dict(data, mac_address="new")
        self.first["change"] = dict(
            actions=["update"],
            before=dict(id="id", network_data=[data]),
            after=dict(id="id", network_data=[nxt]),
        )
        plan = dict(resource_drift=[self.first])
        self.assertEqual(verify_restart(lab, plan), 1)
        nxt["ip_address"] = "other"
        self.assertRaises(AssertionError, verify_restart, lab, plan)

    def test_fencing_truth_table(self) -> None:
        allowed = [
            bits for bits in itertools.product((True, False), repeat=5) if gates(*bits)
        ]
        self.assertEqual(allowed, [(True, False, True, True, True)])

    def test_cache_result_survives_order_response(self) -> None:
        with (
            patch.object(Client, "__init__", return_value=None),
            patch.object(Client, "request", autospec=True) as req,
        ):

            def answer(client: Client, path: str, *args: object) -> Record:
                if path == "/api/menus":
                    client.cache = "BYPASS"
                    return {"menus": [{}] * 5}
                client.cache = ""
                return {"order": {"id": 3}}

            req.side_effect = answer
            with patch("pathlib.Path.read_bytes", return_value=b"[1,2,3]"):
                self.assertEqual(
                    incident("cache"), dict(cache="BYPASS", menus=5, retry=200)
                )


if __name__ == "__main__":
    unittest.main()
