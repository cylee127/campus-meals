"""Negative controls on actual, redacted evidence. No VM or Docker operations."""

from __future__ import annotations

import copy
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from reproduction.availability.client import decisions
from reproduction.availability.drill import validate_ledger
from reproduction.availability.verify import EV, Record, read, verify
from reproduction.local_stack.guest import Client


class EvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.data = read(EV / "availability-checks.json")

    def rejected(self, key: str, value: object) -> None:
        with self.assertRaises(AssertionError):
            verify(self._mutate(key, value))

    def _mutate(self, key: str, value: object) -> Record:
        item = copy.deepcopy(self.data)
        node = item
        for i in key.split(".")[:-1]:
            node = node[int(i)] if isinstance(node, list) else node[i]
        node[key.split(".")[-1]] = value
        return item

    def test_actual(self) -> None:
        with redirect_stdout(StringIO()):
            verify(self.data)
        self.assertEqual(decisions(), self.data["gates"])

    def test_reject_new_target(self) -> None:
        self.rejected(
            "plans.delete.targets",
            self.data["plans"]["delete"]["targets"] + ["outsider"],
        )

    def test_reject_unexpected_drift(self) -> None:
        self.rejected("plans.delete.drift", 1)

    def test_reject_fault_scope(self) -> None:
        self.rejected("cases.3.stop", ["app1"])

    def test_reject_unreachable_marked_success(self) -> None:
        self.rejected("cases.4.closed.accepted", True)

    def test_reject_session_loss(self) -> None:
        self.rejected("cases.0.http.sessions", False)

    def test_reject_mislabelled_mixed_requests(self) -> None:
        self.rejected("cases.2.http.result", [201] * 10)

    def test_reject_false_fallback(self) -> None:
        self.rejected("cases.3.http.apps", ["app1", "app2"])

    def test_reject_timing_mixup(self) -> None:
        self.rejected("cases.1.http.ended_ns", [0] * 10)

    def test_reject_stock_drift(self) -> None:
        self.rejected("cases.3.ledger.campus_meals.used", 123)

    def test_reject_different_trial_records(self) -> None:
        self.rejected("cases.2.ledger.campus_meals_bench.orders", 1)

    def test_reject_ambiguous_promotion(self) -> None:
        self.rejected("gates.table.31.allowed", True)

    def test_reject_larger_availability_claim(self) -> None:
        self.rejected("ops.through_ssh", 254)

    def test_requires_new_approval(self) -> None:
        self.rejected("retirement", {"executed": True, "approved_after_plan": False})

    def test_refuse_duplicate_consumption(self) -> None:
        curr = copy.deepcopy(self.data["cases"][4]["ledger"])
        curr["campus_meals"]["used"] += 1
        with self.assertRaises(AssertionError):
            validate_ledger(self.data["initial"], curr, 7)

    def test_unkeyed_post_never_replayed(self) -> None:
        with patch("reproduction.local_stack.guest.HTTPConnection") as conn:
            conn.return_value.request.side_effect = OSError("closed")
            with self.assertRaises(OSError):
                Client().request("/api/session", 200, {})
            self.assertEqual(conn.call_count, 1)


if __name__ == "__main__":
    unittest.main()
