"""Negative controls for the packaged, read-only receipt checks."""

import json
import unittest
from copy import deepcopy

from reproduction.verify import EVIDENCE, verify_lab, verify_switch


class ReceiptTest(unittest.TestCase):
    def test_both_originals(self) -> None:
        verify_lab(json.loads((EVIDENCE / "reproduction.json").read_bytes()))
        verify_switch(json.loads((EVIDENCE / "promotion.json").read_bytes()))

    def test_reject_duplicate_hashes_or_changed_file(self) -> None:
        report = json.loads((EVIDENCE / "reproduction.json").read_bytes())
        manifest = report["source_manifest"]
        for bad in (
            manifest + [manifest[0]],
            [{"path": x["path"], "sha256": "0" * 64} for x in manifest],
        ):
            with self.subTest(count=len(bad)), self.assertRaises(ValueError):
                verify_lab(dict(report, source_manifest=bad))

    def test_reject_unreturned_resources_or_reused_instances(self) -> None:
        report = json.loads((EVIDENCE / "reproduction.json").read_bytes())
        first = report["cycles"][0]
        for field, bad in [
            ("identity_digest", first["identity_digest"]),
            ("console", first["console"]),
            ("empty_lab_state", False),
            ("returned", first["live"]),
        ]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                altered = deepcopy(report)
                altered["cycles"][1][field] = bad
                verify_lab(altered)

    def test_reject_invalid_plan_or_missing_approval(self) -> None:
        report = json.loads((EVIDENCE / "reproduction.json").read_bytes())
        for field, bad in [
            ("updates", 1),
            ("replacements", 1),
            ("drift", 1),
            ("protected", 1),
            ("operator_approved_after_plan", False),
            (
                "actions",
                {
                    "cloudstack_instance.lab": "delete",
                    "cloudstack_network.other": "delete",
                },
            ),
        ]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                altered = deepcopy(report)
                altered["cycles"][0]["plans"][2][field] = bad
                verify_lab(altered)

    def test_reject_wrong_counters_and_unfenced_writer(self) -> None:
        report = json.loads((EVIDENCE / "promotion.json").read_bytes())
        for field, bad in [
            ("positions_equal", False),
            ("writer_stopped_and_unreachable", False),
            ("confirmed_lost", 1),
            ("old_primary_denied", 0),
            ("http_codes", [201, 201, 201, 200]),
            ("session_preserved", False),
            ("final", dict(report["attempts"][-1]["final"], remaining=27)),
        ]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                altered = deepcopy(report)
                altered["attempts"][-1][field] = bad
                verify_switch(altered)
