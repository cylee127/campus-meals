import unittest
from uuid import UUID

from verify_source_nat import source_nat_id


class SourceNatTests(unittest.TestCase):
    def setUp(self) -> None:
        self.network, self.zone, self.address, self.public_network = [
            str(UUID(int=i)) for i in range(1, 5)
        ]
        self.row: dict[str, object] = {
            "id": self.address,
            "zoneid": self.zone,
            "associatednetworkid": self.network,
            "networkid": self.public_network,
            "issourcenat": True,
            "state": "Allocated",
            "account": "sample",
        }

    def response(self, rows: list[dict[str, object]], count: int) -> dict[str, object]:
        return {
            "listpublicipaddressesresponse": {"count": count, "publicipaddress": rows}
        }

    def test_checks_guest_association_and_returns_only_id(self) -> None:
        payload = self.response([self.row], 1)
        self.assertEqual(
            source_nat_id(payload, self.network, self.zone, "sample"), self.address
        )
        with self.assertRaises(ValueError):
            source_nat_id(payload, self.public_network, self.zone, "sample")

    def test_requires_an_explicit_owner(self) -> None:
        payload = self.response([self.row], 1)
        with self.assertRaisesRegex(
            ValueError, "expected CloudStack account or project"
        ):
            source_nat_id(payload, self.network, self.zone)
        self.row["projectid"] = str(UUID(int=5))
        self.assertEqual(
            source_nat_id(
                payload, self.network, self.zone, project_id=str(UUID(int=5))
            ),
            self.address,
        )

    def test_refuses_partial_empty_and_ambiguous_results(self) -> None:
        for rows, count in [([self.row], 2), ([], 0), ([self.row, self.row.copy()], 2)]:
            with (
                self.subTest(count=count, rows=len(rows)),
                self.assertRaises(ValueError),
            ):
                source_nat_id(
                    self.response(rows, count), self.network, self.zone, "sample"
                )

    def test_refuses_missing_or_incorrect_identity(self) -> None:
        changes: list[dict[str, object]] = [
            {"associatednetworkid": None, "networkid": self.network},
            {"zoneid": self.public_network},
            {"issourcenat": False},
            {"state": "Releasing"},
            {"id": "not-an-id"},
        ]
        for changed in changes:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                source_nat_id(
                    self.response([self.row | changed], 1),
                    self.network,
                    self.zone,
                    "sample",
                )
        with self.assertRaises(ValueError):
            source_nat_id(
                self.response([self.row], 1), self.network, self.zone, "wrong"
            )
        with self.assertRaises(ValueError):
            source_nat_id(
                self.response([self.row], 1),
                self.network,
                self.zone,
                project_id=self.network,
            )
