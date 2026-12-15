import json
import unittest
from pathlib import Path

from check import InvalidSnapshot, evaluate, unique_fields


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.snapshot = json.loads(Path(__file__).with_name("example.json").read_text())
        self.legs = self.snapshot["legs"]

    def test_inclusive_boundaries(self):
        self.assertEqual(
            evaluate(self.snapshot), {"attachment_diversity": True, "transit_overlap": True}
        )

    def test_requires_four_attachment_ases_in_selection(self):
        # The unselected members still bring two other ASes to the roster.
        for member in ("n04", "n08"):
            self.snapshot["nodes"][member] = 102
        self.legs[1]["path"][-1] = 102
        self.assertFalse(evaluate(self.snapshot)["attachment_diversity"])

    def test_two_shared_transit_ases_fail(self):
        self.legs[1]["path"][2] = 202
        self.assertFalse(evaluate(self.snapshot)["transit_overlap"])

    def test_direct_leg_has_empty_transit_set(self):
        self.legs[0]["path"] = [101, 102]
        self.assertTrue(evaluate(self.snapshot)["transit_overlap"])

    def test_cross_leg_endpoint_overlap_excluded(self):
        self.legs[1]["path"] = [103, 201, 101, 102, 104]
        self.assertTrue(evaluate(self.snapshot)["transit_overlap"])

    def test_distinct_roster_members_required(self):
        for field in ("roster", "selected"):
            with self.subTest(field=field):
                changed = {**self.snapshot, field: ["n01"] + self.snapshot[field][:-1]}
                with self.assertRaises(InvalidSnapshot):
                    evaluate(changed)

    def test_selection_size(self):
        with self.assertRaises(InvalidSnapshot):
            evaluate({**self.snapshot, "selected": self.snapshot["selected"][:-1]})

    def test_foreign_selection(self):
        self.snapshot["selected"][-1] = "foreign"
        with self.assertRaises(InvalidSnapshot):
            evaluate(self.snapshot)

    def test_enrollment_coverage(self):
        del self.snapshot["nodes"]["n10"]
        with self.assertRaises(InvalidSnapshot):
            evaluate(self.snapshot)

    def test_wrong_leg_direction(self):
        self.legs[0]["path"].reverse()
        with self.assertRaises(InvalidSnapshot):
            evaluate(self.snapshot)

    def test_unselected_leg_endpoint(self):
        self.legs[0].update(src="n11", path=[105, 102])
        with self.assertRaises(InvalidSnapshot):
            evaluate(self.snapshot)

    def test_two_different_ordered_pairs_required(self):
        self.snapshot["legs"] = [self.legs[0], {**self.legs[0], "path": [101, 102]}]
        with self.assertRaises(InvalidSnapshot):
            evaluate(self.snapshot)

    def test_repeated_ases_are_outside_profile(self):
        self.legs[0]["path"] = [101, 201, 201, 102]
        with self.assertRaises(InvalidSnapshot):
            evaluate(self.snapshot)

    def test_as_number_range_and_type(self):
        for value in (0, -1, 1 << 48, True, 101.0, "101"):
            with self.subTest(value=value):
                self.legs[0]["path"][1] = value
                with self.assertRaises(InvalidSnapshot):
                    evaluate(self.snapshot)
        self.legs[0]["path"][1:3] = [1, (1 << 48) - 1]
        self.assertTrue(evaluate(self.snapshot)["transit_overlap"])

    def test_duplicate_json_fields_rejected(self):
        with self.assertRaises(InvalidSnapshot):
            json.loads('{"nodes": {"n01": 1, "n01": 2}}', object_pairs_hook=unique_fields)


if __name__ == "__main__":
    unittest.main()
