"""Application policy choice, unit separation and verification against independent pins."""

from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from committee import demo
from committee.chains import example, normalize
from committee.selection import (BENCHMARK, Candidate, ExposurePolicy, POLICY, bounded_exposure,
                                 digest, freeze, passes, select)
from committee.service import ROOT, statement, verify_lab


class PolicyTests(TestCase):
    def test_limit_encoding(self):
        self.assertEqual(BENCHMARK.commitment(), digest("policy", POLICY))
        members, votes = ExposurePolicy("members", 4), ExposurePolicy("votes", 4000)
        self.assertEqual(members.cap_bps, votes.cap_bps)
        self.assertNotEqual(members.commitment(), votes.commitment())
        for unit, bound in (("members", 11), ("members", -1), ("members", True),
                            ("votes", 10001), ("votes", -1), ("votes", "1000"), ("sites", 3)):
            with self.assertRaises(ValueError):
                ExposurePolicy(unit, bound)

    def test_count_and_vote_policies_are_distinct(self):
        rows = [Candidate(str(i), 1, bit, str(i), ()) for i, bit in
                enumerate((1, 2, 4, 8, 1, 2, 4, 8, 1, 2))]
        count = ExposurePolicy("members", 3)
        share = ExposurePolicy("votes", 3000)
        self.assertTrue(passes(rows, count))
        self.assertTrue(passes(rows, share))
        rows[0] = replace(rows[0], weight=10)
        self.assertTrue(passes(rows, count))
        self.assertFalse(passes(rows, share))
        self.assertTrue(passes(rows, ExposurePolicy("members", 10)))
        rows[3] = replace(rows[3], upper=1)
        rows[7] = replace(rows[7], upper=1)
        self.assertTrue(bounded_exposure(rows, ExposurePolicy("members", 10)))
        self.assertFalse(passes(rows, ExposurePolicy("members", 10)))

    def test_policy_pinned_before_draw(self):
        snapshot = normalize(example("ethereum", 10))
        report = demo.catalog()
        batch, issuer, salts, window = demo.enrollment(snapshot, report, 10)
        count = ExposurePolicy("members", 3)
        frozen, pool = freeze(snapshot, batch, issuer, report, salts, window, policy=count)
        with self.assertRaisesRegex(ValueError, "wrong selection policy"):
            select(pool, frozen, demo.beacon(), policy=ExposurePolicy("votes", 3000))

    def test_auditor_rejects_reinterpreted_receipt(self):
        base = ROOT / "committee/recorded"
        pins = demo.load(base / "member-limit/pins.json")
        receipt = demo.load(base / "member-limit/receipt.json")
        snapshot = normalize(example("ethereum"))
        count = ExposurePolicy("members", 3)
        result = receipt["body"]["result"]
        weights = {m["key"]: m["weight"] for m in snapshot["members"]}
        public = statement(pins["anchor"], pins["beacon"], result, weights, count)
        self.assertEqual(public["weights"], ["1"] * 10)
        self.assertEqual(public["capBps"], "3000")
        with patch("committee.service.bridge") as bridge:
            for wrong in (ExposurePolicy("votes", 3000), ExposurePolicy("members", 4), BENCHMARK):
                with self.assertRaisesRegex(ValueError, "wrong snapshot or policy"):
                    verify_lab(snapshot, pins, receipt, demo.catalog()["epoch"], base / "keys",
                               policy=wrong)
            bridge.assert_not_called()
