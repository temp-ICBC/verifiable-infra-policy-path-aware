"""Small public controls for the offline RIS analysis. No private inputs needed."""
from collections import Counter
import random
import unittest

from committee.ris_study import (auc, leave_one_out, likelihood_model, overloaded,
                                 projections, replay, stopping_bits, wilson)


class RISSensitivity(unittest.TestCase):
    def test_mask_counter_matches_reference(self):
        rng = random.Random(127)
        for bits in (16, 172):
            for _ in range(100):
                group = [rng.getrandbits(bits) for _ in range(10)]
                counts = Counter(j for m in group for j in range(bits) if m & (1 << j))
                self.assertEqual(overloaded(group), sum(1 << j for j, c in counts.items() if c > 3))

    def test_projection_keeps_endpoints(self):
        bits, masks = projections([[(1, 2, 4), (1, 3, 4), (1, 5, 6, 4)]])
        self.assertEqual(masks["union", 2], [sum(bits[i] for i in [1, 2, 3, 4])])
        self.assertEqual(masks["intersection", None], [bits[1] | bits[4]])

    def test_cluster_deletion(self):
        result = leave_one_out(["a", "a", "b", "c"], [[0, 1], [1, 2], [2, 3]],
                               [True, False, False])
        self.assertEqual(result, dict(clusters=3, estimable=3, minTrials=1,
                                     minPass=0., maxPass=1.))

    def test_wilson_and_stopping(self):
        lo, hi = wilson(50, 100)
        self.assertAlmostEqual(lo, .40383153)
        self.assertAlmostEqual(hi, .59616847)
        self.assertEqual(stopping_bits(.5, 2), 1.5)
        self.assertEqual(stopping_bits(0., 8), 0.)
        self.assertEqual(stopping_bits(1., 8), 0.)

    def test_auc_and_calibration(self):
        self.assertEqual(auc([2, 1, 1, 0], [1, 1, 0, 0]), .875)
        p, q = likelihood_model([True]*5+[False]*10, [list(range(10)), list(range(5, 15))],
                                [False, True])
        self.assertAlmostEqual(p, 1/7)
        self.assertAlmostEqual(q, 11/17)

    def test_replay_respects_first_success_and_exhaustion(self):
        keys = [("union", 1), ("union", 2), ("union", None), ("intersection", None)]
        unique = [1 << i for i in range(10)]
        masks = {k: unique if k[1] == 1 else [1]*10 for k in keys}
        rates = {k: (.5, .5, .5) for k in keys}
        result = replay([True]*5+[False]*5, masks, rates, 1, 0, rounds=10, blocks=2)
        for row in result["rows"]:
            success = row["routes"] == 1
            self.assertEqual(row["meanPass"], int(success))
            self.assertEqual(row["meanRejects"], 0 if success else row["budget"])
            self.assertEqual(row["median"]["likelihood"], .5)
