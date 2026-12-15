"""Small exhaustive and independent checks of the offline selection study."""
from itertools import combinations
import json
from math import log2
from unittest import TestCase

from committee.selection_study import (AllocationIndex, HERE, budget_stats, fixture, groups, masks,
                              three_colourable, unrank_subset)


class SelectionStudyTests(TestCase):
    def test_subset_bijection(self):
        for size in range(8):
            for seats in range(size + 1):
                for rank, expected in enumerate(combinations(range(size), seats)):
                    self.assertEqual(tuple(unrank_subset(size, seats, rank)), expected)

    def test_committee_bijection(self):
        # Overlapping masks, unequal class sizes, repeated keys per class and
        # several qualifying subsets in one committee must not duplicate ranks.
        routes = (1, 2, 4, 3)
        sizes = (2, 3, 1, 2)
        keys = [r for r, count in zip(routes, sizes, strict=True) for _ in range(count)]
        for cap in (1, 2, 3):
            for k in (0, 2, 3, 4):
                index = AllocationIndex(routes, sizes, seats=3, cap=cap, group=k)
                expected = set()
                for ids in combinations(range(len(keys)), 3):
                    chosen = [keys[i] for i in ids]
                    if any(sum(bool(x & bit) for x in chosen) > cap for bit in (1, 2, 4)):
                        continue
                    if any(all(not x & y for x, y in combinations(g, 2))
                           for g in combinations(chosen, k)):
                        expected.add(ids)
                self.assertEqual(index.total, len(expected))
                self.assertEqual({index.unrank(i) for i in range(index.total)}, expected)
                for bad_rank in (-1, index.total):
                    with self.assertRaises(ValueError):
                        index.unrank(bad_rank)

    def test_fixture_counts(self):
        routes = masks(fixture())
        prior = json.loads((HERE / 'menu-study.json').read_text())
        for row in prior['exact']:
            if row['limit'] == 3:
                size = row['keysPerDistinguishedPath']
                sizes = (size,) * 4 + ((100 - size * 4) // 6,) * 6
                index = AllocationIndex(routes, sizes, group=4 if row['policy'] == 'both' else 0)
                self.assertEqual(index.total, row['count'])
                self.assertAlmostEqual(sum(q * m for q, m in zip(index.inclusion(), sizes)), 10)

    def test_entropy_includes_exhaustion(self):
        for p in (0, 0.01, .5, 1):
            b = 8
            result = budget_stats(p, b)
            probs = [p * (1 - p)**i for i in range(b)] + [(1 - p)**b]
            self.assertAlmostEqual(result['indexBits'], -sum(q * log2(q) for q in probs if q))
            self.assertAlmostEqual(result['expectedDecisions'],
                                   sum(min(i + 1, b) * q for i, q in enumerate(probs)))

    def test_negative_certificate(self):
        self.assertTrue(three_colourable([1, 1, 2, 4]))
        self.assertFalse(three_colourable([1, 2, 4, 8]))
        # Disjointness graph is a five-cycle plus a universal vertex.
        wheel = [17, 3, 6, 12, 24, 32]
        self.assertFalse(groups(wheel, 4))
        self.assertFalse(three_colourable(wheel))

class ReferenceCapacity(TestCase):
    def test_union_capacity(self):
        import random
        from committee.menu_study import reference_paths
        menus = reference_paths()
        self.assertEqual(sum(len(menu[0]) == 2 for menu in menus), 50)
        sizes = [len(set.union(*map(set, menu))) for menu in menus]
        rng = random.Random(20261215)
        exceeded = sum(sum(sizes[i] for i in rng.sample(range(len(sizes)), 10)) > 16*3
                       for _ in range(10000))
        self.assertEqual(exceeded, 9976)
