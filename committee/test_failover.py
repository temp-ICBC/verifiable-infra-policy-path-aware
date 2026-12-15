import unittest

from committee.demo import catalog, load
from committee.combined import JOINT, audit_model, joint_inputs
from committee.failover import (EXAMPLE, ROOT, as_sets, check_scope, quartets, route_pair,
                                snapshot, subsets, switches)


class FailoverTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = route_pair(catalog())

    def test_change_quartet(self):
        # The primary quartet survives either single change but not both.
        for mask in [0, 1, 2]:
            self.assertIn((0, 1, 2, 3), quartets(as_sets(self.sources, mask)))
        self.assertEqual(quartets(as_sets(self.sources, 3)), {(0, 2, 3, 4)})
        self.assertFalse(quartets(as_sets(self.sources, 3, union=True)))

    def test_union_witness(self):
        self.assertEqual(len(list(subsets(EXAMPLE))), 128)
        self.assertEqual(quartets(as_sets(self.sources, EXAMPLE, union=True)), {(0, 1, 2, 3)})
        self.assertFalse(quartets(as_sets(self.sources, EXAMPLE | 2, union=True)))

    def test_joint_exposure_and_disjointness(self):
        self.assertEqual(audit_model(self.sources, JOINT), (4, 16))
        with self.assertRaisesRegex(ValueError, "excess AS exposure"):
            audit_model(self.sources, JOINT | 128)
        with self.assertRaisesRegex(ValueError, "excess AS exposure"):
            audit_model(self.sources, JOINT, (2,) + (1,) * 9)
        with self.assertRaisesRegex(ValueError, "no fixed disjoint quartet"):
            audit_model(self.sources, (JOINT ^ 64) | 2)
        public, private = joint_inputs(self.sources, JOINT)
        self.assertNotEqual(public["context"], joint_inputs(self.sources, 0)[0]["context"])
        self.assertEqual(set(private), {"upper"})
        self.assertEqual(len(private["upper"]), 10)
        self.assertTrue(all(0 < mask < 65536 for mask in private["upper"]))

    def test_all_authorizations(self):
        counts = switches(catalog())
        self.assertEqual(sum(r["total"] * 2**r["switched"] for r in counts), 3**10)
        self.assertEqual([sum(r[k] for r in counts) for k in ("pass", "adaptive", "fixed")],
                         [451, 371, (1 + 4) * 2**6])
        self.assertEqual(sum(r["bounded"] for r in counts), 386)
        self.assertEqual(sum(r["joint"] for r in counts), 225)
        for r in counts:
            self.assertTrue(r["fixed"] <= r["adaptive"] <= r["pass"] <= r["total"])

    def test_authorization_and_scope_binding(self):
        pins = load(ROOT / "committee/recorded/failover/trust.json")
        source = snapshot(self.sources, EXAMPLE)
        check_scope(source, pins)
        for record in [dict(source, epoch="0"), dict(source, scope="single-route"),
                       snapshot(self.sources, EXAMPLE | 2), snapshot(self.sources, 0)]:
            with self.assertRaisesRegex(ValueError, "wrong failover statement"):
                check_scope(record, pins)
        for invalid in [True, -1, 1024]:
            with self.assertRaises(ValueError):
                snapshot(self.sources, invalid)

    def test_direction_binding(self):
        report = catalog()
        report["paths"][0]["dst"] = "1-ff00:0:9999"
        with self.assertRaisesRegex(ValueError, "service or endpoint"):
            route_pair(report)
