"""Cross-check public receipts for the eight-draw policy against independent replay."""
from dataclasses import replace
from pathlib import Path
import shutil
import subprocess
from unittest import TestCase, skipUnless

from committee.chains import normalize, example
from committee.demo import NATIVE, catalog, load
from committee.direct_demo import assignment
from committee.finality import FrozenLog
from committee.first import POLICY, plan, replay, verify
from committee.menu_study import exact, reference_paths
from committee.registration import mask
from committee.selection import Candidate, passes

HERE = Path(__file__).parent / "recorded" / "first"
ROOT = HERE.parents[2]
NODE = shutil.which("node") and subprocess.run(
    ["node", "-e", 'require.resolve("snarkjs");require.resolve("circomlibjs")'],
    cwd=ROOT / "circuits", capture_output=True).returncode == 0


class MenuTests(TestCase):
    def test_distinct_projections(self):
        rows = [dict(ases=["1-a", "1-b", "1-z"]), dict(ases=["1-a", "1-c", "1-z"])]
        self.assertEqual(mask(rows, list("abcz")), 15)
        self.assertEqual(mask(rows, list("abcz"), "intersection"), 9)
        self.assertNotEqual(POLICY.commitment(), replace(POLICY, aggregation="intersection").commitment())
        with self.assertRaises(ValueError):
            mask(rows, list("az"), "intersection")

    def test_reference(self):
        pairs = reference_paths()
        self.assertEqual(len(pairs), 240)
        self.assertEqual(max(map(len, pairs)), 23)
        for paths in pairs:
            self.assertEqual(len(set(paths)), len(paths))
            self.assertEqual(len({(p[0], p[-1]) for p in paths}), 1)
            self.assertTrue(all(len(p) == len(set(p)) for p in paths))

    def test_exact(self):
        rows = [row for row in exact() if row["policy"] == "both" and row["limit"] == 3]
        self.assertEqual([r["count"] for r in rows], [147862742500, 1808145403724])


@skipUnless(NODE, "install the circuit packages")
class FirstTests(TestCase):
    def setUp(self):
        self.folder = HERE / "choice"
        self.snap = normalize(example("ethereum"))
        self.pins = load(self.folder / "pins.json")
        self.rec = load(self.folder / "receipt.json")
        self.frozen = FrozenLog(**load(self.folder / "finalized.json"))

    def check(self, receipt, frozen=None):
        return verify(self.snap, self.pins, frozen or self.frozen, receipt,
                      self.pins["config"]["window"][0], self.folder)

    def test_first_and_exhaustion(self):
        self.assertEqual(len(self.check(self.rec)), 10)
        self.assertEqual(replay(HERE / "empty"), [])
        self.assertEqual(len(replay(HERE / "intersection",
                                    replace(POLICY, aggregation="intersection"))), 10)
        with self.assertRaises(ValueError):
            replay(HERE / "intersection", POLICY)

    def test_two_compliant_draws(self):
        groups, _ = plan(self.snap, self.pins, POLICY)
        # Lab assignments allow a second, plaintext decision for this test only.
        names = load(NATIVE / "selections.json")["baseline"]
        paths = {p["id"]: p for p in catalog()["paths"]}
        labels = self.pins["config"]["labels"]
        rows = {k: Candidate(k, 1, mask([paths[names[i]]], labels), "", ())
                for k, i in assignment(self.snap, 100).items()}
        self.assertEqual([i for i,g in enumerate(groups,1)
                          if passes([rows[k] for k in g], POLICY)], [3, 4])
        self.assertEqual(self.rec["first"], 3)
        for t in (0, 1, 4):
            with self.assertRaisesRegex(ValueError, "invalid first-draw proof"):
                self.check(dict(self.rec, first=t, keys=groups[t-1] if t else []))

    def test_inputs(self):
        with self.assertRaisesRegex(ValueError, "finalized"):
            self.check(self.rec, replace(self.frozen, count=self.frozen.count-1))
        with self.assertRaisesRegex(ValueError, "ordered"):
            self.check(dict(self.rec, keys=self.rec["keys"][::-1]))
        self.pins["beacon"]["value"] = "0"*64
        with self.assertRaises(ValueError):
            self.check(self.rec)
