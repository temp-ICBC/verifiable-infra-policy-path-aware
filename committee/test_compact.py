from copy import deepcopy
from pathlib import Path
import unittest

from committee import compact
from committee.chains import example, normalize
from committee.demo import ROUND, load
from committee.finality import ApplicationLedger
from committee.first import POLICY, plan
from committee.selection import ExposurePolicy

HERE = Path(__file__).parent / "recorded"


class CompactTest(unittest.TestCase):
    def setUp(self):
        folder = HERE / "compact"
        self.header = load(folder / "header.json")
        self.at = self.header["config"]["window"][0]
        self.keys = HERE / "direct" / "keys"
        self.receipt = load(folder / "audit.json")
        self.selected = load(folder / "committee.json")

    def test_selective_authentication(self):
        bundle = self.receipt["bundle"]
        valid = compact.authenticate(self.header, bundle, self.keys, POLICY, self.at)
        self.assertEqual(len(valid), 10)
        for field in ("entry", "weight", "signer", "index", "sibling", "trailing", "missing"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                b = deepcopy(bundle)
                if field == "entry":
                    b["rows"][0][1]["entry"]["leaf"] = "1"
                elif field in ("weight", "signer"):
                    b["rows"][0][1][field] = 0
                elif field == "index":
                    b["rows"][0][0] += 1
                elif field == "sibling":
                    b["siblings"][0] = "00"*32
                elif field == "trailing":
                    b["siblings"].append("00"*32)
                else:
                    b["siblings"].pop()
                compact.authenticate(self.header, b, self.keys, POLICY, self.at)

    def test_named_pins(self):
        for selected, policy, at in [(self.selected[:-1], POLICY, self.at),
                                     (self.selected, ExposurePolicy("members", 4), self.at),
                                     (self.selected, POLICY, self.at+300)]:
            with self.assertRaises(ValueError):
                compact.verify_named(self.header, selected, self.receipt, at, self.keys, policy)
        # Reordering the same set changes the public inputs and the proof must fail.
        import subprocess
        with self.assertRaises(subprocess.CalledProcessError):
            compact.verify_named(self.header, self.selected[::-1], self.receipt, self.at,
                                 self.keys, POLICY)

    def test_indices_match_full_replay(self):
        folder = HERE / "first" / "repeated"
        pins = load(folder / "pins.json")
        snapshot = normalize(example(pins["config"]["chain"]))
        ledger = ApplicationLedger()
        header, rows = compact.finalize(ledger, snapshot, pins, POLICY, folder, ROUND-1)
        self.assertEqual(header["rowRoot"], ledger.read(header["config"]).row_root)
        for n in range(10):
            pins["beacon"]["value"] = f"{n:064x}"
            indices = compact.draw_indices(header, pins["beacon"])
            drawn = [[rows[i]["entry"]["key"] for i in g] for g in indices]
            self.assertEqual(drawn, list(plan(snapshot, pins, POLICY)[0]))
