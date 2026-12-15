import copy
from itertools import combinations
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from evidence import as_label, digest, join, message, read_json
from make_fixture import public
from replay import provider_verdict


ROOT = Path(__file__).resolve().parents[1]


class EvidenceTests(unittest.TestCase):
    def data(self, directory="fixture", prefix=""):
        base = ROOT / "integration" / directory
        return (read_json(base / (prefix + "trust.json")),
                read_json(base / (prefix + "credentials.json")),
                read_json(ROOT / "native" / directory / "verified.json"))

    def resign_control(self, trust, bundle, role):
        # A consistent signature over deliberately inconsistent role assertions.
        issuer = Ed25519PrivateKey.generate()
        trust["keys"][role] = public(issuer)
        payload = bundle[role]["body"]
        trust["current"][role] = digest(role, payload)
        bundle[role]["signature"] = issuer.sign(message(role, payload)).hex()

    def test_disclosure_is_sufficient_and_each_opening_is_needed(self):
        trust, bundle, native = self.data()
        full = join(trust, bundle, native)
        baseline = join(*self.data(prefix="batch-"))
        self.assertEqual(full["rows"], baseline["rows"])
        self.assertEqual(len(bundle["inventory"]["openings"]), 4)
        self.assertTrue(provider_verdict(full))
        for i in range(4):
            partial = copy.deepcopy(bundle)
            partial["inventory"]["openings"].pop(i)
            result = join(trust, partial, native)
            self.assertEqual(result["context"], full["context"])
            self.assertFalse(provider_verdict(result))

    def test_no_disclosure_is_unknown(self):
        trust, bundle, native = self.data()
        bundle["inventory"]["openings"].clear()
        snapshot = join(trust, bundle, native)
        self.assertTrue(all(r["upper"] is None for r in snapshot["rows"]))
        self.assertFalse(provider_verdict(snapshot))

    def test_opening_integrity(self):
        trust, bundle, native = self.data()
        for mutate in [
            lambda a: a["row"].update(upper=[]), lambda a: a.update(slot=9),
            lambda a: a["siblings"].__setitem__(0, "ff" * 32),
            lambda a: a.update(salt="00" * 32),
        ]:
            corrupt = copy.deepcopy(bundle)
            mutate(corrupt["inventory"]["openings"][0])
            with self.assertRaises(ValueError):
                join(trust, corrupt, native)
        bundle["inventory"]["openings"].append(bundle["inventory"]["openings"][0])
        with self.assertRaisesRegex(ValueError, "repeated leaf"):
            join(trust, bundle, native)

    def test_expiry_and_root_substitution(self):
        trust, bundle, native = self.data()
        for bad in ({**native, "epoch": native["epoch"] + 1}, {**native, "roots": native["roots"][:1]}):
            with self.assertRaises(ValueError):
                join(trust, bundle, bad)
        native["paths"][0]["expires"] = trust["epoch"]
        with self.assertRaisesRegex(ValueError, "expired path"):
            join(trust, bundle, native)

    def test_untrusted_or_expired_credentials(self):
        trust, bundle, native = self.data()
        bundle["selection"]["signature"] = "00" * 64
        with self.assertRaises(InvalidSignature):
            join(trust, bundle, native)
        bundle["selection"]["body"]["end"] = trust["epoch"]
        self.resign_control(trust, bundle, "selection")
        with self.assertRaisesRegex(ValueError, "outside validity"):
            join(trust, bundle, native)

    def test_authenticated_reverse_and_invalid_possession(self):
        trust, bundle, native = self.data("fixture-ten")
        original = bundle["selection"]["body"]["rows"][0]
        routes = {p["id"]: p for p in native["paths"]}
        old = routes[original["path"]]
        original["path"] = next(p["id"] for p in routes.values() if p["src"] != old["src"])
        self.resign_control(trust, bundle, "selection")
        with self.assertRaisesRegex(ValueError, "different attachment"):
            join(trust, bundle, native)
        trust, bundle, native = self.data("fixture-ten")
        bundle["enrollment"]["body"]["rows"][0]["possession"] = "00" * 64
        self.resign_control(trust, bundle, "enrollment")
        with self.assertRaises(InvalidSignature):
            join(trust, bundle, native)

    def test_authenticated_selection_changes_result_on_same_roster(self):
        trust, bundle, native = self.data("fixture-ten")
        alternate_trust, alternate, _ = self.data("fixture-ten", "bridge-")
        positive = join(trust, bundle, native)
        negative = join(alternate_trust, alternate, native)
        self.assertEqual([r["node"] for r in positive["rows"]], [r["node"] for r in negative["rows"]])
        self.assertNotEqual(positive["context"], negative["context"])
        self.assertTrue(provider_verdict(positive))
        self.assertFalse(provider_verdict(negative))
        with self.assertRaisesRegex(ValueError, "pinned snapshot"):
            join(trust, alternate, native)
        with self.assertRaisesRegex(ValueError, "pinned snapshot"):
            join(alternate_trust, bundle, native)

    def test_stated_scope_changes_verdict(self):
        trust, bundle, native = self.data()
        self.assertTrue(provider_verdict(join(trust, bundle, native)))
        covered = [{as_label(ia) for ia in p["ases"]} for p in native["paths"]]
        self.assertTrue(all(a & b for a, b in combinations(covered, 2)))
        self.assertEqual(as_label("1-ff00:0:1"), as_label("2-ff00:0:1"))


if __name__ == "__main__":
    unittest.main()
