"""Application boundary tests that need no private proving key or local Node install."""

import json
from copy import deepcopy
from unittest import TestCase
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from committee import demo
from committee.chains import example, normalize
from committee.endorsements import (MODULUS, descriptor, message, public,
                                    verify_endorsement)
from committee.selection import freeze
from committee.service import ROOT, verify_lab


class ApplicationPinTests(TestCase):
    def setUp(self):
        self.snapshot = normalize(example("ethereum"))
        self.report = demo.catalog()
        self.params = demo.enrollment(self.snapshot, self.report)
        batch, issuer, salts, window = self.params
        self.frozen, _ = freeze(self.snapshot, batch, issuer, self.report, salts, window)
        self.directory = descriptor(self.frozen, 43)
        key = Ed25519PrivateKey.generate()
        self.pin = public(key)
        self.cert = {"root": "13", "signature": key.sign(message(self.directory, "13")).hex()}

    def test_application_key(self):
        actual = verify_endorsement(self.directory, self.cert, self.pin)
        self.assertEqual(actual, {"directory": self.directory, "routeRoot": "13"})
        with self.assertRaises(InvalidSignature):
            verify_endorsement(self.directory, self.cert, public(Ed25519PrivateKey.generate()))
        with self.assertRaises(ValueError):
            verify_endorsement(self.directory, dict(self.cert, other="42"), self.pin)
        with self.assertRaises(ValueError):
            verify_endorsement(self.directory, self.cert, "")

    def test_descriptor_and_root_binding(self):
        different = [descriptor(self.frozen, 42)]
        for field in ("policy", "checkpoint", "evidenceRoot", "eligibleRoot", "activeRoot",
                      "catalog", "window", "target", "issuer", "network", "eligibleCount"):
            updated = dict(self.frozen, **{field: "different"})
            different.append(descriptor(updated, 43))
        for d in different:
            with self.assertRaises(InvalidSignature):
                verify_endorsement(d, self.cert, self.pin)
        with self.assertRaises(InvalidSignature):
            verify_endorsement(self.directory, dict(self.cert, root="14"), self.pin)
        for malformed in ("0", "013", " 13", str(MODULUS), 13, True):
            with self.assertRaises(ValueError):
                verify_endorsement(self.directory, dict(self.cert, root=malformed), self.pin)

    def test_app_pins_and_public_disclosure(self):
        base = ROOT / "committee/recorded"
        pins = demo.load(base / "ethereum/pins.json")
        receipt = demo.load(base / "ethereum/receipt.json")
        self.assertNotEqual(pins["applicationKey"], pins["anchor"]["key"])
        proof = receipt["body"]["proof"]
        self.assertEqual(proof["format"], "committee-groth16/v4")
        self.assertEqual(set(proof), {"format", "selectionBlind", "stakeBlind", "proof",
                                      "evidence"})
        for field in ("openings", "possible", "upper", "branch", "picked", "salt", "pick"):
            self.assertNotIn('"' + field + '"', json.dumps([pins, receipt]))
        # No service-provided authority key, certificate or fallback proof format.
        with patch("committee.service.bridge") as zk:
            for field in ("applicationKey", "certificate"):
                other = deepcopy(pins)
                (other if field == "applicationKey" else other["anchor"]).pop(field)
                with self.assertRaises(ValueError):
                    verify_lab(self.snapshot, other, receipt, self.report["epoch"], base / "keys")
            for key in (public(Ed25519PrivateKey.generate()), pins["anchor"]["key"]):
                other = deepcopy(pins)
                other["applicationKey"] = key
                with self.assertRaises((ValueError, InvalidSignature)):
                    verify_lab(self.snapshot, other, receipt, self.report["epoch"], base / "keys")
            zk.assert_not_called()
