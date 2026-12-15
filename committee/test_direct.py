"""Public verification and optional live replay of the laboratory SCION verifier."""
from copy import deepcopy
import os
from pathlib import Path
import secrets
from unittest import TestCase, skipUnless
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from committee import direct
from committee.chains import example, normalize
from committee.demo import NATIVE, beacon, load
from committee.direct_demo import Fixture, prepare
from committee.endorsements import public
from committee.registration import PROFILE, PublicLog, directory, hashing, submit
from committee.selection import BENCHMARK, EMPTY, FALLBACK, ExposurePolicy, encode
from committee.service import ROOT

BASE = ROOT / "committee/recorded/direct"
KEYS = BASE / "keys"
NATIVE_EXE = os.environ.get("SCION_EVIDENCE")


class DirectAuditTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snapshot = normalize(example("ethereum"))
        cls.pins = load(BASE / "ethereum/pins.json")
        cls.receipt = load(BASE / "ethereum/receipt.json")
        cls.at = cls.pins["config"]["window"][0]

    def test_public_transcript(self):
        for chain in ("ethereum", "solana", "sui"):
            pins = load(BASE / chain / "pins.json")
            receipt = load(BASE / chain / "receipt.json")
            self.assertEqual(len(pins["log"]["entries"]), 100)
            self.assertEqual(pins["quote"]["body"]["purpose"], "close")
            self.assertEqual(receipt["body"]["proof"]["format"], "committee-groth16/v6")
            serialized = encode([pins, receipt])
            for field in ("mask", "upper", "branch", "pick", "picked", "openings", "salt",
                          "attachment", "bundle", "ciphertext", "routes", "path", "record"):
                self.assertNotIn(encode(field), serialized)
            for path in load(NATIVE / "verified.json")["paths"]:
                self.assertNotIn(path["id"].encode(), serialized)

    def test_reject_untrusted_inputs_before_proof(self):
        with patch("committee.direct.bridge") as prove:
            for field in ("entries", "root", "attestor", "quote", "policy", "key", "nonce",
                          "beacon", "signature", "expired"):
                p, r = deepcopy(self.pins), deepcopy(self.receipt)
                at = self.at
                if field == "entries":
                    p["log"]["entries"].reverse()
                elif field == "root":
                    p["log"]["root"] = "1"
                elif field == "quote":
                    p["quote"]["body"]["purpose"] = "enroll"
                elif field == "signature":
                    r["signature"] = "00" * 64
                elif field == "beacon":
                    p["beacon"]["value"] = "00" * 32
                elif field == "expired":
                    at = p["config"]["window"][1]
                else:
                    p["config"][field] = "00" * 32
                with self.subTest(field=field), self.assertRaises((InvalidSignature, ValueError)):
                    direct.verify_direct(self.snapshot, p, r, at, KEYS)
            with self.assertRaises(ValueError):
                direct.verify_direct(self.snapshot, self.pins, self.receipt, self.at, KEYS,
                                     policy=ExposurePolicy("members", 4))
            with self.assertRaises(ValueError):
                direct.verify_direct(self.snapshot, load(BASE.parent / "ethereum/pins.json"),
                                     load(BASE.parent / "ethereum/receipt.json"), self.at, KEYS)
            prove.assert_not_called()


@skipUnless(NATIVE_EXE, "set SCION_EVIDENCE to run fresh signed segment checks")
class DirectNativeTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = Fixture(Path(NATIVE_EXE))
        cls.snapshot = normalize(example("ethereum", 10))

    def test_encrypted_validation_and_one_shot(self):
        f = self.fixture
        client = Ed25519PrivateKey.generate()
        key = self.snapshot["members"][0]["key"]
        signers = {key: public(client)}
        with hashing() as compute:
            for error in ("SCION signature", "attachment", "signed AS commitments",
                          "wrong encrypted submission count", None):
                stub = direct.DirectStub(self.snapshot, BENCHMARK, KEYS, signers,
                                        Ed25519PrivateKey.generate(), secrets.token_hex(32),
                                        f.labels, NATIVE / "trust.json", f.window, 43, f.native)
                with self.assertRaises(ValueError):
                    stub.issue(beacon())
                config = stub.parameters()
                log = PublicLog(config, signers)
                record, paths = f.client_input(0)
                if error == "SCION signature":
                    segments = record["bundle"]["core_segments_proto"]
                    segments[0] = "AAAA" + segments[0][4:]
                if error == "attachment":
                    record["attachment"] = "1-WRONG"
                if error == "signed AS commitments":
                    paths = f.client_input(1)[1]
                challenge = secrets.token_hex(32)
                entry, envelope = submit(key, client, record, paths, config, stub.quote(challenge),
                                         challenge, compute)
                log.add(entry)
                published = log.close()
                envelopes = [] if error == "wrong encrypted submission count" else [envelope]
                if error:
                    with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                        stub.close(published, envelopes)
                    with self.assertRaises(ValueError):
                        stub.issue(beacon())
                    continue
                chosen = stub.quote(direct.closing_challenge(directory(config), published))
                with self.assertRaises(ValueError):
                    direct.anchor_for(config, published, chosen)
                quote = stub.close(published, envelopes)
                pins = dict(config=config, signers=signers, log=published, quote=quote, beacon=beacon())
                with self.assertRaises(ValueError):
                    stub.quote(secrets.token_hex(32))
                receipt = stub.issue(beacon())
                with self.assertRaises(ValueError):
                    stub.issue(beacon())
                self.assertEqual(direct.verify_direct(self.snapshot, pins, receipt, f.window[0],
                                                       KEYS, require_compliance=False), EMPTY)

    def test_exclude_inconsistent_pair_before_freeze(self):
        f = self.fixture
        keys = [m["key"] for m in self.snapshot["members"]]
        clients = {key: Ed25519PrivateKey.generate() for key in keys}
        signers = {key: public(client) for key, client in clients.items()}
        stub = direct.DirectStub(self.snapshot, BENCHMARK, KEYS, signers,
                                Ed25519PrivateKey.generate(), secrets.token_hex(32),
                                f.labels, NATIVE / "trust.json", f.window, 43, f.native)
        submissions = []
        with hashing() as compute:
            for i, key in enumerate(keys[:-1]):
                record, paths = f.client_input(i, backup=i == 0)
                challenge = secrets.token_hex(32)
                submissions.append(submit(key, clients[key], record, paths[:1],
                                          stub.parameters(), stub.quote(challenge),
                                          challenge, compute))
        log, _ = stub.admit([None, *submissions, submissions[1]])
        self.assertEqual([e["key"] for e in log["entries"]], sorted(keys[1:-1]))
        with self.assertRaises(ValueError):
            stub.admit(submissions)

    def test_all_backups_force_fallback_and_never_certify(self):
        enrolled = {m["key"]: i for i, m in enumerate(self.snapshot["members"])}
        pins, stub = prepare(self.snapshot, self.fixture, KEYS, enrolled, backup=True)
        pins["beacon"] = beacon()
        receipt = stub.issue(pins["beacon"])
        self.assertIsNone(receipt["body"]["proof"])
        args = (self.snapshot, pins, receipt, self.fixture.window[0], KEYS)
        self.assertEqual(direct.verify_direct(*args, require_compliance=False), FALLBACK)
        with self.assertRaisesRegex(ValueError, "uncertified"):
            direct.verify_direct(*args)
        # A receipt signer can produce an authentic receipt for another
        # ordering, but it does not match the beacon-derived weighted draw.
        changed = deepcopy(receipt)
        changed["body"]["result"]["keys"].reverse()
        msg = encode([PROFILE, "receipt", changed["body"]])
        changed["signature"] = stub._key.sign(msg).hex()
        with self.assertRaisesRegex(ValueError, "incorrect fallback"):
            direct.verify_direct(self.snapshot, pins, changed, self.fixture.window[0],
                                 KEYS, require_compliance=False)
