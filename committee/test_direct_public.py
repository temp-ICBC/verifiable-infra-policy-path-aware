"""Public draw replay, scoped delegation and a pre-beacon finality model."""
from copy import deepcopy
from dataclasses import replace
import shutil
import subprocess
from unittest import TestCase

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from committee.chains import example, normalize
from committee.delegation import check_delegations, delegate
from committee.demo import load
from committee.direct import anchor_for, check_draw, public_draws, verify_direct
from committee.direct_boundaries import synthetic_checkpoint
from committee.endorsements import public
from committee.finality import ApplicationLedger, FrozenLog
from committee.registration import HASHER, PublicLog, configuration, directory, signed_message
from committee.selection import BENCHMARK, FALLBACK, STRICT, checkpoint, digest
from committee.service import ROOT


BASE = ROOT / "committee/recorded/direct"
KEYS = BASE / "keys"


class DrawReplayTests(TestCase):
    def test_draw_order_and_omission(self):
        for chain, expected in (("ethereum", 1), ("solana", 4), ("sui", 1)):
            pins = load(BASE / chain / "pins.json")
            result = load(BASE / chain / "receipt.json")["body"]["result"]
            anchor = anchor_for(pins["config"], pins["log"], pins["quote"])
            weights = {m["key"]: m["weight"] for m in normalize(example(chain))["members"]}
            args = (anchor, pins["beacon"], pins["log"], weights)
            draws, fallback = public_draws(*args)
            self.assertEqual(len(draws), 8)
            self.assertEqual(check_draw(*args, STRICT, result["keys"]), expected)
            self.assertEqual(check_draw(*args, STRICT, draws[-1]), 8)
            self.assertIsNone(check_draw(*args, FALLBACK, fallback))
            replacement = next(row["key"] for row in pins["log"]["entries"]
                               if row["key"] not in result["keys"])
            with self.assertRaisesRegex(ValueError, "public draws"):
                check_draw(*args, STRICT, result["keys"][::-1])
            with self.assertRaisesRegex(ValueError, "public draws"):
                check_draw(*args, STRICT, result["keys"][:-1] + [replacement])
            with self.assertRaisesRegex(ValueError, "fallback"):
                check_draw(*args, FALLBACK, fallback[::-1])


class DelegationTests(TestCase):
    def setUp(self):
        raw, self.nodes = synthetic_checkpoint()
        self.snapshot = normalize(raw)
        self.signers = {key: public(Ed25519PrivateKey.generate()) for key in self.nodes}
        self.config = configuration(self.snapshot, BENCHMARK, KEYS, self.signers,
                                    "ad" * 32, "de" * 32, "ef" * 32, ["A"],
                                    {"epoch": 1}, [1, 2], 43)
        self.certs = [delegate(self.config, node, self.signers[key])
                      for key, node in self.nodes.items()]

    def test_enrollment_authority_is_bound_to_node_key_and_election(self):
        def check(certs):
            return check_delegations(self.snapshot, self.config, certs)

        self.assertEqual(check(self.certs), self.signers)
        for field in ("signer", "signature"):
            invalid = deepcopy(self.certs)
            invalid[0][field] = "00" * len(bytes.fromhex(invalid[0][field]))
            with self.subTest(field=field), self.assertRaises(InvalidSignature):
                check(invalid)
        for invalid in [self.certs[1:], self.certs + self.certs[:1],
                        [delegate(self.config, Ed25519PrivateKey.generate(), "00" * 32)]]:
            with self.assertRaises(ValueError):
                check(invalid)
        with self.assertRaises(InvalidSignature):
            check_delegations(self.snapshot, dict(self.config, round=44), self.certs)
        other = dict(self.snapshot, epoch=43)
        with self.assertRaises(ValueError):
            check_delegations(other, self.config, self.certs)
        with self.assertRaises(InvalidSignature):
            check_delegations(other, dict(self.config, **checkpoint(other)), self.certs)

    def test_independent_pin_rejects_equivocation_before_verifying_a_receipt(self):
        pins = load(BASE / "ethereum/pins.json")
        log, config = pins["log"], pins["config"]
        frozen = FrozenLog.from_log(config, log)
        for fork in (replace(frozen, context="ef" * 32), replace(frozen, signed_log="ad" * 32),
                     replace(frozen, root="0"), replace(frozen, count=frozen.count - 1)):
            with self.assertRaisesRegex(ValueError, "different finalized log"):
                verify_direct(normalize(example("ethereum")), pins, {}, config["window"][0],
                              KEYS, finalized=fork)

    def test_same_root_different_signed_commitments_and_conflicting_context(self):
        if not shutil.which("node") or subprocess.run(
                ["node", "-e", "require.resolve('circomlibjs')"], cwd=HASHER.parent,
                stderr=subprocess.DEVNULL).returncode:
            self.skipTest("Poseidon helper requires Node and circomlibjs")
        key = next(iter(self.nodes))
        client = Ed25519PrivateKey.generate()
        signers = {key: public(client)}
        config = dict(self.config, signers=digest("delegations", signers))

        def fork(record):
            log = PublicLog(config, signers)
            signature = client.sign(signed_message(directory(config), key, "5", record))
            log.add(dict(key=key, leaf="5", commitment=record, signature=signature.hex()))
            return log.close()

        left, right = fork("12" * 32), fork("34" * 32)
        self.assertEqual(left["root"], right["root"])
        ledger = ApplicationLedger()
        with self.assertRaisesRegex(ValueError, "not finalized"):
            ledger.read(config)
        with self.assertRaisesRegex(ValueError, "late"):
            ledger.finalize(config, signers, left, at_round=43)
        frozen = ledger.finalize(config, signers, left, at_round=42)
        self.assertEqual(ledger.read(config), frozen)
        frozen.check(config, left)
        with self.assertRaisesRegex(ValueError, "different finalized log"):
            frozen.check(config, right)
        for changed in (config, dict(config, nonce="00" * 32), dict(config, round=44)):
            with self.assertRaisesRegex(ValueError, "already finalized"):
                ledger.finalize(changed, signers, right, at_round=42)
