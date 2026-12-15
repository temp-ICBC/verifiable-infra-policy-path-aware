"""Validator signatures, confidential submissions and independent log checks."""

import json
import shutil
import subprocess
from unittest import TestCase
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from committee import registration as reg
from committee.chains import example, normalize
from committee.channel import ChannelStub
from committee.endorsements import public
from committee.selection import BENCHMARK, ExposurePolicy, digest


class RegistrationTests(TestCase):
    def setUp(self):
        self.snapshot = normalize(example("ethereum", 12))
        self.keys = [row["key"] for row in self.snapshot["members"]]
        self.secret = {key: Ed25519PrivateKey.generate() for key in self.keys}
        self.signers = {key: public(sk) for key, sk in self.secret.items()}
        self.attestor = Ed25519PrivateKey.generate()
        self.receipt = public(Ed25519PrivateKey.generate())
        self.config = self.configure(self.signers)
        self.context = reg.directory(self.config)

    def configure(self, signers):
        # These tests bind a verification key digest, without doing Groth16 setup.
        with patch.object(reg, "keyset", return_value={"committee-direct": "12" * 32}):
            return reg.configuration(self.snapshot, BENCHMARK, None, signers,
                                     public(self.attestor), self.receipt, "34" * 32,
                                     ["A", "B", "C", "D"], {"epoch": 100}, [100, 200], 43)

    def signed(self, i):
        key, leaf = self.keys[i], str(i + 1)
        commitment = digest("test-record", key)
        message = reg.signed_message(self.context, key, leaf, commitment)
        return dict(key=key, leaf=leaf, commitment=commitment,
                    signature=self.secret[key].sign(message).hex())

    def test_signature_binds_both_commitments_validator_and_context(self):
        row = self.signed(0)
        self.assertEqual(reg.validate_entries(self.config, self.signers, [row]), ["1"])
        for field, new in (("commitment", "ff" * 32), ("leaf", "2"),
                           ("key", self.keys[1]), ("signature", self.signed(1)["signature"])):
            with self.subTest(field=field), self.assertRaises(InvalidSignature):
                reg.validate_entries(self.config, self.signers, [dict(row, **{field: new})])
        for field, new in (("round", 44), ("window", [100, 201]), ("nonce", "00" * 32),
                           ("policy", ExposurePolicy("members", 4).commitment()),
                           ("activeRoot", "01" * 32), ("labels", ["A", "B", "D"]),
                           ("trust", {"epoch": 101}), ("key", public(self.attestor))):
            changed = dict(self.config, **{field: new})
            with self.subTest(field=field), self.assertRaises(InvalidSignature):
                reg.validate_entries(changed, self.signers, [row])

    def test_delegations_and_public_log_reject_unknown_or_duplicate_signers(self):
        first, second = self.keys[:2]
        for signer in (self.signers[second], self.receipt, public(self.attestor)):
            with self.assertRaises(ValueError):
                self.configure({**self.signers, first: signer})
        with self.assertRaises(ValueError):
            self.configure({"unknown": self.signers[first]})
        with self.assertRaises(ValueError):
            reg.validate_entries(self.config, {first: self.signers[second]}, [self.signed(0)])
        log = reg.PublicLog(self.config, self.signers)
        row = self.signed(0)
        log.add(row)
        for entry in (row, dict(row, key="unknown"), dict(row, salt="7")):
            with self.assertRaises(ValueError):
                log.add(entry)
        for rows in ([row, row], [self.signed(1), row], [row] * 1025):
            with self.assertRaises(ValueError):
                reg.validate_entries(self.config, self.signers, rows)

    def test_positions_pack_ten_canonical_slots_in_committee_order(self):
        entries = [{"key": f"key-{i:04d}"} for i in range(1024)]
        slots = [0, 7, 9, 1, 21, 100, 257, 512, 1000, 1023]
        keys = [entries[i]["key"] for i in slots]
        packed = int(reg.positions(entries, keys))
        self.assertEqual(packed.bit_length(), 100)
        self.assertEqual([(packed >> (10 * i)) & 1023 for i in range(10)], slots)
        self.assertNotEqual(reg.positions(entries, keys[::-1]), str(packed))
        for bad in (keys[:-1], keys + ["extra"], keys[:-1] + keys[:1], keys[:-1] + ["unknown"]):
            with self.assertRaises(ValueError):
                reg.positions(entries, bad)

    def test_union_across_paths_counts_an_as_once_even_across_isds(self):
        paths = [{"ases": ["1-A", "1-B"]}, {"ases": ["2-B", "2-D"]}]
        self.assertEqual(reg.mask(paths, self.config["labels"]), 0b1011)
        for invalid in ([], [{"ases": ["1-Z"]}]):
            with self.assertRaises(ValueError):
                reg.mask(invalid, self.config["labels"])

    def test_encrypted_submission_public_log_openings_and_closure(self):
        if not shutil.which("node") or subprocess.run(
                ["node", "-e", "require.resolve('circomlibjs')"], cwd=reg.HASHER.parent,
                stderr=subprocess.DEVNULL).returncode:
            self.skipTest("Poseidon helper requires Node and circomlibjs")

        channel = ChannelStub(self.attestor, self.context)
        log = reg.PublicLog(self.config, self.signers)
        paths = [{"ases": ["1-A", "1-B", "1-C"]}]
        record = {"attachment": "1-A", "path": "confidential-route-identifier"}
        with reg.hashing() as compute:
            # Registration order differs from both signing-key order and draw order.
            for key in reversed(self.keys):
                challenge = digest("client-challenge", key)
                entry, envelope = reg.submit(key, self.secret[key], record, paths, self.config,
                                             channel.quote(challenge), challenge, compute)
                log.add(entry)
                self.assertEqual(set(entry), {"key", "leaf", "commitment", "signature"})
                self.assertEqual(set(envelope), {"challenge", "nonce", "sender", "ciphertext"})
                plaintext = channel.open(envelope)
                self.assertEqual(plaintext["record"], record)
                self.assertEqual(plaintext["key"], key)
                salt = plaintext["salt"]
                self.assertNotIn(salt, json.dumps([entry, envelope]))
                self.assertNotIn(record["path"], json.dumps([entry, envelope]))
                self.assertEqual(entry["commitment"], reg.record_digest(self.context, key, record, salt))
                rs, ms = reg.derive_salts(salt)
                self.assertNotEqual(int(rs, 16) >> 8, int(ms))
                self.assertNotIn(rs, json.dumps([entry, envelope]))
                leaf = compute("commit", self.context, rows=[dict(key=key, mask=7, salt=ms)])
                self.assertEqual(leaf["leaves"], [entry["leaf"]])

            frozen = log.close()
            with self.assertRaisesRegex(ValueError, "closed"):
                log.add(entry)
            with self.assertRaisesRegex(ValueError, "closed"):
                log.close()
            self.assertEqual(set(frozen), {"entries", "root"})
            entries = frozen["entries"]
            self.assertEqual([e["key"] for e in entries], self.keys)
            public_tree = reg.check_log(self.config, self.signers, frozen, compute)
            self.assertEqual(public_tree, {"root": frozen["root"]})
            private_tree = reg.check_log(self.config, self.signers, frozen, compute, openings=True)
            self.assertEqual(private_tree["root"], public_tree["root"])
            keys = self.keys[2:][::-1]
            packed = int(reg.positions(entries, keys))
            for i, key in enumerate(keys):
                slot = (packed >> (10 * i)) & 1023
                op = private_tree["openings"][slot]
                self.assertEqual(set(op), {"branch", "pick"})
                self.assertEqual(entries[slot]["key"], key)
                self.assertEqual(op["branch"][0][slot % 4], entries[slot]["leaf"])
                self.assertEqual(sum(p.index(1) * 4**h for h, p in enumerate(op["pick"])), slot)
            for changed in (dict(frozen, root="0"), dict(frozen, entries=entries[:-1])):
                for openings in (False, True):
                    with self.assertRaises(ValueError):
                        reg.check_log(self.config, self.signers, changed, compute, openings=openings)
