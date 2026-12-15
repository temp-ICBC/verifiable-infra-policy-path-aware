"""Tests for encrypted enrollment and the explicit mock attestation boundary."""

import json
import secrets
from unittest import TestCase

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from committee.channel import ChannelStub, MEASUREMENT, seal, verify_quote
from committee.endorsements import public
from committee.selection import encode


def flip(value):
    return ("1" if value.startswith("0") else "0") + value[1:]


class EnrollmentChannelTests(TestCase):
    def setUp(self):
        self.attestor = Ed25519PrivateKey.generate()
        self.pin = public(self.attestor)
        self.context = secrets.token_hex(32)
        self.challenge = secrets.token_hex(32)
        self.channel = ChannelStub(self.attestor, self.context)
        self.quote = self.channel.quote(self.challenge)
        self.payload = {"key": "fixture-validator", "path": ["AS A", "AS B", "AS C"],
                        "salt": secrets.token_hex(32)}

    def submit(self):
        return seal(self.payload, self.quote, self.pin, self.context, self.challenge)

    def test_round_trip_and_disclosure(self):
        recipient = verify_quote(self.quote, self.pin, self.context, self.challenge)
        self.assertEqual(self.quote["body"]["recipient"], recipient)
        self.assertEqual(self.quote["body"]["measurement"], MEASUREMENT)
        envelope = self.submit()
        self.assertEqual(set(envelope), {"challenge", "sender", "nonce", "ciphertext"})
        wire = encode([self.quote, envelope])
        for item in (self.payload["key"], *self.payload["path"], self.payload["salt"]):
            self.assertNotIn(item.encode(), wire)
        self.assertEqual(self.channel.open(json.loads(wire)[1]), self.payload)

    def test_pins_and_fresh_challenge(self):
        with self.assertRaises(InvalidSignature):
            seal(self.payload, self.quote, public(Ed25519PrivateKey.generate()),
                 self.context, self.challenge)
        for context, challenge in ((flip(self.context), self.challenge),
                                   (self.context, flip(self.challenge))):
            with self.assertRaises(ValueError):
                seal(self.payload, self.quote, self.pin, context, challenge)
        with self.assertRaises(ValueError):
            self.channel.quote(self.challenge)
        with self.assertRaises(ValueError):
            self.channel.quote("too short")

    def test_attestation_checks_code_and_key(self):
        body = self.quote["body"]
        bad = dict(body, measurement=flip(MEASUREMENT))
        signed = dict(body=bad, signature=self.attestor.sign(encode(bad)).hex())
        with self.assertRaises(ValueError):
            seal(self.payload, signed, self.pin, self.context, self.challenge)
        changed = dict(self.quote, body=dict(body, recipient=flip(body["recipient"])))
        with self.assertRaises(InvalidSignature):
            seal(self.payload, changed, self.pin, self.context, self.challenge)
        for extra in (dict(self.quote, extra=5), dict(self.quote, body=dict(body, extra=5))):
            with self.assertRaises(ValueError):
                seal(self.payload, extra, self.pin, self.context, self.challenge)

    def test_enrollment_challenge_cannot_authorize_log_closure(self):
        # The challenger can choose the closing digest as its enrollment nonce.
        close = self.channel.quote(self.challenge, purpose="close")
        verify_quote(close, self.pin, self.context, self.challenge, purpose="close")
        with self.assertRaises(ValueError):
            verify_quote(self.quote, self.pin, self.context, self.challenge, purpose="close")
        with self.assertRaises(ValueError):
            seal(self.payload, close, self.pin, self.context, self.challenge)
        forged = dict(self.quote, body=dict(self.quote["body"], purpose="close"))
        with self.assertRaises(InvalidSignature):
            verify_quote(forged, self.pin, self.context, self.challenge, purpose="close")
        self.assertEqual(self.channel.open(self.submit()), self.payload)

    def test_ciphertext_integrity_and_replay(self):
        envelope = self.submit()
        for field in envelope:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.channel.open(dict(envelope, **{field: flip(envelope[field])}))
        with self.assertRaises(ValueError):
            self.channel.open(dict(envelope, path="AS B"))
        with self.assertRaises(ValueError):
            self.channel.open(dict(envelope, ciphertext=envelope["ciphertext"][:-2]))
        self.assertEqual(self.channel.open(envelope), self.payload)
        with self.assertRaises(ValueError):
            self.channel.open(envelope)
        with self.assertRaises(ValueError):
            self.channel.open(self.submit())
        with self.assertRaises(ValueError):
            self.channel.quote(self.challenge)

    def test_session_and_recipient_binding(self):
        envelope = self.submit()
        other = ChannelStub(self.attestor, self.context)
        other.quote(self.challenge)
        with self.assertRaises(ValueError):
            other.open(envelope)
        second = secrets.token_hex(32)
        self.channel.quote(second)
        with self.assertRaises(ValueError):
            self.channel.open(dict(envelope, challenge=second))
        self.assertEqual(self.channel.open(envelope), self.payload)

    def test_fresh_sender_and_size_buckets(self):
        short = self.submit()
        self.payload["path"].append("another transit AS")
        same_bucket = self.submit()
        self.assertEqual(len(short["ciphertext"]), len(same_bucket["ciphertext"]))
        for field in ("sender", "nonce", "ciphertext"):
            self.assertNotEqual(short[field], same_bucket[field])
        self.payload["bundle"] = "a" * 48000
        self.assertEqual(self.channel.open(self.submit()), self.payload)
        self.payload["bundle"] = "a" * 131072
        with self.assertRaises(ValueError):
            self.submit()
