"""One encrypted submission per validator challenge in the software TEE model.

The signature models an attestor binding a workload and a channel key. Both
private keys live in ordinary process memory. No code measurement, hardware
isolation or rollback protection is provided. The encrypted payload must
separately authenticate the validator to the enrollment routine.
"""

from hashlib import sha256
import json
import secrets
from threading import Lock

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .selection import encode, is_digest, require


PROFILE = "scion-enrollment/software-channel/v1"
MEASUREMENT = sha256(b"software-only:SCION-enrollment-selection-proving/v1").hexdigest()
_BLOCK = 4096
_MAX = 128 * 1024


def _public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw).hex()


def _hex(value, size):
    require(type(value) is str and len(value) == 2 * size, "wrong channel field size")
    raw = bytes.fromhex(value)
    require(raw.hex() == value, "noncanonical channel field")
    return raw


def _claims(context, challenge, recipient, purpose):
    require(all(is_digest(field) for field in (context, challenge, recipient)),
            "invalid quote claims")
    require(purpose in ("enroll", "close"), "invalid quote purpose")
    return dict(profile=PROFILE, purpose=purpose, measurement=MEASUREMENT, context=context,
                challenge=challenge, recipient=recipient)


def verify_quote(quote, attestor_public_hex, context_hex_digest, challenge_hex_digest,
                 *, purpose="enroll"):
    """Check independent pins and return the authenticated X25519 public key."""
    require(type(quote) is dict and set(quote) == {"body", "signature"}
            and type(quote["body"]) is dict, "malformed software quote")
    body = quote["body"]
    expected = _claims(context_hex_digest, challenge_hex_digest, body.get("recipient"), purpose)
    require(body == expected, "unexpected software quote")
    attestor = Ed25519PublicKey.from_public_bytes(_hex(attestor_public_hex, 32))
    attestor.verify(_hex(quote["signature"], 64), encode(expected))
    return expected["recipient"]


def _aead(secret, peer, quote_hash, sender):
    shared = secret.exchange(X25519PublicKey.from_public_bytes(_hex(peer, 32)))
    # The quote hash includes the recipient, workload, context and fresh challenge.
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=quote_hash,
               info=encode([PROFILE, "request", sender])).derive(shared)
    return AESGCM(key)


def seal(payload_dict, quote, attestor_public_hex, context_hex_digest, challenge_hex_digest):
    """Validator side. Verify the fresh quote before encrypting any records."""
    recipient = verify_quote(quote, attestor_public_hex, context_hex_digest,
                             challenge_hex_digest)
    require(type(payload_dict) is dict, "expected enrollment object")
    raw = encode(payload_dict)
    require(len(raw) <= _MAX, "oversize enrollment")
    padded = raw + bytes(-len(raw) % _BLOCK)
    ephemeral = X25519PrivateKey.generate()
    sender = _public(ephemeral)
    nonce = secrets.token_bytes(12)
    quote_hash = sha256(encode(quote)).digest()
    box = _aead(ephemeral, recipient, quote_hash, sender)
    return dict(challenge=challenge_hex_digest, sender=sender, nonce=nonce.hex(),
                ciphertext=box.encrypt(nonce, padded, quote_hash).hex())


class ChannelStub:
    """Create one instance per session. Issue a fresh challenge per submission."""

    def __init__(self, attestor_private_ed25519, context_hex_digest):
        require(is_digest(context_hex_digest), "invalid enrollment context")
        self._attestor = attestor_private_ed25519
        self._context = context_hex_digest
        self._key = X25519PrivateKey.generate()
        self._issued = {}
        self._lock = Lock()

    def quote(self, challenge_hex_digest, *, purpose="enroll"):
        body = _claims(self._context, challenge_hex_digest, _public(self._key), purpose)
        quote = dict(body=body, signature=self._attestor.sign(encode(body)).hex())
        # A closing statement must never authorize a channel submission. An
        # enrollment client can choose the same challenge without blocking it.
        if purpose == "close":
            return quote
        with self._lock:
            require(challenge_hex_digest not in self._issued, "repeated challenge")
            self._issued[challenge_hex_digest] = sha256(encode(quote)).digest()
        return quote

    def open(self, envelope):
        """Check the session and ciphertext before consuming the challenge."""
        require(type(envelope) is dict and set(envelope) ==
                {"challenge", "sender", "nonce", "ciphertext"}, "malformed envelope")
        challenge, sender = envelope["challenge"], envelope["sender"]
        require(is_digest(challenge) and is_digest(sender), "invalid channel identifier")
        quote_hash = self._issued.get(challenge)
        require(quote_hash is not None, "unknown or spent challenge")
        nonce = _hex(envelope["nonce"], 12)
        ciphertext = envelope["ciphertext"]
        require(type(ciphertext) is str and 0 < len(ciphertext) - 32 <= 2 * _MAX
                and (len(ciphertext) - 32) % (2 * _BLOCK) == 0, "wrong ciphertext length")
        box = _aead(self._key, sender, quote_hash, sender)
        try:
            padded = box.decrypt(nonce, _hex(ciphertext, len(ciphertext) // 2), quote_hash)
        except InvalidTag:
            raise ValueError("invalid encrypted enrollment") from None
        raw = padded.rstrip(b"\x00")
        payload = json.loads(raw)
        require(type(payload) is dict and encode(payload) == raw and len(padded) - len(raw) < _BLOCK,
                "noncanonical enrollment")
        with self._lock:
            require(self._issued[challenge] is not None, "spent challenge")
            self._issued[challenge] = None
        return payload
