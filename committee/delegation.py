"""Scoped delegation by an active Ed25519 node identity in the Solana projection.

A synthetic checkpoint supplies the independent node identities. Neither the
checkpoint nor the delegation is a message signed for a live chain.
"""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .chains.solana import _encode
from .endorsements import public
from .registration import PROFILE, directory
from .selection import checkpoint, digest, encode, is_digest, require


def node_id(secret):
    return _encode(bytes.fromhex(public(secret)))


def _message(config, key, signer):
    return encode([PROFILE, "delegate-enrollment", directory(config), key, signer])


def delegate(config, node, signer):
    """One node signs for this election only, under a separate message domain."""
    key = node_id(node)
    return dict(node=public(node), signer=signer,
                signature=node.sign(_message(config, key, signer)).hex())


def check_delegations(snapshot, config, certificates):
    """Resolve the enrollment mapping without trusting one supplied by the selector."""
    expected = checkpoint(snapshot)
    require(expected["chain"] == "solana" and config["profile"] == PROFILE
            and all(config[k] == v for k, v in expected.items()), "different delegation checkpoint")
    active = {m["key"] for m in snapshot["members"]}
    signers = {}
    seen = set()
    for cert in certificates:
        require(type(cert) is dict and set(cert) == {"node", "signer", "signature"}
                and is_digest(cert["node"]) and is_digest(cert["signer"])
                and type(cert["signature"]) is str and len(cert["signature"]) == 128,
                "invalid delegation")
        node = bytes.fromhex(cert["node"])
        key = _encode(node)
        signer = cert["signer"]
        require(key in active and key not in signers and signer not in seen,
                "unknown or duplicate delegation")
        Ed25519PublicKey.from_public_bytes(node).verify(
            bytes.fromhex(cert["signature"]), _message(config, key, signer))
        signers[key] = signer
        seen.add(signer)
    require(digest("delegations", signers) == config["signers"], "wrong delegated keys")
    return signers
