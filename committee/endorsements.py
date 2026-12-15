"""Application-side commitment to the verified route projection.

The application authenticates enrollment, checks the SCION catalog and pins
the commitment before the beacon. The selector only receives openings and
public data. The test signing key models the application's publication step.
"""

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .selection import BENCHMARK, VERSION, digest, encode, freeze, is_digest, require

PROFILE = "committee-as-unions/poseidon-4x5/v2"
BUILDER = Path(__file__).resolve().parents[1] / "circuits" / "committee-directory.cjs"
MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def descriptor(frozen, round_id):
    """The snapshot includes the scope, SHA roots, catalog, interval and policy."""
    return digest(PROFILE, [VERSION, frozen, round_id, "sorted-ASNs-including-endpoints"])


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw).hex()


def message(directory, root):
    return encode([PROFILE, directory, "route", root])


def verify_endorsement(directory, certificate, application_key):
    """Resolve the additional Groth16 inputs from trusted application pins."""
    require(is_digest(directory) and is_digest(application_key), "invalid application pins")
    require(set(certificate) == {"root", "signature"}, "malformed root endorsement")
    root = certificate["root"]
    require(type(root) is str and 0 < len(root) <= 77 and root.isascii() and root.isdigit()
            and str(int(root)) == root and 0 < int(root) < MODULUS, "invalid root")
    signature = certificate["signature"]
    require(type(signature) is str and len(signature) == 128
            and bytes.fromhex(signature).hex() == signature, "invalid signature encoding")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(application_key)).verify(
        bytes.fromhex(signature), message(directory, root))
    return {"directory": directory, "routeRoot": root}


@dataclass(frozen=True)
class Evidence:
    application_key: str
    certificate: dict
    openings: dict  # private, indexed by validator key

    def selected(self, keys):
        return [self.openings[k] for k in keys]


def issue(directory, keys, routes):
    """Simulate publication of the application's already checked AS masks."""
    require(is_digest(directory) and len(keys) == len(set(keys)) <= 1024,
            "invalid directory or duplicate key")
    rows = [dict(key=k, mask=m) for k, m in zip(keys, routes, strict=True)]
    data = {"directory": directory, "role": 1, "rows": rows}
    tree = json.loads(subprocess.check_output(["node", BUILDER], input=encode(data)))
    signer = Ed25519PrivateKey.generate()
    root = tree["root"]
    certificate = {"root": root, "signature": signer.sign(message(directory, root)).hex()}
    return Evidence(public(signer), certificate, dict(zip(keys, tree["openings"], strict=True)))


def issue_for_snapshot(snapshot, batch, registrar, report, salts, window, round_id, *, policy=BENCHMARK):
    # The application provides the enrollment key and authenticated SCION
    # catalog. The selector cannot propose the masks for this commitment.
    frozen, pool = freeze(snapshot, batch, registrar, report, salts, window, policy=policy)
    return issue(descriptor(frozen, round_id), [c.key for c in pool], [c.upper for c in pool])
