"""Direct enrollment: validator clients and a separate, public, one-round log.

The log takes *only* signed commitments. Validator signing keys and the closed
log are independent verifier inputs. Real registration of those keys and a
consensus-backed publication deadline are assumptions of this offline model.
"""
from contextlib import contextmanager
import hmac
import json
import secrets
import subprocess

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .channel import seal
from .endorsements import MODULUS
from .selection import checkpoint, digest, encode, is_digest, require
from .service import ROOT, keyset

PROFILE = "direct-validator-enrollment/v1"
HASHER = ROOT / "circuits" / "registration.cjs"


@contextmanager
def hashing():
    """One local Poseidon helper per role. No private inputs in files/arguments."""
    with subprocess.Popen(["node", HASHER, "--stream"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as process:
        def compute(action, directory, **data):
            process.stdin.write(encode(dict(action=action, directory=directory, **data)) + b"\n")
            process.stdin.flush()
            line = process.stdout.readline()
            require(bool(line), "registration helper stopped")
            response = json.loads(line)
            require("error" not in response, "invalid registration input")
            return response
        try:
            yield compute
        finally:
            process.stdin.close()


def configuration(snapshot, policy, keys, signers, attestor, receipt_key, nonce, labels,
                  trust, window, round_id):
    """Public parameters fixed independently of submitted paths and the beacon value."""
    require(type(signers) is dict and all(is_digest(v) for v in signers.values())
            and set(signers) <= {m["key"] for m in snapshot["members"]},
            "unknown validator or registration key")
    require(all(is_digest(v) for v in (attestor, receipt_key, nonce))
            and len({*signers.values(), attestor, receipt_key}) == len(signers) + 2,
            "invalid or overlapping signer roles")
    require(0 < len(labels) <= 16 and sorted(set(labels)) == labels
            and all(type(label) is str and label for label in labels), "invalid AS index")
    require(type(round_id) is int and 0 <= round_id < 2**64 and len(window) == 2
            and all(type(t) is int for t in window) and window[0] == trust["epoch"] < window[1],
            "invalid enrollment context")
    mode = {} if policy.aggregation == "union" else {"projection": policy.aggregation}
    return dict(checkpoint(snapshot), **mode, profile=PROFILE, policy=policy.commitment(),
                verificationKeys=keyset(keys, direct=True), signers=digest("delegations", signers),
                attestor=attestor, key=receipt_key, nonce=nonce, labels=labels, trust=trust,
                window=window, round=round_id)


def directory(config):
    # Defined before the log exists. The proof context later binds the closed log.
    return digest(PROFILE, config)


def mask(paths, labels, projection="union"):
    rows = [{ia.split("-", 1)[1] for ia in path["ases"]} for path in paths]
    require(rows and all(s and s.issubset(labels) for s in rows), "AS outside the agreed index")
    require(projection in ("union", "intersection"), "unknown projection")
    ases = set.union(*rows) if projection == "union" else set.intersection(*rows)
    require(ases, "no common route endpoints")
    return sum(1 << labels.index(asn) for asn in ases)


def derive_salts(secret):
    """Independent PRF outputs for the record hash and the field commitment."""
    require(is_digest(secret), "invalid enrollment secret")
    def derive(label):
        return hmac.digest(bytes.fromhex(secret), encode([PROFILE, label]), 'sha256')
    return derive("record").hex(), str(int.from_bytes(derive("mask")[:31], "big"))


def record_digest(context, key, record, salt):
    return digest("private-path-record", [context, key, record, derive_salts(salt)[0]])


def signed_message(context, key, leaf, commitment):
    return encode([PROFILE, "registration", context, key, leaf, commitment])


def submit(key, signer, record, paths, config, quote, challenge, compute):
    """Run on a validator. Only the envelope goes to the selector and only the
    signed row goes to the log. 'paths' is the client's local route projection.
    """
    context = directory(config)
    salt = secrets.token_hex(32)
    row = dict(key=key, mask=mask(paths, config["labels"], config.get("projection", "union")),
               salt=derive_salts(salt)[1])
    leaf, = compute("commit", context, rows=[row])["leaves"]
    commitment = record_digest(context, key, record, salt)
    signature = signer.sign(signed_message(context, key, leaf, commitment)).hex()
    entry = dict(key=key, leaf=leaf, commitment=commitment, signature=signature)
    private = dict(key=key, record=record, salt=salt)
    return entry, seal(private, quote, config["attestor"], context, challenge)


def verify_entry(context, signer, entry):
    """Check one signed row with an independently authenticated signing key."""
    require(type(entry) is dict and set(entry) == {"key", "leaf", "commitment", "signature"},
            "malformed public log entry")
    key = entry["key"]
    require(is_digest(entry["commitment"]) and type(entry["signature"]) is str
            and len(entry["signature"]) == 128, "malformed commitment or signature")
    leaf = entry["leaf"]
    require(type(leaf) is str and 0 < len(leaf) <= 77 and leaf.isascii() and leaf.isdecimal()
            and str(int(leaf)) == leaf and int(leaf) < MODULUS, "invalid field element")
    signature = bytes.fromhex(entry["signature"])
    require(signature.hex() == entry["signature"], "noncanonical signature")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer)).verify(
        signature, signed_message(context, key, entry["leaf"], entry["commitment"]))


def validate_entries(config, signers, entries):
    """Signatures cover the raw-record commitment and the exact circuit leaf."""
    require(type(entries) is list and len(entries) <= 1024, "log capacity exceeded")
    require(digest("delegations", signers) == config["signers"], "wrong enrollment keys")
    context = directory(config)
    last = ""
    for entry in entries:
        require(type(entry) is dict and set(entry) == {"key", "leaf", "commitment", "signature"},
                "malformed public log entry")
        key = entry["key"]
        require(key in signers and key > last, "unknown, unordered or duplicate enrollment")
        verify_entry(context, signers[key], entry)
        last = key
    return [entry["leaf"] for entry in entries]


class PublicLog:
    """Offline model of a single, independently published registration cutoff."""
    def __init__(self, config, signers):
        self._config = config
        self._signers = signers
        self._rows = {}
        self._seen = set()

    def add(self, entry):
        require(self._rows is not None, "registration closed")
        validate_entries(self._config, self._signers, [entry])
        require(entry["key"] not in self._rows and entry["leaf"] not in self._seen
                and len(self._rows) < 1024,
                "duplicate or excess enrollment")
        self._seen.add(entry["leaf"])
        self._rows[entry["key"]] = entry.copy()

    def close(self):
        require(self._rows is not None, "registration closed")
        entries = [self._rows[k] for k in sorted(self._rows)]
        leaves = validate_entries(self._config, self._signers, entries)
        with hashing() as compute:
            root = compute("root", directory(self._config), leaves=leaves)["root"]
        self._rows = None
        return dict(entries=entries, root=root)


def check_log(config, signers, log, compute, *, openings=False):
    require(type(log) is dict and set(log) == {"entries", "root"}, "invalid log")
    leaves = validate_entries(config, signers, log["entries"])
    tree = compute("open" if openings else "root", directory(config), leaves=leaves)
    require(tree["root"] == log["root"], "signed leaves disagree with pinned root")
    return tree


def positions(entries, keys):
    """Base-1024 slot numbers in committee order, extracted only from the public log."""
    index = {row["key"]: i for i, row in enumerate(entries)}
    require(len(keys) == len(set(keys)) == 10 and set(keys) <= index.keys(),
            "duplicate or unregistered committee member")
    return str(sum(index[key] << (10 * i) for i, key in enumerate(keys)))
