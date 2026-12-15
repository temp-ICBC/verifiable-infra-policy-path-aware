"""One-shot software stub. A local signature supplies no hardware isolation."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import epic
from .endorsements import descriptor, public, verify_endorsement
from .selection import (VERSION, STRICT, FALLBACK, EMPTY, POLICY, BENCHMARK, checkpoint,
                        digest, encode, freeze, is_digest, require, select)

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = ROOT / "circuits" / "committee-proof.cjs"
STUB = "software-only/ed25519-test-key/v1"


def check_beacon(beacon, anchor):
    require(type(beacon) is dict and set(beacon) == {"round", "value"}
            and type(beacon["round"]) is int and 0 <= beacon["round"] < 2**64
            and beacon["round"] == anchor["round"] and is_digest(beacon["value"]),
            "unexpected beacon round or value")


def keyset(directory, *, unbound=False, direct=False):
    """Pin the expected circuit(s) independently of the submitted receipt."""
    if direct:
        require(directory is not None and not unbound, "missing direct verification key")
        first = Path(directory) / "first-draw.vkey.json"
        if first.is_file():
            return {"first-draw": sha256(first.read_bytes()).hexdigest()}
        vk = Path(directory) / "committee-direct.vkey.json"
        return {"committee-direct": sha256(vk.read_bytes()).hexdigest()}
    if directory is None:
        require(not unbound, "benchmark proof mode requires verification keys")
        return None
    names = ("committee-unbound",) if unbound else ("committee-policy",)
    return {name: sha256((Path(directory) / (name + ".vkey.json")).read_bytes()).hexdigest()
            for name in names}


def bridge(directory, statement, proof=None, *, unbound=False, direct=False):
    """The node subprocess shares the stub's trust boundary and temporary storage."""
    if direct:
        require(not unbound, "invalid proof mode")
        action = "prove-direct" if proof is None else "verify-direct"
        request = {"statement": statement}
        if proof is not None:
            request["receipt"] = proof
        # Direct enrollment uses pipes. Do not write plaintext witnesses to disk.
        output = subprocess.run(["node", PROGRAM, action, directory, "--stdio"], check=True,
                                input=encode(request), capture_output=True)
        result = json.loads(output.stdout)
        require(type(result) is dict and result.get("format") == "committee-groth16/v6",
                "wrong direct proof format")
        return result
    with TemporaryDirectory(prefix="scion-committee-") as tmp:
        source, target = Path(tmp) / "input.json", Path(tmp) / "proof.json"
        source.write_bytes(encode(statement))
        if proof is not None:
            target.write_bytes(encode(proof))
        action = "prove" if proof is None else "verify"
        if unbound:
            action += "-unbound"
        try:
            subprocess.run(["node", PROGRAM, action, directory, source, target], check=True,
                           stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as error:
            if hasattr(error, "add_note"):
                error.add_note(error.stderr.decode(errors="replace").strip())
            raise
        receipt = json.loads(target.read_bytes())
        expected = "committee-groth16/v" + ("5" if unbound else "4")
        require(type(receipt) is dict and receipt.get("format") == expected, "wrong proof format")
        return receipt


def statement(anchor, beacon, result, weights, policy=BENCHMARK):
    return {"scope": VERSION, "epoch": str(anchor["snapshot"]["target"]),
            "context": digest("public-statement", [anchor, beacon, result]),
            "keys": result["keys"], "capBps": str(policy.cap_bps),
            "weights": [str(policy.coefficient(weights[k])) for k in result["keys"]]}


def exchange(anchor, beacon, members, outcome):
    roster = [c.key for c in members]
    # One synthetic request and confirmation per seat, after selection.
    events = []
    for i, member in enumerate(members):
        packet = encode([VERSION, "probe", anchor, beacon, roster, outcome,
                         i, member.key, member.path_id])
        event = epic.simulate(list(member.path), packet)
        require(event["mode"] == epic.MODE and event["p5"] is True and event["p6"] is True,
                "incomplete EPIC exchange")
        events.append(event)
    result = {"tier": outcome, "keys": roster, "exchanges": len(events),
              "eventsDigest": digest("epic-events", events)}
    return result


class SoftwareStub:
    """Replace this boundary with measured execution and a verified channel in a deployment."""

    def __init__(self, snapshot, batch, registrar, report, salts, window, round_id, nonce,
                 keys=None, *, unbound=False, evidence=None, policy=BENCHMARK):
        require(is_digest(nonce) and type(round_id) is int and 0 <= round_id < 2**64,
                "invalid nonce or round")
        self._policy = policy
        frozen, self._pool = freeze(snapshot, batch, registrar, report, salts, window,
                                    policy=policy)
        self._key = Ed25519PrivateKey.generate()
        self._keys = keys
        self._unbound = unbound
        self._used = False
        self._evidence = evidence
        self._roots = {}
        extra = {}
        bound = keys is not None and not unbound
        require(bound == (evidence is not None), "wrong evidence configuration")
        if bound:
            self._roots = verify_endorsement(descriptor(frozen, round_id),
                                              evidence.certificate, evidence.application_key)
            extra["certificate"] = evidence.certificate
        self._anchor = encode({"version": VERSION, "mode": STUB, "key": public(self._key),
                               "snapshot": frozen, "nonce": nonce, "round": round_id,
                               "verificationKeys": keyset(keys, unbound=unbound),
                               "packetMode": epic.MODE, **extra})

    def anchor(self):
        return json.loads(self._anchor)

    def issue(self, beacon):
        require(not self._used, "session already consumed")
        anchor = self.anchor()
        check_beacon(beacon, anchor)
        self._used = True
        outcome, members = select(self._pool, anchor["snapshot"], beacon, policy=self._policy)
        roster = [c.key for c in members]
        result = exchange(anchor, beacon, members, outcome)
        proof = None
        if outcome == STRICT and self._keys is not None:
            witness = statement(anchor, beacon, result, {c.key: c.weight for c in members},
                                self._policy)
            witness.update(upper=[c.upper for c in members])
            if self._evidence is not None:
                witness.update(self._roots, openings=self._evidence.selected(roster))
            proof = bridge(self._keys, witness, unbound=self._unbound)
        body = {"anchor": digest("anchor", anchor), "beacon": beacon,
                "result": result, "proof": proof}
        return {"body": body, "signature": self._key.sign(encode([STUB, body])).hex()}


def verify_lab(snapshot, pins, receipt, at, keys=None, require_diversity=True, *,
               unbound=False, policy=BENCHMARK):
    """Verify using external pins. Only default proof mode authenticates the evidence."""
    anchor, beacon = pins["anchor"], pins["beacon"]
    frozen, body = anchor["snapshot"], receipt["body"]
    check_beacon(beacon, anchor)
    require(anchor["version"] == VERSION and anchor["mode"] == STUB
            and anchor["packetMode"] == epic.MODE, "wrong protocol")
    require(body["anchor"] == digest("anchor", anchor) and body["beacon"] == beacon
            and beacon["round"] == anchor["round"], "anchor or beacon mismatch")
    require(anchor["verificationKeys"] == keyset(keys, unbound=unbound),
            "different proof configuration")
    roots = {}
    if keys is not None and not unbound:
        require("applicationKey" in pins and "certificate" in anchor,
                "missing independent application pin or certificate")
        require(anchor["key"] != pins["applicationKey"], "service cannot endorse records")
        roots = verify_endorsement(descriptor(frozen, anchor["round"]), anchor["certificate"],
                                    pins["applicationKey"])
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(anchor["key"])).verify(
        bytes.fromhex(receipt["signature"]), encode([STUB, body]))
    require(all(frozen[k] == v for k, v in checkpoint(snapshot).items())
            and frozen["policy"] == policy.commitment(), "wrong snapshot or policy")
    start, end = frozen["window"]
    require(type(at) is int and start <= at < end, "outside evidence interval")
    result = body["result"]
    require(set(result) == {"tier", "keys", "exchanges", "eventsDigest"}
            and is_digest(result["eventsDigest"]) and type(result["exchanges"]) is int
            and type(result["keys"]) is list, "malformed result")
    tier, roster = result["tier"], result["keys"]
    require(tier in {STRICT, FALLBACK, EMPTY}, "unknown outcome")
    count = frozen["eligibleCount"]
    size = 0 if tier == EMPTY else POLICY["seats"]
    require(type(count) is int and 0 <= count <= frozen["activeCount"]
            and (count < POLICY["seats"]) == (tier == EMPTY),
            "inconsistent eligibility")
    weights = {m["key"]: m["weight"] for m in snapshot["members"]}
    require(len(roster) == len(set(roster)) == result["exchanges"] == size
            and set(roster) <= weights.keys(), "wrong committee")
    if require_diversity:
        require(tier == STRICT, "result does not certify diversity")
    if tier == STRICT and keys is not None:
        require(body["proof"] is not None, "missing proof")
        expected = statement(anchor, beacon, result, weights, policy)
        expected.update(roots)
        bridge(keys, expected, body["proof"], unbound=unbound)
    else:
        require(body["proof"] is None, "unexpected policy proof")
    return tier
