"""One-round direct enrollment and public audit. No hardware TEE is simulated
beyond the signed channel interface. Plaintext is visible to the test process.
"""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import epic
from .channel import ChannelStub, verify_quote
from .endorsements import public
from .finality import FrozenLog
from .registration import (PROFILE, check_log, configuration, directory, hashing, mask,
                           positions, record_digest, derive_salts, PublicLog, validate_entries)
from .selection import (BENCHMARK, EMPTY, FALLBACK, STRICT, POLICY, Candidate, digest, draw,
                        encode, is_digest, require, select)
from .service import bridge, check_beacon, exchange, statement


def native_paths(binary, trust_file, trust, bundle):
    """Run the Go SCION verifier on exactly the submitted bytes, via stdin."""
    require(type(bundle) is dict and set(bundle) ==
            {"base_trcs_der", "as_chains_pem", "core_segments_proto"}, "invalid SCION bundle")
    checked = subprocess.run([binary, "verify", trust_file, "/dev/stdin"], input=encode(bundle),
                             capture_output=True, timeout=30)
    require(checked.returncode == 0, "SCION signature or path validation failed")
    report = json.loads(checked.stdout)
    require({"roots": report["roots"], "epoch": report["epoch"]} == trust,
            "untrusted SCION configuration")
    return report["paths"]


def check_record(config, key, record, weight, verify):
    """The enrollment signature expresses authorization. TRCs authenticate AS keys."""
    require(type(record) is dict and set(record) == {"attachment", "routes", "bundle"},
            "unexpected enrollment record")
    ids = record["routes"]
    require(type(ids) is list and ids and all(is_digest(item) for item in ids)
            and len(ids) == len(set(ids)), "invalid route list")
    routes = {route["id"]: route for route in verify(record["bundle"])}
    require(set(ids) == routes.keys(), "enrollment differs from signed segments")
    primary = routes[ids[0]]
    require(all(route["src"] == record["attachment"] and route["dst"] == primary["dst"]
                and route["expires"] >= config["window"][1] for route in routes.values()),
            "attachment, endpoint or validity mismatch")
    upper = mask(routes.values(), config["labels"], config.get("projection", "union"))
    return Candidate(key, weight, upper, primary["id"], tuple(primary["ases"]))


def closing_challenge(context, log):
    return digest("closed-log-quote", [context, log["root"], digest("signed-log", log["entries"])])


def anchor_for(config, log, quote):
    # The auditor derives this context from independently obtained public data.
    context = directory(config)
    verify_quote(quote, config["attestor"], context, closing_challenge(context, log), purpose="close")
    frozen = dict(config, signedLog=digest("signed-log", log["entries"]),
                  routeRoot=log["root"], eligibleCount=len(log["entries"]))
    return dict(snapshot=frozen, quote=quote, round=config["round"], packetMode=epic.MODE)


def direct_statement(anchor, beacon, result, weights, policy, config, log):
    inputs = statement(anchor, beacon, result, weights, policy)
    return dict(inputs, scope=PROFILE, directory=directory(config), routeRoot=log["root"],
                positions=positions(log["entries"], result["keys"]))


class PublicCandidate(NamedTuple):
    key: str
    weight: int


def public_draws(anchor, beacon, log, weights):
    """Reproduce the exact draw order from the checked public log and checkpoint.

    The private predicate decides which draw qualifies. No route information
    is needed to reconstruct the candidate committees themselves.
    """
    check_beacon(beacon, anchor)
    pool = tuple(PublicCandidate(row["key"], weights[row["key"]]) for row in log["entries"])
    if len(pool) < POLICY["seats"]:
        return (), []
    seed = digest("draw", [anchor["snapshot"], beacon])
    uniform = tuple([c.key for c in draw(pool, digest("uniform", [seed, trial]))]
                    for trial in range(POLICY["attempts"]))
    fallback = [c.key for c in draw(pool, digest("fallback", seed), weighted=True)]
    return uniform, fallback


def check_draw(anchor, beacon, log, weights, tier, selected):
    """Return a one-based uniform draw index, or None for an uncertified outcome.

    An exact fallback match alone cannot establish that all uniform draws failed.
    """
    uniform, fallback = public_draws(anchor, beacon, log, weights)
    if tier == STRICT:
        require(selected in uniform, "committee outside the public draws")
        return uniform.index(selected) + 1
    expected = FALLBACK if uniform else EMPTY
    require(tier == expected and selected == fallback, "incorrect fallback or empty outcome")
    return None


class DirectStub:
    """Receive ciphertexts, check the exact frozen log, then accept one beacon."""
    def __init__(self, snapshot, policy, keys, signers, attestor, nonce, labels, trust_file,
                 window, round_id, native):
        self._key = Ed25519PrivateKey.generate()
        self._keys, self._policy = keys, policy
        self._native = native
        self._trust = Path(trust_file)
        self._signers = signers.copy()
        self._weights = {m["key"]: m["weight"] for m in snapshot["members"]}
        self._config = configuration(snapshot, policy, keys, self._signers, public(attestor),
                                     public(self._key), nonce, list(labels),
                                     json.loads(self._trust.read_bytes()), list(window), round_id)
        self._channel = ChannelStub(attestor, directory(self._config))
        self._state = "collecting"

    def parameters(self):
        return deepcopy(self._config)

    def quote(self, challenge):
        require(self._state == "collecting", "enrollment closed")
        return self._channel.quote(challenge)

    def close(self, log, envelopes):
        require(self._state == "collecting", "enrollment closed")
        self._state = "aborted"
        log = deepcopy(log)
        config = self._config
        context = directory(config)
        verified = {}

        def verify(bundle):
            # Cache only identical signed bytes under the same pins in this run.
            tag = digest("native-bundle", bundle)
            if tag not in verified:
                verified[tag] = native_paths(self._native, self._trust, config["trust"], bundle)
            return verified[tag]

        with hashing() as compute:
            tree = check_log(config, self._signers, log, compute, openings=True)
            signed = {e["key"]: e for e in log["entries"]}
            require(len(envelopes) == len(signed), "wrong encrypted submission count")
            records = {}
            for envelope in envelopes:
                payload = self._channel.open(envelope)
                require(set(payload) == {"key", "record", "salt"}, "wrong encrypted fields")
                key, record, salt = payload["key"], payload["record"], payload["salt"]
                require(key in signed and key not in records, "duplicate or unlogged validator")
                require(record_digest(context, key, record, salt) == signed[key]["commitment"],
                        "encrypted record does not open the signed commitment")
                candidate = check_record(config, key, record, self._weights[key], verify)
                records[key] = (candidate, derive_salts(salt)[1])
            inputs = [dict(key=k, mask=records[k][0].upper, salt=records[k][1]) for k in signed]
            leaves = compute("commit", context, rows=inputs)["leaves"]
            require(leaves == [entry["leaf"] for entry in log["entries"]],
                    "signed AS commitments disagree with SCION evidence")
        return self._finish(log, records, tree)

    def admit(self, submissions):
        """At cutoff retain the first valid pair per key, then freeze once.

        Pre-finalization invalid entries are local failures. Unexpected worker
        failures and inconsistent already-finalized logs still fail closed.
        """
        from cryptography.exceptions import InvalidSignature
        require(self._state == "collecting", "enrollment closed")
        self._state = "aborted"
        config = self._config
        context = directory(config)
        public_log = PublicLog(config, self._signers)
        records, verified = {}, {}
        def verify(bundle):
            tag = digest("native-bundle", bundle)
            if tag not in verified:
                verified[tag] = native_paths(self._native, self._trust, config["trust"], bundle)
            return verified[tag]
        with hashing() as compute:
            for pair in submissions:
                try:
                    entry, envelope = pair
                    validate_entries(config, self._signers, [entry])
                    key = entry["key"]
                    require(key not in records, "duplicate candidate")
                    payload = self._channel.open(envelope)
                    require(set(payload) == {"key", "record", "salt"} and payload["key"] == key,
                            "wrong private submission")
                    record, secret = payload["record"], payload["salt"]
                    require(record_digest(context, key, record, secret) == entry["commitment"],
                            "invalid record digest")
                    candidate = check_record(config, key, record, self._weights[key], verify)
                    salt = derive_salts(secret)[1]
                    row = dict(key=key, mask=candidate.upper, salt=salt)
                    require(compute("commit", context, rows=[row])["leaves"] == [entry["leaf"]],
                            "invalid mask opening")
                    public_log.add(entry)
                    records[key] = candidate, salt
                except (InvalidSignature, TypeError, KeyError, ValueError, RecursionError):
                    continue
            log = public_log.close()
            tree = check_log(config, self._signers, log, compute, openings=True)
        return log, self._finish(deepcopy(log), records, tree)

    def _finish(self, log, records, tree):
        config = self._config
        context = directory(config)
        signed = [e["key"] for e in log["entries"]]
        self._pool = tuple(records[k][0] for k in signed)
        self._openings = {k: dict(op, salt=records[k][1])
                          for k, op in zip(signed, tree["openings"], strict=True)}
        self._log = log
        quote = self._channel.quote(closing_challenge(context, log), purpose="close")
        self._anchor = anchor_for(config, log, quote)
        self._state = "ready"
        return deepcopy(quote)

    def issue(self, beacon):
        require(self._state == "ready", "no unused verified directory")
        self._state = "spent"
        anchor = self._anchor
        check_beacon(beacon, anchor)
        tier, members = select(self._pool, anchor["snapshot"], beacon, policy=self._policy)
        result = exchange(anchor, beacon, members, tier)
        proof = None
        if tier == STRICT:
            witness = direct_statement(anchor, beacon, result, self._weights, self._policy,
                                       self._config, self._log)
            witness.update(upper=[m.upper for m in members],
                           openings=[self._openings[m.key] for m in members])
            proof = bridge(self._keys, witness, direct=True)
        body = dict(anchor=digest("direct-anchor", anchor), beacon=beacon, result=result, proof=proof)
        return dict(body=body, signature=self._key.sign(encode([PROFILE, "receipt", body])).hex())


def verify_direct(snapshot, pins, receipt, at, keys, *, policy=BENCHMARK, require_compliance=True,
                  finalized=None):
    """Read independent pins. Archived experiments pin the entire log directly.

    With a finalized application checkpoint, the log can be supplied by an
    untrusted mirror. The checkpoint must come from the application itself.
    """
    require(set(pins) == {"config", "signers", "log", "quote", "beacon"}, "invalid pins")
    config, log, signers = pins["config"], pins["log"], pins["signers"]
    if finalized is not None:
        require(type(finalized) is FrozenLog, "invalid finality pin")
        finalized.check(config, log)
    expected = configuration(snapshot, policy, keys, signers, config["attestor"], config["key"],
                             config["nonce"], config["labels"], config["trust"],
                             config["window"], config["round"])
    require(encode(config) == encode(expected), "wrong checkpoint, policy or verification key")
    require(type(at) is int and config["window"][0] <= at < config["window"][1],
            "outside evidence interval")
    anchor = anchor_for(config, log, pins["quote"])
    beacon = pins["beacon"]
    check_beacon(beacon, anchor)
    require(set(receipt) == {"body", "signature"}, "wrong receipt fields")
    body = receipt["body"]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(config["key"])).verify(
        bytes.fromhex(receipt["signature"]), encode([PROFILE, "receipt", body]))
    require(set(body) == {"anchor", "beacon", "result", "proof"}
            and body["anchor"] == digest("direct-anchor", anchor)
            and encode(body["beacon"]) == encode(beacon), "different context or beacon")
    with hashing() as compute:
        check_log(config, signers, log, compute)
    result = body["result"]
    require(set(result) == {"keys", "tier", "exchanges", "eventsDigest"}
            and is_digest(result["eventsDigest"]), "wrong result fields")
    tier, selected = result["tier"], result["keys"]
    require(type(selected) is list and type(result["exchanges"]) is int
            and len(selected) == result["exchanges"], "wrong committee size")
    weights = {m["key"]: m["weight"] for m in snapshot["members"]}
    check_draw(anchor, beacon, log, weights, tier, selected)
    if tier != STRICT:
        require(body["proof"] is None and not require_compliance, "uncertified outcome")
        return tier
    require(type(body["proof"]) is dict, "missing proof")
    inputs = direct_statement(anchor, beacon, result, weights, policy, config, log)
    bridge(keys, inputs, body["proof"], direct=True)
    return tier
