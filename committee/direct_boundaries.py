"""Model hidden backups, a dishonest workload and an arbitrary committee.

Each case uses a fresh synthetic checkpoint and real Ed25519 node signatures.
The public verifier, SCION signature checks and Groth16 code are unmodified.
"""
import argparse
from dataclasses import asdict, replace
from itertools import product
from pathlib import Path
import secrets
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .chains import example, normalize
from .delegation import check_delegations, delegate, node_id
from .demo import NATIVE, ROUND, beacon, load
from .direct import (DirectStub, anchor_for, check_record, direct_statement, public_draws,
                     verify_direct)
from .direct_demo import Fixture
from .endorsements import public
from .finality import ApplicationLedger, FrozenLog
from .registration import PublicLog, hashing, mask, submit
from .selection import (STRICT, ExposurePolicy, bounded_exposure, digest, disjoint_group,
                        encode, passes, require)
from .service import bridge

POLICY = ExposurePolicy("members", 3)
CASES = ("mismatch", "omission", "collusion", "off-list")


def synthetic_checkpoint(count=10):
    nodes = [Ed25519PrivateKey.generate() for _ in range(count)]
    raw = example("solana", len(nodes))
    for row, node in zip(raw["data"]["current"], nodes, strict=True):
        row["nodePubkey"] = node_id(node)
    raw["checkpoint"] = "0x" + digest("synthetic-bank", raw["data"])
    return raw, {node_id(node): node for node in nodes}


def off_list(service, sample):
    # Two distinct keys per primary route give 2^10 possible sets with one
    # key per route. At most eight were drawn. Choose another qualifying set.
    pool = service._pool
    draws, _ = public_draws(service._anchor, sample, service._log, service._weights)
    sets = {frozenset(draw) for draw in draws}
    pairs = {}
    for candidate in pool:
        pairs.setdefault(candidate.path_id, []).append(candidate)
    chosen = next(group for group in product(*pairs.values())
                  if frozenset(c.key for c in group) not in sets and passes(group, POLICY))
    with patch("committee.direct.select", return_value=(STRICT, chosen)):
        return service.issue(sample)


def generate(mode, fixture, keys):
    require(mode in CASES, "unknown enrollment case")
    raw, nodes = synthetic_checkpoint(20 if mode == "off-list" else 10)
    snapshot = normalize(raw)
    clients = {key: Ed25519PrivateKey.generate() for key in nodes}
    signers = {key: public(client) for key, client in clients.items()}
    service = DirectStub(snapshot, POLICY, keys, signers, Ed25519PrivateKey.generate(),
                         secrets.token_hex(32), fixture.labels, NATIVE / "trust.json",
                         fixture.window, ROUND, fixture.native)
    config = service.parameters()
    certificates = [delegate(config, node, signers[key]) for key, node in nodes.items()]
    log = PublicLog(config, check_delegations(snapshot, config, certificates))
    first = next(iter(nodes))
    private = []
    with hashing() as compute:
        for i, (key, client) in enumerate(clients.items()):
            # In evidence controls only service 2 includes both in its mask.
            backup = mode != "off-list" and (i == 1 or (i == 0 and mode != "omission"))
            record, paths = fixture.client_input(i % 10, backup=backup)
            challenge = secrets.token_hex(32)
            entry, encrypted = submit(key, client, record, paths[:1] if i == 0 else paths,
                                      config, service.quote(challenge), challenge, compute)
            log.add(entry)
            private.append(encrypted)
    closed = log.close()
    ledger = ApplicationLedger()
    ledger.finalize(config, signers, closed, at_round=ROUND - 1)

    def conversion(config, key, record, weight, verify):
        candidate = check_record(config, key, record, weight, verify)
        if key == first and mode == "collusion":
            # The workload verifies both segments but deliberately drops one
            # during the record-to-mask conversion. The validator signed that lie.
            return replace(candidate, upper=mask(fixture.client_input(0)[1], config["labels"]))
        return candidate

    if mode == "mismatch":
        try:
            service.close(closed, private)
        except ValueError as exc:
            if str(exc) != "signed AS commitments disagree with SCION evidence":
                raise
            return None
        raise AssertionError("honest workload accepted an inconsistent signed mask")
    if mode == "collusion":
        with patch("committee.direct.check_record", side_effect=conversion):
            quote = service.close(closed, private)
    else:
        quote = service.close(closed, private)

    sample = beacon()
    if mode == "off-list":
        receipt = off_list(service, sample)
    else:
        # Reinstating the experimenter's known backup changes the decision
        # even though the same committee still meets the cap.
        full = mask(fixture.client_input(0, backup=True)[1], fixture.labels)
        actual = [replace(c, upper=full) if c.key == first else c for c in service._pool]
        require(passes(service._pool, POLICY) and bounded_exposure(actual, POLICY)
                and not disjoint_group(actual), "control did not isolate omission")
        receipt = service.issue(sample)
    return dict(snapshot=raw, certificates=certificates, config=config, log=closed,
                frozen=asdict(ledger.read(config)), quote=quote, beacon=sample, receipt=receipt)


def check(record, keys, case):
    """Replay the public acceptance decision. Archived independent inputs are test pins."""
    snapshot = normalize(record["snapshot"])
    config = record["config"]
    signers = check_delegations(snapshot, config, record["certificates"])
    pins = dict(config=config, signers=signers, log=record["log"],
                quote=record["quote"], beacon=record["beacon"])
    args = snapshot, pins, record["receipt"], config["window"][0], keys
    frozen = FrozenLog(**record["frozen"])
    if case == "off-list":
        body = record["receipt"]["body"]
        log, sample = pins["log"], pins["beacon"]
        anchor = anchor_for(config, log, pins["quote"])
        weights = {m["key"]: m["weight"] for m in snapshot["members"]}
        draws, _ = public_draws(anchor, sample, log, weights)
        selected = set(body["result"]["keys"])
        require(all(selected != set(draw) for draw in draws), "member set was drawn")
        inputs = direct_statement(anchor, sample, body["result"], weights, POLICY, config, log)
        bridge(keys, inputs, body["proof"], direct=True)
        try:
            verify_direct(*args, policy=POLICY, finalized=frozen)
        except ValueError as exc:
            if str(exc) != "committee outside the public draws":
                raise
            return
        raise AssertionError("an undrawn committee passed the receipt audit")
    tier = verify_direct(*args, policy=POLICY, finalized=frozen)
    require(tier == STRICT, "unexpected uncertified outcome")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keys", required=True, type=Path)
    parser.add_argument("--native", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    if args.out:
        if not args.native:
            parser.error("generation requires --native")
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        fixture = Fixture(args.native)
        generate("mismatch", fixture, args.keys)
        print("Honest enrollment rejected the inconsistent signed mask.")
    for case in CASES[1:]:
        path = (args.out or args.verify) / (case + ".json")
        record = generate(case, fixture, args.keys) if args.out else load(path)
        check(record, args.keys, case)
        if args.out:
            path.write_bytes(encode(record) + b"\n")
        if case == "off-list":
            print("The policy proof passed. Draw replay rejected the undrawn committee.")
        else:
            print(f"Accepted {case} case against the signed AS sets.")
