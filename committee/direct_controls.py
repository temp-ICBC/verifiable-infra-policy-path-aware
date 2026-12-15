"""Negative controls for a receipt signer using a different AS assignment.

The same public keys, weights, log and receipt signature are used throughout.
A genuine proof must pass at the substituted root and fail at the pinned root.
"""
import argparse
from dataclasses import replace
from pathlib import Path
import secrets
from subprocess import CalledProcessError
from unittest.mock import patch

from .chains import example, normalize
from .demo import beacon, load
from .direct import anchor_for, direct_statement, public_draws, verify_direct
from .direct_demo import Fixture, assignment, prepare
from .registration import directory, hashing, mask
from .selection import (BENCHMARK, STRICT, bounded_exposure, disjoint_group, encode,
                        passes, require)
from .service import bridge


CASES = {"exposure": [0, 1, 2, 3, 0, 0, 0, 0, 1, 2],
         "quartet": [8, 1, 2, 3, 4, 5, 6, 7, 8, 9]}


def generate(case, snapshot, fixture, keys):
    enrolled = dict(zip([row["key"] for row in snapshot["members"]], CASES[case], strict=True))
    pins, service = prepare(snapshot, fixture, keys, enrolled)
    pins["beacon"] = beacon()
    group = service._pool
    require(bounded_exposure(group) == (case == "quartet")
            and disjoint_group(group) == (case == "exposure"), "wrong negative control")
    maximum = max(sum(c.weight for c in group if c.upper & (1 << j)) for j in range(16))
    total = sum(c.weight for c in group)
    require(maximum * 311 == total * (159 if case == "exposure" else 124), "wrong exposure")
    alternate = assignment(snapshot, 10)
    forged = [replace(c, upper=mask(fixture.client_input(alternate[c.key])[1], fixture.labels))
              for c in group]
    require(passes(forged), "invalid alternate committee")
    context = directory(pins["config"])
    rows = [dict(key=c.key, mask=c.upper, salt=str(secrets.randbelow((1 << 248) - 1) + 1))
            for c in forged]
    with hashing() as compute:
        leaves = compute("commit", context, rows=rows)["leaves"]
        tree = compute("open", context, leaves=leaves)
    openings = {row["key"]: dict(op, salt=row["salt"])
                for op, row in zip(tree["openings"], rows, strict=True)}
    # Keep the tree in canonical signer order while issuing the malicious
    # receipt in the *first public draw's* seat order. A rejection therefore
    # cannot be attributed to the order check or a skipped earlier attempt.
    by_key = {member.key: member for member in forged}
    draws, _ = public_draws(service._anchor, pins["beacon"], pins["log"],
                            {c.key: c.weight for c in group})
    forged = [by_key[key] for key in draws[0]]

    def alternate_proof(keydir, inputs, *, direct):
        ordered = [openings[key] for key in inputs["keys"]]
        return bridge(keydir, dict(inputs, routeRoot=tree["root"], openings=ordered), direct=direct)

    # Model control of the prover and receipt key without altering the independent pins.
    with patch("committee.direct.select", return_value=(STRICT, forged)), \
            patch("committee.direct.bridge", side_effect=alternate_proof):
        receipt = service.issue(pins["beacon"])
    return dict(pins=pins, receipt=receipt, alternateRoot=tree["root"])


def check(snapshot, keys, sample):
    pins, receipt = sample["pins"], sample["receipt"]
    config, log = pins["config"], pins["log"]
    anchor = anchor_for(config, log, pins["quote"])
    weights = {m["key"]: m["weight"] for m in snapshot["members"]}
    result = receipt["body"]["result"]
    draws, _ = public_draws(anchor, pins["beacon"], log, weights)
    require(result["keys"] == draws[0] and set(result["keys"]) == set(weights)
            and pins["beacon"] == beacon(), "changed committee or draw order")
    expected = direct_statement(anchor, beacon(), result, weights, BENCHMARK, config, log)
    require(expected["routeRoot"] != sample["alternateRoot"], "missing alternate root")
    alternate = dict(expected, routeRoot=sample["alternateRoot"])
    bridge(keys, alternate, receipt["body"]["proof"], direct=True)
    try:
        verify_direct(snapshot, pins, receipt, config["window"][0], keys)
    except CalledProcessError as error:
        if (error.cmd[2] == "verify-direct" and error.returncode == 1
                and error.stderr.strip() == b"committee-direct rejected"):
            return
        raise
    raise AssertionError("proof over substituted AS records accepted")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keys", required=True, type=Path)
    parser.add_argument("--native", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    snapshot = normalize(example("ethereum", 10))
    if args.out:
        if not args.native:
            parser.error("generation requires --native")
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        fixture = Fixture(args.native)
    for case in CASES:
        path = (args.out or args.verify) / (case + ".json")
        sample = generate(case, snapshot, fixture, args.keys) if args.out else load(path)
        check(snapshot, args.keys, sample)
        if args.out:
            path.write_bytes(encode(sample) + b"\n")
        print(f"Direct {case} control passed at alternate root and failed at signed log root.")
