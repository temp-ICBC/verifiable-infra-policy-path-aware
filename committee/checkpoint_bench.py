"""Fresh full-log election timings, stratified by outcome on four lab routes."""
import argparse
from collections import Counter
from dataclasses import asdict
from itertools import combinations
from pathlib import Path
import resource
import secrets
import subprocess
import sys
from time import perf_counter as clock

from .chains import example, normalize
from .demo import ROUND
from .direct_demo import Fixture, prepare
from .finality import ApplicationLedger
from .first import POLICY, VK, issue, plan, verify
from .selection import encode, require

OUTCOMES = ("first", "late", "exhausted")


def allocation(snapshot):
    require(len(snapshot["members"]) == 1000, "expected 1000 active identities")
    return {snapshot["members"][10*i]["key"]: i % 4 for i in range(100)}


def outcome(index):
    if index == 0:
        return "exhausted"
    return "first" if index == 1 else "late" if index >= 5 else "middle"


def first_eligible(groups, routes):
    # With four disjoint classes and ten seats, cap 3 implies all four occur.
    for i, group in enumerate(groups, 1):
        counts = Counter(routes[k] for k in group)
        if max(counts.values()) <= 3:
            return i
    return 0


def example_beacon(snapshot, pins, routes, target):
    """Laboratory input stratification. The service never searches beacon values."""
    for attempt in range(1, 10001):
        pins["beacon"] = dict(round=ROUND, value=secrets.token_hex(32))
        groups, _ = plan(snapshot, pins, POLICY)
        expected = first_eligible(groups, routes)
        if outcome(expected) == target:
            return attempt, expected
    raise RuntimeError("no test vector in requested stratum")


def trial(args):
    snapshot = normalize(example("ethereum"))
    fixture = Fixture(args.native)
    routes = allocation(snapshot)
    sets = [{ia.split("-", 1)[1] for ia in fixture.client_input(i)[1][0]["ases"]}
            for i in range(4)]
    require(all(len(s) == 3 for s in sets) and all(x.isdisjoint(y) for x,y in combinations(sets,2)),
            "expected pairwise disjoint routes")
    start = clock()
    pins, stub = prepare(snapshot, fixture, args.keys, routes, policy=POLICY)
    enrolled = clock()
    ledger = ApplicationLedger()
    ledger.finalize(pins["config"], pins["signers"], pins["log"], at_round=ROUND-1)
    frozen = ledger.read(pins["config"])
    frozen_at = clock()
    tries, expected = example_beacon(snapshot, pins, routes, args.target)
    ready = clock()
    receipt, [[check, prove]] = issue(snapshot, pins, stub, args.keys, policy=POLICY)
    issued = clock()
    verify(snapshot, pins, frozen, receipt, fixture.window[0], args.keys, policy=POLICY)
    done = clock()
    require(receipt["first"] == expected, "different predicted outcome")
    data = dict(stratum=args.target, beaconAttempts=tries, first=expected,
                prepareMs=1000*(enrolled-start), finalizeMs=1000*(frozen_at-enrolled),
                preMs=1000*(frozen_at-start), proveMs=prove, proverCheckMs=check,
                issueMs=1000*(issued-ready), auditMs=1000*(done-issued),
                postMs=1000*(done-ready), totalMs=1000*((done-start)-(ready-frozen_at)),
                peakChildKiB=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                proofBytes=len(encode(receipt["proof"])), receiptBytes=len(encode(receipt)))
    record = dict(pins=pins, finalized=asdict(frozen), receipt=receipt, times=data)
    args.out.write_bytes(encode(record) + b"\n")
    print(args.out.name, expected, round(data["totalMs"]), data["peakChildKiB"], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--keys", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--target", choices=OUTCOMES, help=argparse.SUPPRESS)
    parser.add_argument("--blocks", type=int, default=5)
    args = parser.parse_args()
    if args.target:
        return trial(args)
    args.out.mkdir(exist_ok=False, parents=True)
    (args.out / VK).write_bytes((args.keys / VK).read_bytes())
    for i in range(3*args.blocks):
        target = OUTCOMES[(i+i//3)%3]
        subprocess.run([sys.executable, "-B", "-m", "committee.checkpoint_bench",
                        "--native", args.native, "--keys", args.keys,
                        "--out", args.out / f"case-{i:02d}.json", "--target", target], check=True)


if __name__ == "__main__":
    main()
