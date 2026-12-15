"""Reproduce the route-switch counts and the distribution of selection outcomes."""

import argparse
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
from time import perf_counter
import json

from .chains import example, normalize
from .demo import beacon, catalog, enrollment, run
from .failover import switches
from .selection import (FALLBACK, POLICY, STRICT, digest, draw, freeze,
                        passes, require, select)
from .service import verify_lab


def study(snapshot, report, shared, trials=1000, *, balanced=False):
    batch, issuer, salts, window = enrollment(snapshot, report, shared=shared, balanced=balanced)
    frozen, pool = freeze(snapshot, batch, issuer, report, salts, window)
    tiers, first, exposure = Counter(), 0, Counter()
    for r in range(trials):
        sample = beacon(r)
        seed = digest("draw", [frozen, sample])
        first += passes(draw(pool, digest("uniform", [seed, 0])))
        outcome, committee = select(pool, frozen, sample)
        assert outcome in (STRICT, FALLBACK)
        tiers[outcome] += 1
        if outcome == STRICT:
            assert passes(committee)
            exposure.update(c.key for c in committee)
    appearances = [exposure[c.key] for c in pool]
    assert sum(appearances) == POLICY["seats"] * tiers[STRICT]
    return {"first": first, "strict": tiers[STRICT], "fallback": tiers[FALLBACK],
            "minSeatsAcrossStrictRounds": min(appearances),
            "maxSeatsAcrossStrictRounds": max(appearances)}


def measure(snapshot, report, keys, repeats, *, unbound_keys=None):
    """Time matched draws with fresh sessions, rotating which mode runs first."""
    require(keys is not None and repeats > 0, "timing requires keys and at least one sample")
    modes = [("signed", None), ("authenticated", keys)]
    if unbound_keys is not None:
        modes.append(("unbound", unbound_keys))
    times, order = defaultdict(list), []
    roster = None
    for _ in range(repeats):
        order.append([name for name, _ in modes])
        for name, directory in modes:
            unbound = name == "unbound"
            preparation = []
            start = perf_counter()
            pins, receipt = run(snapshot, report, keys=directory, unbound=unbound,
                                preparation=preparation)
            issued = perf_counter()
            verify_lab(snapshot, pins, receipt, report["epoch"], directory, unbound=unbound)
            end = perf_counter()
            selected = receipt["body"]["result"]["keys"]
            if roster is None:
                roster = selected
            require(selected == roster, "timing runs selected different committees")
            issue_name = "signedStubMs" if name == "signed" else name + "IssueMs"
            if name == "authenticated":
                prep, = preparation
                times["applicationPrepMs"].append(round(1000 * prep, 3))
                times["serviceIssueMs"].append(round(1000 * (issued - start - prep), 3))
            times[issue_name].append(round(1000 * (issued - start), 3))
            times[name + "VerifyMs"].append(round(1000 * (end - issued), 3))
        modes = modes[1:] + modes[:1]
    return {"order": order, "samples": times, "median": {k: median(v) for k, v in times.items()}}


def evaluate(report, keys=None, repeats=9, *, unbound_keys=None):
    require(unbound_keys is None or keys is not None, "the baseline comparison requires authenticated keys")
    result = {"switches": switches(report), "rounds": [0, 999], "profiles": {}}
    for chain in ("ethereum", "solana", "sui"):
        snapshot = normalize(example(chain))
        row = {"baseline": study(snapshot, report, False),
               "balanced": study(snapshot, report, False, balanced=True),
               "bridge": study(snapshot, report, True)}
        if keys is not None:
            row["timing"] = measure(snapshot, report, keys, repeats, unbound_keys=unbound_keys)
        result["profiles"][chain] = row
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--keys", type=Path, help="time signed-only and authenticated receipts")
    parser.add_argument("--unbound-keys", type=Path, help="also time the proof without application binding")
    parser.add_argument("--repeats", type=int, default=9, help="timing samples per mode per chain")
    args = parser.parse_args()
    if args.unbound_keys is not None and args.keys is None:
        parser.error("--unbound-keys requires --keys")
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    print(json.dumps(evaluate(catalog(args.native), args.keys, args.repeats,
                              unbound_keys=args.unbound_keys), indent=2))
