"""Audit checkpoint transcripts, summarize stratified timings and replay independent beacons."""
import argparse
from collections import Counter
from fractions import Fraction
import json
from math import comb
from pathlib import Path
import secrets
from statistics import median, quantiles
import subprocess

from .chains import example, normalize
from .checkpoint_bench import OUTCOMES, allocation, first_eligible, outcome
from .demo import ROUND, load
from .direct import anchor_for, public_draws
from .finality import FrozenLog
from .first import POLICY, VK, plan, verify
from .selection import digest, encode, require


def timings(samples):
    result = {}
    for stat in (*OUTCOMES, "success", "all"):
        group = [s for s in samples if s["stratum"] == stat or stat == "all" or
                 (stat == "success" and s["first"])]
        row = dict(n=len(group), indices=[s["first"] for s in group])
        for name in ("preMs", "prepareMs", "finalizeMs", "proveMs", "issueMs", "auditMs",
                     "postMs", "totalMs", "warmMs", "proofBytes", "receiptBytes", "peakChildKiB"):
            numbers = [s[name] for s in group]
            row[name] = dict(median=median(numbers), p90=quantiles(numbers, n=10, method="inclusive")[-1],
                             maximum=max(numbers))
        result[stat] = row
    return result


def availability(snapshot, pins, seed):
    """Use a separate stream of random beacon values on the first finalized test log."""
    routes = allocation(snapshot)
    target = next(iter(routes))
    anchor = anchor_for(pins["config"], pins["log"], pins["quote"])
    weights = {m["key"]: m["weight"] for m in snapshot["members"]}
    n = 10000
    histogram = Counter()
    earliest = any_passing = 0
    for i in range(n):
        seed_i = digest("checkpoint-bench/availability", [seed, i])
        groups, _ = public_draws(anchor, dict(round=ROUND, value=seed_i), pins["log"], weights)
        first = first_eligible(groups, routes)
        histogram[first] += 1
        if first:
            earliest += target in groups[first-1]
            any_passing += any(target in g and first_eligible([g], routes) for g in groups)
    valid = 4*comb(25,3)**3*25 + 6*comb(25,3)**2*comb(25,2)**2
    p = Fraction(valid, comb(100,10))
    return dict(seed=seed, n=n, histogram=[histogram[i] for i in range(9)],
                appointed=n-histogram[0], target=target, earliest=earliest, anyPassing=any_passing,
                valid=valid, total=comb(100,10), exactP=float(p), exactS8=float(1-(1-p)**8))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--collect", action="store_true", help="write summaries once after fresh runs")
    args = parser.parse_args()
    folder = args.archive
    transcripts = [load(p) for p in sorted(folder.glob("case-*.json"))]
    snapshot = normalize(example("ethereum"))
    cases = []
    for i, record in enumerate(transcripts):
        pins, receipt, times = record["pins"], record["receipt"], record["times"]
        require(times["stratum"] == OUTCOMES[(i+i//3)%3], "unexpected stratum")
        require(set(allocation(snapshot)) == set(pins["signers"]), "wrong enrollment")
        groups, statement = plan(snapshot, pins, POLICY)
        expected = first_eligible(groups, allocation(snapshot))
        require(expected == receipt["first"] == times["first"] and outcome(expected) == times["stratum"],
                "unexpected election result")
        cases.append(dict(statement=dict(statement, first=expected), proof=receipt["proof"]))
        if not args.collect:
            verify(snapshot, pins, FrozenLog(**record["finalized"]), receipt,
                   pins["config"]["window"][0], folder)
    batch = dict(vk=load(folder / VK), cases=cases)
    check = subprocess.run(["node", Path(__file__).with_name("quiet_bench.cjs")],
                           input=encode(batch), stdout=subprocess.PIPE, check=True)
    observed = json.loads(check.stdout)["warmMs"]
    warm = observed if args.collect else load(folder / "warm.json")
    samples = [dict(t["times"], warmMs=ms) for t,ms in zip(transcripts, warm, strict=True)]
    stats = timings(samples)
    if args.collect:
        for name, value in [("warm", warm), ("summary", stats)]:
            with (folder / (name + ".json")).open("xb") as f:
                f.write(encode(value) + b"\n")
    else:
        require(stats == load(folder / "summary.json"), "summary mismatch")
    print("New median warm verification (ms)", median(observed), flush=True)
    print(json.dumps(stats), flush=True)
    path = folder / "beacons.json"
    seed = secrets.token_hex(32) if args.collect else load(path)["seed"]
    simulation = availability(snapshot, transcripts[0]["pins"], seed)
    if args.collect:
        with path.open("xb") as f:
            f.write(encode(simulation) + b"\n")
    else:
        require(simulation == load(path), "beacon replay mismatch")
    print(json.dumps(simulation))


if __name__ == "__main__":
    main()
