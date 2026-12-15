"""Offline sensitivity study over AS sequences from the RIPE NCC RIS collectors.

The private input directory must contain the local RIPEstat BGP State responses.
Only aggregate results and a digest of the observations enter the artifact.
See committee/recorded/ris/README.md for provenance and scope.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import groupby
import json
from math import log, log2, sqrt
from pathlib import Path
import random
from statistics import median, quantiles

from .menu_study import separated
from .selection import require

OUTPUT = Path(__file__).parent / "recorded" / "ris" / "results.json"


def observations(source, *, with_clusters=False):
    """Keep ordered endpoint pairs with alternative paths to the same prefix."""
    source = Path(source)
    raw = sorted(source.glob("ris-*.json"))
    require(raw, "no local BGP State response files named ris-*.json")
    hashes = {}
    if (source / "manifest.json").is_file():
        manifest = json.loads((source / "manifest.json").read_bytes())
        hashes = {x["file"]: x["sha256"] for x in manifest["inputs"]
                  if x["file"].startswith("ris-")}
        require(hashes.keys() == {f.name for f in raw}, "manifest input list mismatch")
    # Validate selection when the historical Atlas response is available.
    # No probe identifiers or prefix strings enter the published summary.
    atlas = source / "atlas-first-page.json"
    if atlas.is_file():
        entries = json.loads(atlas.read_bytes())["results"]
        candidates = [p for p in entries if p.get("prefix_v4") and p.get("asn_v4")
                      and (p.get("geometry") or {}).get("coordinates")]
        random.Random(6705).shuffle(candidates)
        selected = {p["prefix_v4"] for p in candidates[:50]}
    timestamps, resources = set(), set()
    grouped = defaultdict(set)
    rows = kept = 0
    for f in raw:
        payload = f.read_bytes()
        if hashes:
            require(sha256(payload).hexdigest() == hashes[f.name], "input digest mismatch")
        data = json.loads(payload)["data"]
        timestamps.add(data["timestamp"])
        resource = data["resource"]
        resources.add(resource)
        for observation in data["bgp_state"]:
            rows += 1
            if observation["target_prefix"] != resource:
                continue
            sequence = tuple(a for a, _ in groupby(observation["path"]))
            if (len(sequence) < 2 or not all(type(a) is int and a > 0 for a in sequence)
                    or len(sequence) != len(set(sequence))):
                continue
            kept += 1
            grouped[(sequence[0], sequence[-1], resource)].add(sequence)
    if atlas.is_file():
        require(resources == selected, "unexpected Atlas prefix selection")
    require(len(timestamps) == 1, "responses from different times")
    # Keep one qualifying prefix per endpoint pair. Sorting by digest makes
    # the tiebreak independent of the number and length of its alternatives.
    by_pair, selected_prefix = {}, {}
    for (a, b, prefix), paths in sorted(grouped.items(),
                                        key=lambda x: sha256(x[0][2].encode()).digest()):
        if len(paths) >= 2:
            selected_prefix.setdefault((a, b), prefix)
            by_pair.setdefault((a, b), sorted(paths, key=lambda p: (len(p), p)))
    menus = [by_pair[pair] for pair in sorted(by_pair)]
    require(len(menus) >= 10, "fewer than ten eligible AS endpoint pairs")
    universe = {v for menu in menus for path in menu for v in path}
    meta = dict(snapshotUTC=timestamps.pop(), resources=len(resources), responses=len(raw),
                records=rows, retainedRecords=kept, distinctPairs=len({t[:2] for t in grouped}),
                eligiblePairs=len(menus), distinctASes=len(universe),
                distinctPaths=sum(map(len, menus)),
                menuSizeHistogram={str(k): v for k, v in Counter(map(len, menus)).items()},
                orderedMenusSHA256=sha256(json.dumps(menus, separators=(",", ":")).encode()).hexdigest())
    if with_clusters:
        return meta, menus, [selected_prefix[pair] for pair in sorted(by_pair)]
    return meta, menus


def wilson(passes, trials):
    """Two-sided 95% Wilson score interval for independent committee draws."""
    z = 1.959963984540054
    p = passes / trials
    scale = 1 + z*z/trials
    mid = (p + z*z/(2*trials)) / scale
    radius = z * sqrt((p*(1-p) + z*z/(4*trials)) / trials) / scale
    return [max(0., mid-radius), min(1., mid+radius)]


def projections(menus):
    labels = sorted({v for menu in menus for path in menu for v in path})
    bits = {v: 1 << i for i, v in enumerate(labels)}
    out = {}
    for mode, aggregate in (("union", set.union), ("intersection", set.intersection)):
        for size in (1, 2, None):
            sets = [aggregate(*(set(route) for route in menu[:size])) for menu in menus]
            out[mode, size] = [sum(bits[v] for v in row) for row in sets]
    return bits, out


def overloaded(masks):
    """Parallel saturating counters for AS labels present at least four times."""
    one = two = three = four = 0
    for m in masks:
        four |= three & m
        three |= two & m
        two |= one & m
        one |= m
    return four


def leave_one_out(prefixes, draws, passed):
    """Reuse only trials containing no members in the omitted cluster."""
    invited, accepted = Counter(), Counter()
    for draw, ok in zip(draws, passed, strict=True):
        present = {prefixes[i] for i in draw}
        invited.update(present)
        if ok:
            accepted.update(present)
    total = sum(passed)
    rates = [(total-accepted[p]) / (len(draws)-invited[p]) for p in set(prefixes)
             if len(draws) > invited[p]]
    return dict(clusters=len(set(prefixes)), estimable=len(rates),
                minTrials=len(draws)-max(invited.values()),
                minPass=min(rates, default=None), maxPass=max(rates, default=None))


def prevalence(menus, bits, masks):
    """Rank labels that occur exclusively in transit, using full union sets."""
    endpoints = {a for m in menus for a in (m[0][0], m[0][-1])}
    counts = {a: sum(bool(b & m) for m in masks) for a, b in bits.items() if a not in endpoints}
    return sorted(counts, key=lambda a: (-counts[a], a))[:2]


def equal_length(menus, trials, seed):
    """Hold AS count fixed within a pair while admitting a second alternative."""
    same = [m for m in menus if len(m[0]) == len(m[1])]
    result = dict(eligiblePairs=len(same))
    if len(same) >= 10:
        _, masks = projections(same)
        rng = random.Random(seed)
        draws = [rng.sample(range(len(same)), 10) for _ in range(trials)]
        for size, name in ((1, "shortest"), (2, "unionTwo")):
            passed = 0
            for draw in draws:
                group = [masks["union", size][i] for i in draw]
                passed += not overloaded(group) and separated(group)
            result[name] = passed
    return result


def auc(scores, target):
    """Mann-Whitney statistic with half credit for each tied positive/negative."""
    neg = Counter(s for s, label in zip(scores, target, strict=True) if not label)
    below = count = 0
    ranks = {}
    for score in sorted(set(scores)):
        ranks[score] = 2*below + neg[score]
        below += neg[score]
    for score, label in zip(scores, target, strict=True):
        if label:
            count += ranks[score]
    return count/(2*below*sum(target))


def likelihood_model(target, draws, passed):
    """Smoothed success probability given one seat's binary exposure class."""
    positive = [sum(target[i] for i in d) for d in draws]
    hits = sum(n for n, ok in zip(positive, passed, strict=True) if ok)
    prob1 = (hits+1)/(sum(positive)+2)
    prob0 = (10*sum(passed)-hits+1)/(10*len(draws)-sum(positive)+2)
    return prob1, prob0


def stopping_bits(p, budget):
    """Entropy of first success or exhaustion for iid Bernoulli opportunities."""
    if p == 0 or p == 1:
        return 0.
    h = -p*log2(p) - (1-p)*log2(1-p)
    return h * (1-(1-p)**budget)/p


def replay(target, projections, training, asn, seed, rounds=1000, blocks=10):
    """Paired first-success tapes under each projection and trial budget."""
    budgets = (1, 8, 32)
    policies = (("union", 1), ("union", 2), ("union", None), ("intersection", None))
    n = len(target)
    samples = defaultdict(list)
    for block in range(blocks):
        rng = random.Random(seed+block)
        control = Counter()
        wins = {(p, b): Counter() for p in policies for b in budgets}
        losses = {(p, b): Counter() for p in policies for b in budgets}
        for _ in range(rounds):
            tape = [rng.sample(range(n), 10) for _ in range(max(budgets))]
            control.update(tape[0])
            for p in policies:
                masks = projections[p]
                for t, draw in enumerate(tape, 1):
                    group = [masks[i] for i in draw]
                    ok = not overloaded(group) and separated(group)
                    for b in budgets:
                        if t <= b:
                            (wins if ok else losses)[p, b].update(draw)
                    if ok:
                        break
        baseline = auc([-control[i] for i in range(n)], target)
        for (p, b), yes in wins.items():
            no = losses[p, b]
            pos, neg, _ = training[p]
            hit, miss = log(pos/neg), log((1-pos)/(1-neg))
            scores = [yes[i]*hit + no[i]*miss for i in range(n)]
            # Under union the target is negatively associated with acceptance.
            # Score a never-observed key by the public global acceptance rate.
            ratio = [-yes[i]/(yes[i]+no[i]) if yes[i]+no[i] else -training[p][2]
                     for i in range(n)]
            samples[p, b].append(dict(passRate=sum(yes.values())/(10*rounds),
                                      rejects=sum(no.values())/(10*rounds),
                                      baseline=baseline,
                                      frequency=auc([-yes[i] for i in range(n)], target),
                                      ratio=auc(ratio, target),
                                      likelihood=auc(scores, target)))
    rows = []
    for ((mode, size), b), data in samples.items():
        stats = {name: median(r[name] for r in data) for name in data[0]}
        def summary(vals):
            q = quantiles(vals, n=4, method="inclusive") if len(vals) > 1 else vals*3
            return [round(x, 8) for x in q]
        spread = {method: summary([z[method] for z in data])
                  for method in ("frequency", "ratio", "likelihood")}
        gains = {method: summary([z[method] - z["frequency"] for z in data])
                 for method in ("ratio", "likelihood")}
        pos, neg, prob = training[mode, size]
        rows.append(dict(mode=mode, routes=size, budget=b,
                         calibration=dict(positive=pos, negative=neg, joint=prob),
                         stoppingEntropyBits=round(stopping_bits(prob, b), 12),
                         meanPass=round(sum(d["passRate"] for d in data)/blocks, 12),
                         meanRejects=round(sum(d["rejects"] for d in data)/blocks, 12),
                         median=stats, quartiles=spread, pairedGainQuartiles=gains))
    return dict(targetASN=asn, positives=sum(target), firstSeed=seed,
                rounds=rounds, blocks=blocks, rows=rows)


def evaluate(menus, trials=10000, seed=20261215, prefixes=None):
    """Paired, uniformly sampled ten-service committees with unit weights."""
    bits, masks = projections(menus)
    rng = random.Random(seed)
    draws = [rng.sample(range(len(menus)), 10) for _ in range(trials)]
    rows, history, failures = [], {}, {}
    for (mode, size), values in masks.items():
        verdicts = []
        for draw in draws:
            group = [values[i] for i in draw]
            verdicts.append((separated(group), overloaded(group)))
        disjoint = [k for k, _ in verdicts]
        cap = [not f for _, f in verdicts]
        passed = [k and not f for k, f in verdicts]
        if size != 1:
            low, high = (verdicts, previous) if mode == "union" else (previous, verdicts)
            require(all(x <= y and (a | b) == a for (x, a), (y, b) in zip(low, high)),
                    "inconsistent menu monotonicity")
        previous = verdicts
        history[mode, size] = passed
        failures[mode, size] = [f for _, f in verdicts]
        ci = wilson(sum(passed), trials)
        row = dict(mode=mode, routes=size, cap=sum(cap), disjoint=sum(disjoint),
                   both=sum(passed), meanSize=sum(v.bit_count() for v in values)/len(values),
                   capWilson95=wilson(sum(cap), trials),
                   wilson95=ci, byEight=1-(1-sum(passed)/trials)**8,
                   byEight95=[1-(1-p)**8 for p in ci])
        if prefixes is not None:
            row["leaveOnePrefixOut"] = leave_one_out(prefixes, draws, passed)
        rows.append(row)
    result = dict(trials=trials, seed=seed, n=10, limit=3, groupSize=4, rows=rows,
                  equalLength=equal_length(menus, trials, seed))
    full = masks["union", None]
    top = prevalence(menus, bits, full)
    if top:
        over = failures["union", None]
        primary = history["union", 1]
        both = history["union", None]
        newly = [f for f, ok, ok2 in zip(over, primary, both) if ok and not ok2]
        pair = sum(bits[a] for a in top)

        def affected(values, mask):
            return sum(bool(f & mask) for f in values)

        result["concentration"] = dict(
            labels=[dict(asn=a, menus=affected(full, bits[a]), capFailures=affected(over, bits[a]),
                         newlyFailed=affected(newly, bits[a])) for a in top],
            capFailures=sum(map(bool, over)), capFailuresWithTop=affected(over, pair),
            newlyFailed=len(newly), newlyFailedWithTop=affected(newly, pair))
        target = [bool(m & bits[top[0]]) for m in full]
        if not all(target):
            training = {key: (*likelihood_model(target, draws, passed), sum(passed)/trials)
                        for key, passed in history.items()}
            result["replay"] = replay(target, masks, training, top[0], seed+1)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="directory of RIPEstat responses")
    parser.add_argument("--verify", action="store_true", help="compare with stored study")
    args = parser.parse_args()
    metadata, menus, prefixes = observations(args.source, with_clusters=True)
    result = dict(metadata=metadata, study=evaluate(menus, prefixes=prefixes))
    if args.verify:
        require(json.loads(OUTPUT.read_bytes()) == result, "study differs from recorded results")
    print(json.dumps(result, indent=2))
