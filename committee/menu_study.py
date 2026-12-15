"""Reproduce the two topology experiments, exact counting and key-frequency study."""
import argparse
from collections import Counter
from itertools import combinations
import json
from math import comb, prod
from pathlib import Path
import random
from statistics import median

from .chains import normalize, example
from .demo import catalog, enrollment, beacon, NATIVE, load
from .selection import (freeze, digest, draw, passes, BENCHMARK, ExposurePolicy,
                        bounded_exposure, require)

HERE = Path(__file__).parent / "recorded"
NAMES = load(NATIVE / "selections.json")["baseline"]
ROUTES = catalog()
SIZES = (25, 50, 100, 250, 500, 1000)
CHAINS = ("ethereum", "solana", "sui")
THREE = ExposurePolicy("members", 3)


def allocations(n, remaining):
    if n == 0:
        if remaining == 0:
            yield ()
        return
    for i in range(max(0, remaining-4*(n-1)), min(remaining, 4)+1):
        for tail in allocations(n-1, remaining-i):
            yield (i,)+tail


def exact():
    """Distinct keys with a common route are exchangeable under unit weights."""
    rows = {x["id"]: {a.split("-", 1)[1] for a in x["ases"]} for x in ROUTES["paths"]}
    paths = [rows[name] for name in NAMES]
    quartets = [t for t in combinations(range(10), 4)
                if all(paths[i].isdisjoint(paths[j]) for i, j in combinations(t, 2))]
    require(quartets == [(0, 1, 2, 3)], "different route fixture")
    roles = [[i for i in range(10) if a in paths[i]] for a in set.union(*paths)]
    counts = Counter()
    for v in allocations(10, 10):
        cap = max(sum(v[i] for i in a) for a in roles)
        if cap > 4:
            continue
        for m in (10, 22):
            wt = prod(comb(g, x) for g, x in zip([m]*4+[(100-4*m)//6]*6, v, strict=True))
            for limit in range(max(3, cap), 5):
                counts[m, limit, "cap"] += wt
                if all(v[:4]):
                    counts[m, limit, "both"] += wt
    result = []
    for (m, limit, mode), c in sorted(counts.items()):
        p = c/comb(100, 10)
        result.append(dict(keysPerDistinguishedPath=m, limit=limit, policy=mode, count=c,
                           probability=p, byEight=1-(1-p)**8))
    return result


def auc(scores, pool):
    """Labels only enter evaluation. Ties in the public score get half credit."""
    pos = [scores[c.key] for c in pool if c.path_id in NAMES[:4]]
    neg = [scores[c.key] for c in pool if c.path_id not in NAMES[:4]]
    return sum((p > n)+.5*(p == n) for p in pos for n in neg)/(len(pos)*len(neg))


def replay(chain, balanced, policy):
    snapshot = normalize(example(chain))
    batch, issuer, salts, window = enrollment(snapshot, ROUTES, balanced=balanced)
    frozen, pool = freeze(snapshot, batch, issuer, ROUTES, salts, window, policy=policy)
    repeat = balanced and policy == BENCHMARK
    blocks = []
    for block in range(10 if repeat else 1):
        scores, control = Counter(), Counter()
        successes = first = disjoint = cap = 0
        trajectory = []
        for r in range(1000):
            seed = digest("draw", [frozen, beacon(r+1000*block)])
            for trial in range(8):
                group = draw(pool, digest("uniform", [seed, trial]))
                present = {x.path_id for x in group}
                separated = all(path in present for path in NAMES[:4])
                if trial == 0:
                    disjoint += separated
                    cap += bounded_exposure(group, policy)
                    control.update(c.key for c in group)
                if separated and bounded_exposure(group, policy):
                    if block == 0:
                        require(passes(group, policy), "replay disagrees with selection")
                    first += (trial == 0)
                    successes += 1
                    scores.update(c.key for c in group)
                    break
            if repeat and (r+1) in SIZES:
                trajectory.append({"rounds": r+1, "certificates": successes,
                                   "auc": auc(scores, pool), "firstDrawAuc": auc(control, pool)})
        blocks.append(dict(firstDisjoint=disjoint, firstCap=cap, firstBoth=first,
                           byEight=successes, trajectory=trajectory))
    return blocks


def reference_paths():
    """Simple up*/(core* or peer)/down* paths, excluding interface duplicates."""
    edges = load(HERE / "scion-default.json")["links"]
    vertices = sorted({v for links in edges.values() for pair in links for v in pair})
    require(len(vertices) == 16, "wrong topology")
    graph = {v: [] for v in vertices}
    for kind, links in edges.items():
        for a, b in links:
            graph[a].append((b, kind))
            graph[b].append((a, "UP" if kind == "CHILD" else kind))
    pairs = {}
    def visit(path, stage):
        if len(path) > 1:
            pairs.setdefault((path[0], path[-1]), []).append(path)
        for v, kind in graph[path[-1]]:
            if v in path:
                continue
            if kind == "CHILD":
                visit(path+(v,), "DOWN")
            elif kind == "PEER" and stage == "UP":
                visit(path+(v,), "DOWN")
            elif (kind == "UP" and stage == "UP") or (kind == "CORE" and stage != "DOWN"):
                visit(path+(v,), kind)
    for v in vertices:
        visit((v,), "UP")
    require(len(pairs) == 240, "disconnected reference graph")
    return [sorted(paths, key=lambda p: (len(p), p)) for _, paths in sorted(pairs.items())]


def separated(sets):
    def search(taken, start, left):
        if not left:
            return True
        return any(not (taken & sets[i]) and search(taken | sets[i], i+1, left-1)
                   for i in range(start, 11-left))
    return search(0, 0, 4)


def reference(trials=10000):
    paths = reference_paths()
    randomizer = random.Random(20261215)
    trials_ids = [randomizer.sample(range(len(paths)), 10) for _ in range(trials)]
    labels = sorted({v for menu in paths for path in menu for v in path})
    result = dict(orderedPairs=len(paths), menus=Counter(map(len, paths)), trials=trials, rows=[])
    for size in (1, 2, 4, None):
        for mode, aggregate in (("union", set.union), ("intersection", set.intersection)):
            sets = [aggregate(*(set(route) for route in p[:size])) for p in paths]
            masks = [sum(1 << labels.index(v) for v in row) for row in sets]
            disjoint = cap = both = 0
            for ids in trials_ids:
                separated_group = separated([masks[i] for i in ids])
                bounded = max(Counter(v for i in ids for v in sets[i]).values()) <= 3
                disjoint += separated_group
                cap += bounded
                both += separated_group and bounded
            result["rows"].append(dict(routes=size, mode=mode, meanSize=sum(map(len, sets))/len(paths),
                                       disjoint=disjoint, cap=cap, both=both))
    return result


def study():
    fixtures = {c: {profile: {label: replay(c, balanced, policy)
                             for label, policy in [("vote40", BENCHMARK), ("count3", THREE)]}
                    for profile, balanced in [("balanced", True), ("concentrated", False)]}
                for c in CHAINS}
    return dict(exact=exact(), reference=reference(), fixtures=fixtures)


def summarize(data):
    for c, profiles in data["fixtures"].items():
        blocks = profiles["balanced"]["vote40"]
        for field in ("auc", "firstDrawAuc"):
            print(c, field, [round(median(row["trajectory"][i][field] for row in blocks), 4)
                             for i in range(len(SIZES))])
    print(data["reference"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    file = HERE / "menu-study.json"
    data = study()
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if args.verify:
        require(file.read_text() == payload, "menu study changed")
    else:
        file.write_text(payload)
    summarize(data)
