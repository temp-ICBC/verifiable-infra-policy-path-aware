"""Offline sampling, public-output inference and negative certificates for the L=3 study."""
import argparse
from bisect import bisect_right
from collections import Counter
from itertools import accumulate, combinations
import json
from math import ceil, comb, exp, log, log1p, log2, prod
import random
from statistics import median

from .menu_study import HERE, NAMES, ROUTES, reference_paths, separated

BUDGETS = (1, 8, 44, 350)
SEED = 20261215
ROUNDS, TRACES = 100, 30


def masks(paths):
    labels = sorted({v for path in paths for v in path})
    bits = {v: 1 << i for i, v in enumerate(labels)}
    return tuple(sum(bits[v] for v in set(path)) for path in paths)


def fixture():
    routes = {r["id"]: {a.split("-", 1)[1] for a in r["ases"]} for r in ROUTES["paths"]}
    return [routes[name] for name in NAMES]


def groups(routes, k):
    return [g for g in combinations(range(len(routes)), k)
            if all(not routes[a] & routes[b] for a, b in combinations(g, 2))]


def unrank_subset(n, k, rank):
    """Lexicographic rank within the k-subsets of range(n)."""
    if not 0 <= rank < comb(n, k):
        raise ValueError("subset rank out of range")
    lowest = 0
    while k:
        for i in range(lowest, n):
            block = comb(n - i - 1, k - 1)
            if rank < block:
                yield i
                lowest, k = i + 1, k - 1
                break
            rank -= block


class AllocationIndex:
    """Feasible seat counts by route, weighted by the number of distinct key sets."""
    def __init__(self, routes, sizes, seats=10, cap=3, group=4):
        if len(routes) != len(sizes) or min(routes) <= 0 or min(sizes) <= 0:
            raise ValueError("expected nonempty masks and positive class sizes")
        self.sizes, self.seats = sizes, seats
        self.groups = groups(routes, group)  # One empty set for the cap-only policy.
        bits = [tuple(j for j in range(mask.bit_length()) if mask >> j & 1) for mask in routes]
        residual = [cap] * max(routes).bit_length()
        self.vectors, self.weights = [], []

        def visit(v, left):
            i = len(v)
            if left == 0:
                v += (0,) * (len(routes) - i)
                if any(all(v[j] for j in g) for g in self.groups):
                    self.vectors.append(v)
                    self.weights.append(prod(comb(m, c) for m, c in zip(sizes, v, strict=True)))
                return
            if left > min(cap * (len(routes) - i), sum(sizes[i:])):
                return
            upper = min(left, sizes[i], *(residual[j] for j in bits[i]))
            for count in range(upper + 1):
                for j in bits[i]:
                    residual[j] -= count
                visit(v + (count,), left - count)
                for j in bits[i]:
                    residual[j] += count

        visit((), seats)
        self.ends = tuple(accumulate(self.weights))
        self.total = sum(self.weights)

    def unrank(self, rank):
        if not 0 <= rank < self.total:
            raise ValueError("committee rank out of range")
        slot = bisect_right(self.ends, rank)
        rank -= self.ends[slot] - self.weights[slot]
        result = []
        start = 0
        for size, count in zip(self.sizes, self.vectors[slot], strict=True):
            rank, within = divmod(rank, comb(size, count))
            result.extend(start + i for i in unrank_subset(size, count, within))
            start += size
        return tuple(result)

    def inclusion(self):
        """Probability a particular key of each class appears given success."""
        return [sum(w * v[j] for w, v in zip(self.weights, self.vectors, strict=True))
                / (self.total * m) for j, m in enumerate(self.sizes)]


def budget_stats(p, budget):
    """Geometric trial index censored at B, with exhaustion as a separate outcome."""
    success = 1 - (1 - p)**budget
    expected = success / p if p else budget
    binary = -sum(x * log2(x) for x in (p, 1 - p) if x)
    return dict(budget=budget, success=success, expectedDecisions=expected,
                expectedFailures=expected - success, indexBits=expected * binary)


def auc(scores, target):
    pos = [s for s, t in zip(scores, target, strict=True) if t]
    neg = [s for s, t in zip(scores, target, strict=True) if not t]
    return sum((x > y) + 0.5 * (x == y) for x in pos for y in neg) / (len(pos) * len(neg))


def log_likelihood(t, n, prob):
    """Log likelihood of t inclusions in a particular sequence of n labeled trials."""
    if prob == 0 or prob == 1:
        return 0 if t == n * prob else -float("inf")
    return t * log(prob) + (n - t) * log1p(-prob)


def log_sum_exp(values):
    high = max(values)
    if high == -float("inf"):
        return high
    return high + log(sum(exp(x - high) for x in values))


def inference(index, distinguished):
    """Paired prefixes on independent uniform draws. No hidden key-to-route map in scores."""
    n = sum(index.sizes)
    p = index.total / comb(n, index.seats)
    win = index.inclusion()
    fail = [(index.seats / n - p * q) / (1 - p) for q in win]
    classes = [j for j, size in enumerate(index.sizes) for _ in range(size)]
    target = [j in distinguished for j in classes]
    # The base exceeds the largest digit, hence codes uniquely represent seat vectors.
    powers = [(index.seats + 1)**j for j in range(len(index.sizes))]
    keys = [powers[j] for j in classes]
    valid = {sum(x * y for x, y in zip(v, powers, strict=True)) for v in index.vectors}
    rng = random.Random(SEED)
    scores = [[] for _ in BUDGETS]
    for _ in range(TRACES):
        # Store only the increments between consecutive budgets.
        winners, failures = [Counter() for _ in BUDGETS], [Counter() for _ in BUDGETS]
        for _ in range(ROUNDS):
            for draw in range(BUDGETS[-1]):
                ids = rng.sample(range(n), index.seats)
                segment = bisect_right(BUDGETS, draw)
                if sum(keys[x] for x in ids) in valid:
                    winners[segment].update(ids)
                    break
                failures[segment].update(ids)
        w, f = Counter(), Counter()
        for i in range(len(BUDGETS)):
            w.update(winners[i])
            f.update(failures[i])
            nw, nf = sum(w.values()) // index.seats, sum(f.values()) // index.seats
            # Marginal posterior odds for each key. The observer knows the class
            # counts and masks, and whether each public committee passed or failed.
            winner_only, posterior = [], []
            for key in range(n):
                accepted, both = [[], []], [[], []]
                for j, size in enumerate(index.sizes):
                    likelihood = log(size) + log_likelihood(w[key], nw, win[j])
                    accepted[j in distinguished].append(likelihood)
                    both[j in distinguished].append(likelihood + log_likelihood(f[key], nf, fail[j]))
                winner_only.append(log_sum_exp(accepted[1]) - log_sum_exp(accepted[0]))
                posterior.append(log_sum_exp(both[1]) - log_sum_exp(both[0]))
            scores[i].append((auc([w[x] for x in range(n)], target), auc(winner_only, target),
                              auc(posterior, target)))
    return [dict(winsAucMedian=median(x for x, _, _ in rows),
                 winsModelAucMedian=median(y for _, y, _ in rows),
                 prefixAucMedian=median(z for _, _, z in rows)) for rows in scores]


def experiment(routes, sizes, group):
    index = AllocationIndex(routes, sizes, group=group)
    p = index.total / comb(sum(sizes), index.seats)
    quartets = groups(routes, 4)
    distinguished = set().union(*quartets)
    rows = [budget_stats(p, b) for b in BUDGETS]
    for row, scores in zip(rows, inference(index, distinguished), strict=True):
        row.update(scores)
    rng = random.Random(SEED)
    return dict(classSizes=sizes, quartets=quartets, cap=3, group=group,
                allocations=len(index.vectors), committees=index.total,
                example=index.unrank(rng.randrange(index.total)), winInclusion=index.inclusion(),
                budget95=ceil(log(.05) / log1p(-p)), budgets=rows)


def three_colourable(routes):
    """Exact search for a sufficient certificate that no 4-clique exists."""
    rows = sorted(routes, key=lambda a: sum(not a & b for b in routes), reverse=True)
    colors = []

    def search(i):
        if i == len(rows):
            return True
        for color in colors:
            if all(rows[i] & member for member in color):
                color.append(rows[i])
                if search(i + 1):
                    return True
                color.pop()
        if len(colors) < 3:
            colors.append([rows[i]])
            if search(i + 1):
                return True
            colors.pop()
        return False

    return search(0)


def coloring_counts(samples):
    trials = negative = colored = missed_after_cap = 0
    for sample in samples:
        trials += 1
        quartet = separated(list(sample) + [sample[-1]] * (10 - len(sample)))
        certificate = three_colourable(sample)
        if certificate and quartet:
            raise AssertionError("incorrect negative certificate")
        negative += not quartet
        colored += certificate
        if not certificate and not quartet:
            missed_after_cap += all(sum((m >> j) & 1 for m in sample) <= 3
                                    for j in range(max(sample).bit_length()))
    return dict(trials=trials, noQuartet=negative, threeColorable=colored,
                uncertifiedAfterCap=missed_after_cap)


def study():
    paths = fixture()
    baseline = masks(paths)
    # Controlled mask perturbation. No assertion that this is a valid SCION route.
    paths[3].remove("ff00:0:240")
    paths[3].add("synthetic")
    variant = masks(paths)
    shortest = masks([menu[0] for menu in reference_paths()])
    rng = random.Random(SEED)
    results = dict(seed=SEED, rounds=ROUNDS, traces=TRACES,
                   coloring=dict(fixture=coloring_counts(
                       v for n in range(1, 11) for v in combinations(baseline, n)),
                       reference=coloring_counts(rng.sample(shortest, 10) for _ in range(10000))))
    for profile, sizes in [("balanced", (10,) * 10), ("concentrated", (22,) * 4 + (2,) * 6)]:
        results[profile] = {label: experiment(baseline, sizes, k)
                            for label, k in [("cap", 0), ("both", 4)]}
    results["threeQuartets"] = experiment(variant, (10,) * 10, 4)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    file = HERE / "selection-study.json"
    data = study()
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if parser.parse_args().verify:
        if file.read_text() != payload:
            raise SystemExit("selection study changed")
    else:
        file.write_text(payload)
    print(data["coloring"])
