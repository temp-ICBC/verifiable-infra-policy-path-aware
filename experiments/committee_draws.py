"""Exact committee lotteries for equal votes and mutually exclusive groups.

Run with python3 -B experiments/committee_draws.py. Each eligible key belongs
to one group, in canonical order within that group. We test two policies
separately. Ten seats must cover at least three or at least four
attachment ASes, with at most four votes per group in either experiment.
All populations are synthetic. Each trial draws without replacement within
the committee. Trials are independent. We count the probability of invoking
fallback, without prescribing what fallback does.

The experiment starts after eligibility is fixed. It assumes ideal uniform
draws and does not implement a beacon, attestation or ZK. Enumerating splits
works for few groups. Overlapping AS paths need a different counting method.
"""

from fractions import Fraction
from itertools import combinations, product
from math import comb, prod


SEATS = 10
CAP = 4
ATTEMPTS = 8


def allocations(pool, minimum):
    """Each allowed seat split represents a block of equally likely committees."""
    counts = [range(min(CAP, len(keys)) + 1) for keys in pool]
    for split in product(*counts):
        if sum(split) == SEATS and sum(k > 0 for k in split) >= minimum:
            yield split, prod(comb(len(keys), k) for keys, k in zip(pool, split))


def subset_at(keys, k, rank):
    """Return one of the C(len(keys), k) subsets in lexicographic order."""
    result = []
    for index, key in enumerate(keys):
        if not k:
            break
        take = comb(len(keys) - index - 1, k - 1)
        if rank < take:
            result.append(key)
            k -= 1
        else:
            rank -= take
    return result


def committee_at(pool, minimum, rank):
    """A uniform rank in [0, valid_count) gives a uniform valid committee."""
    if rank < 0:
        raise ValueError("negative rank")
    for split, size in allocations(pool, minimum):
        if rank >= size:
            rank -= size
            continue
        selected = []
        for keys, k in zip(pool, split):
            rank, local = divmod(rank, comb(len(keys), k))
            selected.extend(subset_at(keys, k, local))
        return tuple(sorted(selected))
    raise ValueError("no valid committee at this rank")


def groups(sizes):
    if any(n <= 0 for n in sizes):
        raise ValueError("list only occupied groups")
    return tuple(tuple((r, i) for i in range(n)) for r, n in enumerate(sizes))


def check_small_pools():
    # Compare every possible rank with direct enumeration, including infeasibility.
    for sizes, minimum in [((5, 5, 4), 3), ((7, 3, 3), 3), ((9, 2, 1), 3),
                           ((4, 4, 2, 1, 1, 1), 4), ((4, 4, 4), 4)]:
        pool = groups(sizes)
        expected = set()
        for group in combinations(sum(pool, ()), SEATS):
            labels = [key[0] for key in group]
            if len(set(labels)) >= minimum and max(map(labels.count, labels)) <= CAP:
                expected.add(group)
        count = sum(size for _, size in allocations(pool, minimum))
        assert count == len(expected)
        assert {committee_at(pool, minimum, i) for i in range(count)} == expected


def percent(p):
    if 0 < p < Fraction(1, 10000):
        return "<0.01%"
    if 0 < 1 - p < Fraction(1, 10000):
        return ">99.99%"
    return f"{float(p):.2%}"


def report(sizes, minimum):
    blocks = list(allocations(groups(sizes), minimum))
    valid = sum(size for _, size in blocks)
    if not valid:
        print(sizes, "no feasible committee")
        return
    p = Fraction(valid, comb(sum(sizes), SEATS))
    success = 1 - (1 - p) ** ATTEMPTS
    # Keys in the same group are symmetric under uniform sampling of valid committees.
    inclusion = [Fraction(sum(split[r] * size for split, size in blocks), n * valid)
                 for r, n in enumerate(sizes)]
    assert sum(q * n for q, n in zip(inclusion, sizes)) == SEATS
    print(sizes, f"valid={valid:,}  first={percent(p)}  "
          f"within_{ATTEMPTS}={percent(success)}  "
          f"fallback={percent(1 - success)}  per_key_given_success=",
          *(percent(q) for q in inclusion))


if __name__ == "__main__":
    check_small_pools()
    print("At least three attachment ASes, at most four seats each")
    for sizes in [(40, 30, 30), (60, 20, 20), (70, 15, 15), (80, 10, 10)]:
        report(sizes, 3)
    print("At least four attachment ASes, at most four seats each")
    for sizes in [(20, 20, 15, 15, 15, 15), (60, 20, 5, 5, 5, 5), (70, 10, 5, 5, 5, 5)]:
        report(sizes, 4)
