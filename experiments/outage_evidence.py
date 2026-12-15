"""Exhaustively check the two-site, ten-host example in the research note.

Run with Python 3.10+. This checks a finite graph model, without cryptography.
"""

from collections import Counter
from itertools import combinations, product
from math import comb


HOSTS = tuple(range(10))
QUORUM = 7
LEFT = (1 << 5) - 1
ALL = (1 << len(HOSTS)) - 1
RIGHT = ALL ^ LEFT
QUORUMS = tuple(combinations(HOSTS, QUORUM))
HOSTING = ("A", "B", "C", "D", "A", "B", "C", "D", "A", "B")


def cross_carrier_outage(bypass):
    """Primary cross-site paths fail. A backup needs bypass at both ends."""
    neighbors = []
    for host in HOSTS:
        bit = 1 << host
        site, remote = (LEFT, RIGHT) if bit & LEFT else (RIGHT, LEFT)
        reachable = site & ~bit
        if bypass & bit:
            reachable |= remote & bypass
        neighbors.append(reachable)
    return neighbors


def has_four_disjoint_accesses(bypass):
    # Access to a host's cross-site gateway depends on its home provider.
    # Without a bypass, X is also a single point of failure for that access.
    risks = []
    for host, home in enumerate(HOSTING):
        providers = {home}
        if not bypass & (1 << host):
            providers.add("X")
        risks.append(providers)
    for group in combinations(HOSTS, 4):
        if all(risks[i].isdisjoint(risks[j]) for i, j in combinations(group, 2)):
            return True
    return False


def has_direct_quorum(neighbors):
    for members in QUORUMS:
        chosen = sum(1 << host for host in members)
        if all(chosen & ~(neighbors[host] | (1 << host)) == 0 for host in members):
            return True
    return False


def has_relay_quorum(neighbors):
    # Each available directed leg in this particular fixture has a reverse leg.
    remaining = ALL
    while remaining:
        start = remaining & -remaining
        seen = start
        frontier = start
        while frontier:
            bit = frontier & -frontier
            frontier ^= bit
            added = neighbors[bit.bit_length() - 1] & ~seen
            seen |= added
            frontier |= added
        if seen.bit_count() >= QUORUM:
            return True
        remaining &= ~seen
    return False


def verdict(worst, best):
    if worst:
        return "yes"
    if not best:
        return "no"
    return "open"


def main():
    # A single hosting failure leaves the full primary mesh among survivors.
    # This outcome is independent of the hidden carrier mapping.
    for provider in set(HOSTING):
        survivors = sum(1 << i for i, home in enumerate(HOSTING) if home != provider)
        graph = [survivors & ~(1 << i) if survivors & (1 << i) else 0 for i in HOSTS]
        assert has_direct_quorum(graph) and has_relay_quorum(graph)
    disjoint = []
    direct = []
    relay = []
    for bypass in range(ALL + 1):
        graph = cross_carrier_outage(bypass)
        disjoint.append(has_four_disjoint_accesses(bypass))
        direct.append(has_direct_quorum(graph))
        relay.append(has_relay_quorum(graph))
        homes_with_bypass = {home for i, home in enumerate(HOSTING) if bypass & (1 << i)}
        assert disjoint[-1] == (len(homes_with_bypass) >= 3)
        assert direct[-1] == (bypass.bit_count() >= QUORUM)
        assert relay[-1] == bool((bypass & LEFT) and (bypass & RIGHT))

    # For every partial vector, compare the two-extremes rule to the result
    # of quantifying over all of its full completions.
    policies = {"four": disjoint, "direct": direct, "relay": relay}
    by_known = {k: Counter() for k in range(len(HOSTS) + 1)}
    completion_count = 0
    for evidence in product((0, 1, None), repeat=len(HOSTS)):
        lower = sum(1 << i for i, value in enumerate(evidence) if value == 1)
        unknown = sum(1 << i for i, value in enumerate(evidence) if value is None)
        upper = lower | unknown
        possible = {name: set() for name in policies}
        submask = unknown
        while True:
            full = lower | submask
            for name, values in policies.items():
                possible[name].add(values[full])
            completion_count += 1
            if submask == 0:
                break
            submask = (submask - 1) & unknown
        counts = by_known[len(HOSTS) - unknown.bit_count()]
        for name, policy in policies.items():
            result = verdict(policy[lower], policy[upper])
            expected = {True} if result == "yes" else {False} if result == "no" else {False, True}
            assert possible[name] == expected
            counts[name, result] += 1

    print(f"Complete worlds: {ALL+1}, four disjoint: {sum(disjoint)}, direct passes: {sum(direct)}, relay passes: {sum(relay)}")
    print(f"Partial vectors: {3**len(HOSTS)}, checked vector/completion pairs: {completion_count}")
    print("known  vectors    four yes/no/open    direct yes/no/open    relay yes/no/open")
    for known, counts in by_known.items():
        vectors = comb(len(HOSTS), known) * 2**known
        values = [[counts[name, result] for result in ("yes", "no", "open")] for name in policies]
        assert all(sum(row) == vectors for row in values)
        print(f"{known:5}  {vectors:7}    " + "    ".join("/".join(map(str, row)) for row in values))
    assert completion_count == 4**len(HOSTS)


if __name__ == "__main__":
    main()
