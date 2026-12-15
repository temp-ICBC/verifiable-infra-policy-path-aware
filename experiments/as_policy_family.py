"""Exhaustive policy checks on signed route choices, independent of the ZK circuit.

Run from the repository root with python3 -B -m experiments.as_policy_family.
"""

from collections import Counter

from committee.demo import catalog
from committee.failover import as_sets, quartets, route_pair, subsets
from committee.selection import require


def users(paths, labels):
    """Keep the one-based service numbers from the paper, including both endpoints."""
    groups = {label: set() for label in labels}
    for service, path in enumerate(paths, 1):
        for label in path:
            groups[label].add(service)
    return groups


def rules(groups, excluded):
    peak = max(map(len, groups.values()))
    return {
        "Exclude the shared backup AS": not groups[excluded],
        "Separate services 1 and 2": all(not {1, 2} <= group for group in groups.values()),
        "At most three members per AS": peak <= 3,
        "At most four members per AS": peak <= 4,
    }


def main():
    sources = route_pair(catalog())
    labels = sources[0]["providers"]
    masks = range(1 << 10)
    paths = [as_sets(sources, state) for state in masks]
    excluded, = set.intersection(*paths[-1]) - set.union(*paths[0])
    groups = [users(rows, labels) for rows in paths]
    outcomes = [rules(g, excluded) for g in groups]
    witnesses = [quartets(rows) for rows in paths]
    counts = Counter()
    pairs = 0
    for allowed in masks:
        states = list(subsets(allowed))
        pairs += len(states)
        unions = as_sets(sources, allowed, union=True)
        maxima = users(unions, labels)
        # Each AS must attain its own maximum, possibly in a different state.
        for label, maximum in maxima.items():
            observed = [groups[s][label] for s in states]
            require(maximum in observed and all(g <= maximum for g in observed),
                    f"unattained or incorrect maximum for {label}, permissions {allowed}")

        direct = {rule: all(outcomes[s][rule] for s in states) for rule in outcomes[0]}
        require(direct == rules(maxima, excluded), f"policy mismatch for {allowed}")
        # Intersect witnesses before asking whether a fixed quartet exists.
        fixed = set.intersection(*(witnesses[s] for s in states))
        require(fixed == quartets(unions), f"quartet mismatch for {allowed}")
        counts.update(direct)
        counts["Fixed disjoint quartet"] += bool(fixed)
        for limit in ("three", "four"):
            rule = f"At most {limit} members per AS"
            counts[rule + " and fixed quartet"] += direct[rule] and bool(fixed)

    require(pairs == 3**10 and len(labels) == 13, "incomplete enumeration")
    expected = {"Exclude the shared backup AS": 1, "Separate services 1 and 2": 768,
                "At most three members per AS": 176, "At most four members per AS": 386,
                "Fixed disjoint quartet": 320, "At most three members per AS and fixed quartet": 130,
                "At most four members per AS and fixed quartet": 225}
    require(dict(counts) == expected, "passing sets differ from Table I")
    print(f"Enumeration and unions agree on {pairs:,} permission/state pairs "
          f"across {len(labels)} ASes. Shared backup AS = {excluded}.")
    print("Passing permission sets")
    for rule, count in counts.items():
        print(f"{count:4d}/{len(masks)}  {rule}")


if __name__ == "__main__":
    main()
