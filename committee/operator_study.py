"""Independent integer counts for selection bias, blocking, budgets and paired AS controls.

Run python3 -m committee.operator_study --verify from the repository root.
Only the standard library, the native path fixture and recorded circuit counts
are required. The four-route populations and the gateway controls are synthetic.
All draws are independent, with ten distinct unit-weight keys per draw.
"""
import argparse
from collections import Counter
from itertools import combinations, combinations_with_replacement
import json
from math import comb, prod
from pathlib import Path

RECORDED = Path(__file__).parent / "recorded"
FIXTURE = RECORDED.parent.parent / "native" / "fixture-ten"
TOTAL = comb(100, 10)
BLOCK = 4  # Seven votes suffice, so four withheld votes can block.


def appointment(count, budget):
    return (TOTAL**budget - (TOTAL - count)**budget) / TOTAL**budget


def minimum_budget(count):
    """First B with failure probability at most 1/20, using integer comparisons."""
    if not count:
        return None
    b = 1
    while 20 * (TOTAL - count)**b > TOTAL**b:
        b += 1
    assert 20 * (TOTAL - count)**(b - 1) > TOTAL**(b - 1)
    return b


def seat_histogram(sizes, ownership):
    """Convolve the seat counts of four mutually AS-disjoint route types."""
    assert len(sizes) == len(ownership) == 4 and sum(sizes) == 100
    counts = Counter({(0, 0): 1})
    for size, owned in zip(sizes, ownership, strict=True):
        updated = Counter()
        for (total, operator), ways in counts.items():
            # One to three keys per type guarantees a quartet and enforces the cap.
            for x in range(1, 4):
                for y in range(x + 1):
                    updated[total + x, operator + y] += (
                        ways * comb(owned, y) * comb(size - owned, x - y))
        counts = updated
    return [counts[10, j] for j in range(11)]


def discretion():
    sizes = [25] * 4
    hist = seat_histogram(sizes, [1, 0, 0, 0])
    feasible, favored = sum(hist), hist[1]
    # The only occupancy patterns are permutations of (3,3,3,1) and (3,3,2,2).
    assert feasible == 4 * comb(25, 3)**3 * 25 + 6 * comb(25, 3)**2 * comb(25, 2)**2
    assert feasible == 10 * favored
    rows = []
    for b in (1, 4, 8, 16):
        # Count all length-b public sequences that include at least one success.
        appointments = TOTAL**b - (TOTAL - feasible)**b
        preferred = TOTAL**b - (TOTAL - favored)**b
        first = sum((TOTAL - feasible)**i * favored * TOTAL**(b - 1 - i) for i in range(b))
        assert first * feasible == appointments * favored
        rows.append(dict(budget=b, appointment=appointments / TOTAL**b,
                         firstConditional=first / appointments,
                         choiceConditional=preferred / appointments))
    assert [(round(100 * r["appointment"], 2), round(100 * r["choiceConditional"], 2))
            for r in rows] == [(23.53, 10.00), (65.81, 13.81), (88.31, 19.64), (98.63, 32.12)]
    return dict(sizes=sizes, feasible=feasible, favoredAndFeasible=favored,
                single=feasible / TOTAL, budget95=minimum_budget(feasible), rows=rows)


def risk_row(ownership, histogram):
    feasible = sum(histogram)
    return dict(ownership=ownership, countsBySeats=histogram,
                mean=sum(j * n for j, n in enumerate(histogram)) / feasible,
                blockConditional=sum(histogram[BLOCK:]) / feasible)


def blocking():
    sizes = [40, 40, 10, 10]
    unfiltered = [comb(20, j) * comb(80, 10 - j) for j in range(11)]
    assert sum(unfiltered) == TOTAL
    baseline = risk_row(None, unfiltered)
    rows = [risk_row(owned, seat_histogram(sizes, owned)) for owned in
            ([10, 10, 0, 0], [8, 8, 2, 2], [5, 5, 5, 5], [0, 0, 10, 10])]
    feasible = sum(rows[0]["countsBySeats"])
    assert all(sum(r["ownership"]) == 20 and sum(r["countsBySeats"]) == feasible for r in rows)
    assert not any(rows[-1]["countsBySeats"][:BLOCK])
    assert [(round(r["mean"], 3), round(100 * r["blockConditional"], 2))
            for r in [baseline] + rows] == [(2, 10.96), (1.416, 2.66), (2, 10.91),
                                              (2.875, 29.52), (4.334, 100)]
    # A specific seven-vote subgroup can omit the fourth route entirely.
    committee, voters = (3, 3, 3, 1), (3, 3, 1, 0)
    assert sum(voters) == 7 and all(x <= y for x, y in zip(voters, committee))
    assert sum(committee) == 10 and max(committee) <= 3 and all(committee) and not all(voters)
    return dict(sizes=sizes, feasible=feasible, single=feasible / TOTAL,
                byEight=appointment(feasible, 8), budget95=minimum_budget(feasible),
                unfiltered=baseline, rows=rows, signerExample=dict(committee=committee, voters=voters))


def quartets(routes):
    return [g for g in combinations(range(len(routes)), 4)
            if all(routes[i].isdisjoint(routes[j]) for i, j in combinations(g, 2))]


def laboratory_budgets():
    """Enumerate all multisets of ten route types, independently of the sampler."""
    catalog = json.loads((FIXTURE / "verified.json").read_text())["paths"]
    names = json.loads((FIXTURE / "selections.json").read_text())["baseline"]
    paths = {r["id"]: {a.split("-", 1)[1] for a in r["ases"]} for r in catalog}
    routes = [paths[name] for name in names]
    assert quartets(routes) == [(0, 1, 2, 3)]
    sizes = {"balanced": [10] * 10, "concentrated": [22] * 4 + [2] * 6}
    counts = Counter()
    for chosen in combinations_with_replacement(range(10), 10):
        if not {0, 1, 2, 3}.issubset(chosen):
            continue
        if max(Counter(label for i in chosen for label in routes[i]).values()) > 3:
            continue
        allocation = Counter(chosen)
        for profile, m in sizes.items():
            counts[profile] += prod(comb(m[j], x) for j, x in allocation.items())
    compiled = json.loads((RECORDED / "first/constraints.json").read_text())
    known = [r for r in compiled if (r["seats"], r["labels"]) == (10, 16)]
    assert len(known) >= 5 and all(r["constraints"] == 5774 * r["draws"] - 1 and
                                   r["inputs"] == 30 * r["draws"] + 2 for r in known)
    results = {}
    for profile, count in counts.items():
        b = minimum_budget(count)
        results[profile] = dict(sizes=sizes[profile], feasible=count, single=count / TOTAL,
                                byEight=appointment(count, 8), budget95=b,
                                byPrevious=appointment(count, b - 1), byBudget=appointment(count, b),
                                projectedConstraints=5774 * b - 1, projectedInputs=30 * b + 2)
    assert results["balanced"]["budget95"] == 350 and results["concentrated"]["budget95"] == 28
    return results


def gateway_case(destinations, sharing=1, clusters=False):
    """Ten fixed keys, distinct sources, three transit stages, one primary and one backup."""
    primary = [[f"p{i}.{j}" for j in range(3)] for i in range(10)]
    for i in range(sharing):
        primary[i][0] = "shared"
    if clusters:
        # Three perfect matchings cover all six conflicts on the first four routes.
        for stage, pairs in enumerate((((0, 1), (2, 3)), ((0, 2), (1, 3)), ((0, 3), (1, 2)))):
            for pair in pairs:
                for i in pair:
                    primary[i][stage] = f"pair{pair}"
        for i in range(4, 10):
            primary[i][0] = "middle" if i < 7 else "last"
    unions, intersections = [], []
    for i, dst in enumerate(destinations):
        endpoints = {f"s{i}", f"d{dst}"}
        first = endpoints.union(primary[i])
        second = endpoints.union(f"b{i}.{j}" for j in range(3))
        unions.append(first | second)
        intersections.append(first & second)

    def evaluate(routes):
        peak = max(Counter(label for path in routes for label in path).values())
        groups = len(quartets(routes))
        return dict(peak=peak, quartets=groups, joint=peak <= 3 and groups > 0)

    return dict(gateways=len(set(destinations)), union=evaluate(unions),
                intersection=evaluate(intersections))


def gateway_sweep():
    balanced = [gateway_case([i % g for i in range(10)]) for g in range(1, 11)]
    for row in balanced:
        assert row["union"] == row["intersection"]
        assert row["union"]["joint"] == (row["gateways"] >= 4)
    unbalanced = gateway_case([0] * 7 + [1, 2, 3])
    assert unbalanced["union"]["peak"] == 7 and not unbalanced["union"]["joint"]
    transit = []
    for t in range(1, 11):
        row = gateway_case(range(10), t)
        assert row["union"]["joint"] == (t <= 3) and row["intersection"]["joint"]
        assert row["union"]["quartets"] == comb(10 - t, 4) + t * comb(10 - t, 3)
        transit.append(dict(sharedPrimaryMembers=t, **row))
    clusters = gateway_case(range(10), clusters=True)
    assert clusters["union"] == dict(peak=3, quartets=0, joint=False)
    assert clusters["intersection"] == dict(peak=1, quartets=210, joint=True)
    return dict(balancedDestinations=balanced, skewedDestinations=unbalanced,
                primaryTransitOverlap=transit, primaryConflictCliques433=clusters)


def study():
    return dict(allCommittees=TOTAL, discretion=discretion(), blocking=blocking(),
                laboratoryBudgets=laboratory_budgets(), gatewayControls=gateway_sweep())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    file = RECORDED / "operator-study.json"
    result = study()
    payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.verify:
        if file.read_text() != payload:
            raise SystemExit("operator study changed")
    else:
        file.write_text(payload)
    print("All checks passed.")
