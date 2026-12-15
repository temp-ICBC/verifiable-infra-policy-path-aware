"""Recompute selection outcomes, route counts and archived timing medians."""

from itertools import combinations
from math import comb
from statistics import median

from .demo import catalog, load
from .evaluate import evaluate
from .direct_evaluation import TIMES, summary
from .service import ROOT


def main():
    direct = load(ROOT / "committee/recorded/direct/timing.json")
    medians = summary(direct["rows"], direct["repeats"])
    reported = {chain: (row["certified"], *[round(row[t]) for t in TIMES])
                for chain, row in medians.items()}
    if direct["repeats"] != 9 or reported != {"ethereum": (9, 1896, 2202, 1188),
                                              "solana": (8, 2007, 2245, 1213),
                                              "sui": (9, 1884, 2328, 1114)}:
        raise ValueError("direct enrollment results differ from the archived direct enrollment benchmark")
    report = catalog()
    actual = evaluate(report)
    archived = load(ROOT / "committee/recorded/evaluation.json")
    table_draws = {"ethereum": (259, 922, 35, 277), "solana": (266, 903, 38, 298),
                   "sui": (315, 944, 39, 275)}
    modes = ["signed", "authenticated", "unbound"]
    table = {
        "ethereum": (65.8, 5.5, 1331, 836, 2794, 842),
        "solana": (70.1, 5.0, 1302, 755, 2647, 755),
        "sui": (65.6, 5.1, 1277, 725, 2709, 748),
    }
    expected_order = [modes[i:] + modes[:i] for i in range(3)] * 3
    for chain, profile in archived["profiles"].items():
        counts = tuple(profile[which][what] for which in ("baseline", "balanced", "bridge")
                       for what in ("first", "strict"))
        if counts != table_draws[chain] + (0, 0):
            raise ValueError("draw counts differ from the archived selection experiment")
        timing = profile.pop("timing")
        samples = timing["samples"]
        if set(samples) != {"signedStubMs", "signedVerifyMs", "authenticatedIssueMs",
                            "authenticatedVerifyMs", "unboundIssueMs", "unboundVerifyMs",
                            "applicationPrepMs", "serviceIssueMs"}:
            raise ValueError("missing benchmark mode")
        if timing["order"] != expected_order or any(len(row) != len(expected_order)
                                                    for row in samples.values()):
            raise ValueError("mismatched benchmark samples")
        if timing["median"] != {name: median(row) for name, row in samples.items()}:
            raise ValueError("timing medians differ from the samples")
        for total, prep, online in zip(samples["authenticatedIssueMs"], samples["applicationPrepMs"],
                                       samples["serviceIssueMs"], strict=True):
            if min(prep, online) <= 0 or abs(total - prep - online) > 0.00101:
                raise ValueError("application and service timing accounting differs")
        med = timing["median"]
        values = [round(med[k], 1) for k in ("signedStubMs", "signedVerifyMs")]
        values.extend(round(med[k]) for k in ("unboundIssueMs", "unboundVerifyMs",
                                              "authenticatedIssueMs", "authenticatedVerifyMs"))
        if tuple(values) != table[chain]:
            raise ValueError("rounded medians differ from the application-signed comparison")
    if actual != archived:
        raise ValueError("selection outcomes differ from the archive")
    totals = [sum(row[key] for row in actual["switches"]) for key in ("pass", "adaptive", "fixed", "bounded", "joint")]
    if totals != [451, 371, 320, 386, 225]:
        raise ValueError("unexpected route-switch count")
    ids = load(ROOT / "native/fixture-ten/selections.json")["baseline"]
    paths = {p["id"]: {ia.split("-", 1)[1] for ia in p["ases"]} for p in report["paths"]}
    quartets = [combo for combo in combinations(range(10), 4)
                if all(paths[ids[a]].isdisjoint(paths[ids[b]]) for a, b in combinations(combo, 2))]
    if quartets != [(0, 1, 2, 3)]:
        raise ValueError("the occupancy calculation requires one specific quartet")
    for m in (10, 22):
        n = sum((-1)**j * comb(4, j) * comb(100 - j*m, 10) for j in range(5))
        print(f"One uniform draw, {m} keys per distinguished route, disjointness alone: {n/comb(100, 10):.2%}")
    print("Matched the archived timing medians, 9 selection profiles and 1,024 switch sets "
          "(451 realized, 371 adaptive, 320 fixed, 386 within the cap, 225 jointly compliant).")


if __name__ == "__main__":
    main()
