"""Audit allowed SCION route changes on the fixed ten-service laboratory committee."""

import argparse
from hashlib import sha256
from itertools import combinations
from math import comb
from pathlib import Path
import subprocess

from integration.evidence import join
from .demo import NATIVE, catalog, load
from .selection import POLICY, encode, require
from .service import ROOT

APP = ROOT / "integration" / "fixture-ten"
SCOPE = "testbed/independent-failover/fixed-four/v1"
# Service positions are one-based in the manuscript. Bit zero denotes service 1.
EXAMPLE = 0b1111110001  # 1 and 5 through 10
QUARTETS = tuple(combinations(range(10), 4))


def route_pair(report):
    """Authenticate both historical choices. The experiment permits mixing their rows."""
    ids = load(NATIVE / "selections.json")
    paths = {p["id"]: p for p in report["paths"]}
    sources = []
    for prefix, profile in (("", "baseline"), ("bridge-", "shared_bridge")):
        trust = load(APP / (prefix + "trust.json"))
        credentials = load(APP / (prefix + "credentials.json"))
        require(trust["inventory_format"] == "native-as-sequence/v1", "expected logical AS paths")
        source = join(trust, credentials, report)
        require([r["path"] for r in credentials["selection"]["body"]["rows"]] == ids[profile],
                "selection does not match signed routes")
        sources.append(source)
    first, second = sources
    require(all(first[k] == second[k] for k in ("scope", "epoch", "providers")),
            "different application, time or AS namespace")
    for a, b, x, y in zip(first["rows"], second["rows"], ids["baseline"], ids["shared_bridge"],
                          strict=True):
        require(a["node"] == b["node"] and all(paths[x][k] == paths[y][k] for k in ("src", "dst")),
                "switch changed service or endpoint")
    return first, second


def as_sets(sources, allowed, *, union=False):
    """Choose one realized state, or union all permitted routes for each service."""
    require(type(allowed) is int and 0 <= allowed < 1024, "invalid switch set")
    primary, backup = sources
    rows = []
    for i, (a, b) in enumerate(zip(primary["rows"], backup["rows"], strict=True)):
        labels = set(a["upper"])
        if allowed & (1 << i):
            labels = labels.union(b["upper"]) if union else set(b["upper"])
        rows.append(labels)
    return rows


def quartets(rows):
    return {q for q in QUARTETS if all(rows[i].isdisjoint(rows[j]) for i, j in combinations(q, 2))}


def subsets(mask):
    state = mask
    while True:
        yield state
        if not state:
            return
        state = (state - 1) & mask


def exposure(rows, weights):
    """Voting weight exposed to each AS, counting each member at most once."""
    totals = {}
    for row, w in zip(rows, weights, strict=True):
        for label in row:
            totals[label] = totals.get(label, 0) + w
    return totals


def switches(report):
    """Compare realized states, adaptive witnesses and a single fixed witness."""
    sources = route_pair(report)
    winners = [quartets(as_sets(sources, state)) for state in range(1024)]
    weights = [1] * 10
    realized = [exposure(as_sets(sources, state), weights) for state in range(1024)]
    counts = [{"switched": i, "pass": 0, "adaptive": 0, "fixed": 0,
               "bounded": 0, "joint": 0, "total": comb(10, i)}
              for i in range(11)]
    for allowed in range(1024):
        cases = [winners[s] for s in subsets(allowed)]
        common = set.intersection(*cases)
        unions = as_sets(sources, allowed, union=True)
        worst = exposure(unions, weights)
        # Compare the per-AS maxima, which may occur in different states.
        actual = {asn: max(realized[t].get(asn, 0) for t in subsets(allowed))
                  for asn in sources[0]["providers"]}
        require(all(actual[k] == worst.get(k, 0) for k in actual),
                "union and exhaustive AS exposures disagree")
        bounded = max(actual.values()) * 10000 <= POLICY["capBps"] * sum(weights)
        require(common == quartets(unions),
                "union and exhaustive fixed-witness checks disagree")
        row = counts[allowed.bit_count()]
        row["pass"] += bool(winners[allowed])
        row["adaptive"] += all(cases)
        row["fixed"] += bool(common)
        row["bounded"] += bounded
        row["joint"] += bounded and bool(common)
    return counts


def snapshot(sources, allowed):
    """The normalizer endorses this projection for a separate failover policy."""
    rows = as_sets(sources, allowed, union=True)
    primary, backup = sources
    # The standalone, path-only experiment has a stable historical context,
    # independent of subsequent changes to the committee election protocol.
    context = sha256(encode(["scion-application-committee/lab-v1", SCOPE,
                             [primary["context"], backup["context"], allowed]])).hexdigest()
    return {"scope": SCOPE, "epoch": primary["epoch"], "providers": primary["providers"],
            "context": context,
            "rows": [dict(node=row["node"], upper=sorted(labels))
                     for row, labels in zip(primary["rows"], rows, strict=True)]}


def field_id(tag, value):
    """Match the identifier conversion in circuits/demo-runtime.cjs."""
    data = b"zk-scion/attachment/v1/" + tag.encode() + b"\0" + value
    return str(int.from_bytes(sha256(data).digest()[:31], "big"))


def check_scope(record, pins):
    require(pins["scope"] == field_id("scope", record["scope"].encode()) and
            pins["epoch"] == record["epoch"] and
            pins["context"] == field_id("provider-context",
                                        encode([record["context"], record["providers"]])),
            "wrong failover statement")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--allowed", type=int, default=EXAMPLE, help="bit mask in fixture order")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path, help="write the private normalized input to a new file")
    mode.add_argument("--verify", type=Path, help="lab directory containing trust.json and proof.json")
    args = parser.parse_args()
    record = snapshot(route_pair(catalog(args.native)), args.allowed)
    if args.out:
        with args.out.open("xb") as file:
            file.write(encode(record) + b"\n")
        return
    pins = args.verify / "trust.json"
    check_scope(record, load(pins))
    subprocess.run(["node", ROOT / "circuits/verify-providers.cjs", pins, args.verify / "proof.json"],
                   check=True)
    print(f"Fixed quartet for {1 << args.allowed.bit_count()} allowed route configurations.")


if __name__ == "__main__":
    main()
