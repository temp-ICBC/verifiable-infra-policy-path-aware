"""Verify joint voting exposure and path disjointness on signed failover choices."""

import argparse
from pathlib import Path

from .demo import catalog, load
from .endorsements import PROFILE, issue, verify_endorsement
from .failover import as_sets, exposure, quartets, route_pair, snapshot, subsets
from .selection import POLICY, digest, encode, require
from .service import bridge


# Four simultaneous backups put the common transit AS exactly at the 40% cap.
JOINT = 0b0001110001  # service 1 and services 5, 6, 7
SCOPE = "testbed/committee-as-exposure-and-failover/v2"


def audit_model(sources, allowed, weights=(1,) * 10):
    """Independently enumerate every allowed state, including partial switches."""
    require(len(weights) == 10 and all(type(w) is int and 0 < w < 2**64 for w in weights),
            "invalid weights")
    unions = as_sets(sources, allowed, union=True)
    states = [as_sets(sources, state) for state in subsets(allowed)]
    loads = [exposure(rows, weights) for rows in states]
    maxima = {label: max(load.get(label, 0) for load in loads)
              for label in sources[0]["providers"]}
    require({k: w for k, w in maxima.items() if w} == exposure(unions, weights),
            "AS exposure does not match enumeration")
    require(10000 * max(maxima.values()) <= POLICY["capBps"] * sum(weights),
            "excess AS exposure")
    common = set.intersection(*(quartets(rows) for rows in states))
    require(common and common == quartets(unions), "no fixed disjoint quartet")
    return max(maxima.values()), len(states)


def joint_inputs(sources, allowed):
    record = snapshot(sources, allowed)
    labels = record["providers"]
    require(len(labels) == len(set(labels)) <= 16, "invalid AS namespace")
    bits = {label: 1 << i for i, label in enumerate(labels)}
    public = {"scope": SCOPE, "epoch": record["epoch"],
              "keys": [row["node"] for row in record["rows"]], "weights": ["1"] * 10,
              "context": digest(SCOPE, [record["context"], labels, allowed])}
    private = {"upper": [sum(bits[label] for label in row["upper"]) for row in record["rows"]]}
    return public, private


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keys", type=Path, required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--allowed", type=int, default=JOINT)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    sources = route_pair(catalog(args.native))
    public, private = joint_inputs(sources, args.allowed)
    maximum, routes = audit_model(sources, args.allowed)
    # This separate experiment fixes two signed lists and switch permissions
    # at one historical instant. It has no election or randomness.
    directory = digest(PROFILE, [public, args.allowed, POLICY["capBps"], "fixed-group"])
    public["capBps"] = str(POLICY["capBps"])
    if args.out:
        evidence = issue(directory, public["keys"], private["upper"])
        pins = {"applicationKey": evidence.application_key, "certificate": evidence.certificate}
        roots = verify_endorsement(directory, pins["certificate"], pins["applicationKey"])
        proof = bridge(args.keys, {**public, **private, **roots,
                                   "openings": evidence.selected(public["keys"])})
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        for name, value in [("pins", pins), ("proof", proof)]:
            (args.out / (name + ".json")).write_bytes(encode(value) + b"\n")
    else:
        pins = load(args.verify / "pins.json")
        proof = load(args.verify / "proof.json")
    public.update(verify_endorsement(directory, pins["certificate"], pins["applicationKey"]))
    bridge(args.keys, public, proof)
    print(f"Verified the fixed quartet and maximum exposure of {maximum}/10 votes "
          f"over {routes} route states.")


if __name__ == "__main__":
    main()
