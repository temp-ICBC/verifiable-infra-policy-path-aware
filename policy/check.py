"""Plaintext reference for selection and path policy evaluation.

Run: python3 policy/check.py policy/example.json
Input must already be authenticated and normalized by the caller. The bundled
fixture is synthetic. This program checks predicates; it generates no ZK proof.
"""

import argparse
import json
import sys
from pathlib import Path


SELECTED_COUNT = 10
MIN_ATTACHMENT_ASES = 4
MAX_SHARED_TRANSIT_ASES = 1


class InvalidSnapshot(ValueError):
    """The input cannot represent a selection in this policy profile."""


def distinct_ids(values, name):
    if not isinstance(values, list) or not all(
        isinstance(value, str) and value.strip() for value in values
    ):
        raise InvalidSnapshot(f"{name} must be a list of nonempty node IDs")
    unique = set(values)
    if len(unique) != len(values):
        raise InvalidSnapshot(f"{name} contains duplicate node IDs")
    return unique


def is_as_number(value):
    # bool is an int subclass in Python but is not an AS number in JSON.
    return type(value) is int and 1 <= value < (1 << 48)


def validate_leg(leg, selected, nodes):
    if not isinstance(leg, dict) or leg.keys() != {"src", "dst", "path"}:
        raise InvalidSnapshot("each leg requires src, dst and path")
    src, dst, path = leg["src"], leg["dst"], leg["path"]
    if not all(isinstance(node, str) and node in selected for node in (src, dst)):
        raise InvalidSnapshot("leg endpoints must be selected nodes")
    if not isinstance(path, list) or len(path) < 2 or not all(map(is_as_number, path)):
        raise InvalidSnapshot("a leg requires at least two valid AS numbers")
    if path[0] != nodes[src] or path[-1] != nodes[dst]:
        raise InvalidSnapshot("path endpoints must match enrollment in order")
    if len(set(path)) != len(path):
        raise InvalidSnapshot("this profile requires simple inter-AS paths")
    return (src, dst), set(path[1:-1])


def evaluate(snapshot):
    if not isinstance(snapshot, dict) or snapshot.keys() != {
        "roster", "nodes", "selected", "legs"
    }:
        raise InvalidSnapshot("snapshot requires roster, nodes, selected and legs")
    roster = distinct_ids(snapshot["roster"], "roster")
    selected = distinct_ids(snapshot["selected"], "selected")
    if len(selected) != SELECTED_COUNT or not selected <= roster:
        raise InvalidSnapshot("selection must contain ten distinct roster members")
    nodes = snapshot["nodes"]
    if not isinstance(nodes, dict) or nodes.keys() != roster:
        raise InvalidSnapshot("enrollments must cover the roster exactly")
    if not all(map(is_as_number, nodes.values())):
        raise InvalidSnapshot("each enrollment requires one positive 48-bit AS number")
    legs = snapshot["legs"]
    if not isinstance(legs, list) or len(legs) != 2:
        raise InvalidSnapshot("exactly two directed legs are required")
    first_pair, first_transit = validate_leg(legs[0], selected, nodes)
    second_pair, second_transit = validate_leg(legs[1], selected, nodes)
    if first_pair == second_pair:
        raise InvalidSnapshot("the two ordered node pairs must differ")
    return {
        "attachment_diversity": len({nodes[node] for node in selected}) >= MIN_ATTACHMENT_ASES,
        "transit_overlap": len(first_transit & second_transit) <= MAX_SHARED_TRANSIT_ASES,
    }


def unique_fields(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise InvalidSnapshot("duplicate JSON field")
        obj[key] = value
    return obj


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    try:
        snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
        results = evaluate(snapshot)
    except (OSError, ValueError) as error:
        print(f"Invalid snapshot: {error}", file=sys.stderr)
        return 2
    print(json.dumps(results))
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
