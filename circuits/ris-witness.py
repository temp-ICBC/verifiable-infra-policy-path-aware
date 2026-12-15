"""Check historical RIS-derived union openings in the scaled compliance circuit."""
import argparse
from collections import Counter
from itertools import combinations
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from committee.ris_study import OUTPUT, observations, projections
from committee.selection import require

CASE = (10, 4, 256, 5)
RECORDED = OUTPUT.with_name("witness.json")


def instances(source):
    meta, menus = observations(source)
    study = json.loads(OUTPUT.read_bytes())
    require(meta == study["metadata"], "historical study input mismatch")
    n, k, width, depth = CASE
    bits, masks = projections(menus)
    require(len(bits) <= width and len(menus) <= 4**depth, "input exceeds circuit capacity")
    rows = masks["union", None]
    # Check every packed integer against a fresh set computation on the observations.
    unions = [{a for path in menu for a in path} for menu in menus]
    labels = sorted(set().union(*unions))
    for group, mask in zip(unions, rows, strict=True):
        expected = sum(1 << i for i, a in enumerate(labels) if a in group)
        require(mask == expected, "union projection mismatch")
    rng = random.Random(study["study"]["seed"])
    cases = {}
    for _ in range(study["study"]["trials"]):
        draw = rng.sample(range(len(rows)), n)
        counts = Counter(a for i in draw for a in unions[i])
        load = max(counts.values())
        case = "positive" if load <= 3 else "capViolation"
        if case in cases:
            continue
        quartet = next((q for q in combinations(range(n), k)
                        if all(unions[draw[i]].isdisjoint(unions[draw[j]])
                               for i, j in combinations(q, 2))), None)
        if quartet is None:
            continue
        cases[case] = dict(draw=draw, picked=[int(i in quartet) for i in range(n)],
                           maxLoad=load)
        if len(cases) == 2:
            break
    require(len(cases) == 2, "missing a qualifying or a cap-only failure example")
    return dict(rows=list(map(str, rows)), labels=len(labels), **cases)


def run(source):
    payload = instances(source)
    with tempfile.TemporaryDirectory() as work:
        subprocess.run([sys.executable, "-B", str(HERE/"scale.py"), "--work", work,
                        "--out", work, "--only", "build", "--case", *map(str, CASE)],
                       check=True, stdout=subprocess.DEVNULL)
        build = Path(work)/"-".join(map(str, CASE))
        stats = json.loads((build/"constraints.json").read_bytes())
        # Keep all mask data off disk and out of the command line.
        result = subprocess.check_output(["node", str(HERE/"ris-witness.cjs")],
                                         cwd=build, input=json.dumps(payload), text=True)
    stats.update(dict(registeredRows=len(payload["rows"]), usedLabels=payload["labels"],
                      projection="union-all", unitWeights=True, signaturesChecked=0,
                      **json.loads(result)))
    return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="directory with the original RIS snapshot")
    parser.add_argument("--verify", action="store_true", help="compare aggregate diagnostics")
    args = parser.parse_args()
    result = run(args.source)
    if args.verify:
        require(json.loads(RECORDED.read_bytes()) == result, "witness results differ")
    print(json.dumps(result, indent=2))
