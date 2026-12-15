"""Compile TransitOverlap and check its constraints against synthetic test cases."""

import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from check import InvalidSnapshot, evaluate


def inputs(snapshot):
    selected = snapshot["selected"]
    legs = snapshot["legs"]
    if any(len(leg["path"]) > 8 for leg in legs):
        raise ValueError("path exceeds the circuit bound")
    return {
        "selectedAs": [snapshot["nodes"][key] for key in selected],
        "src": [selected.index(leg["src"]) for leg in legs],
        "dst": [selected.index(leg["dst"]) for leg in legs],
        "length": [len(leg["path"]) for leg in legs],
        "path": [leg["path"] + [0] * (8 - len(leg["path"])) for leg in legs],
    }


def run_tests(circom, modules, work):
    # Only the test harness instantiates a standalone main. A parent circuit
    # must connect these signals to authenticated evidence and selection data.
    (work / "wrapper.circom").write_text(
        'pragma circom 2.2.3;\ninclude "transit.circom";\ncomponent main = TransitOverlap();\n'
    )
    subprocess.run(
        [circom, "wrapper.circom", "--O2", "--r1cs", "--wasm",
         "-l", str(modules), "-l", str(HERE)], cwd=work, check=True,
    )
    witness_dir = work / "wrapper_js"

    def check_case(label, case, accept):
        input_path, witness = work / "input.json", work / "test.wtns"
        input_path.write_text(json.dumps(case))
        process = subprocess.run(
            ["node", witness_dir / "generate_witness.js", witness_dir / "wrapper.wasm",
             input_path, witness], capture_output=True, text=True,
        )
        if accept:
            if process.returncode:
                raise AssertionError(f"{label}: {process.stderr}")
            subprocess.run(
                [modules / ".bin/snarkjs", "wtns", "check", work / "wrapper.r1cs", witness],
                check=True, stdout=subprocess.DEVNULL,
            )
        elif process.returncode == 0 or "Assert Failed" not in process.stderr:
            raise AssertionError(f"{label}: expected constraint failure: {process.stderr}")
        print(f"PASS  {label}", flush=True)

    snapshot = json.loads((HERE.parent / "example.json").read_text())
    first, second = snapshot["legs"]
    boundary_as = (1 << 48) - 1
    comparisons = {
        "fixture matches reference": [first, second],
        "two common transit ASes": [first, {**second, "path": [103, 201, 202, 104]}],
        "source and destination excluded": [first, {**second, "path": [103, 201, 101, 102, 104]}],
        "direct two-AS path": [{**first, "path": [101, 102]}, second],
        "maximum length and valid AS": [{**first, "path": [101, 1, boundary_as, 2, 3, 4, 5, 102]}, second],
        "duplicate AS": [{**first, "path": [101, 201, 201, 102]}, second],
        "wrong direction": [{**first, "path": list(reversed(first["path"]))}, second],
        "out-of-range transit AS": [{**first, "path": [101, 1 << 48, 102]}, second],
        "same ordered pair with another path": [first, {**first, "path": [101, 102]}],
        "reverse ordered pair permitted": [first, {"src": "n02", "dst": "n01", "path": [102, 101]}],
    }
    for label, legs in comparisons.items():
        fixture = {**snapshot, "legs": legs}
        try:
            accept = evaluate(fixture)["transit_overlap"]
        except InvalidSnapshot:
            accept = False
        check_case(label, inputs(fixture), accept)

    baseline = inputs(snapshot)
    malformed = [
        ("nonzero padding", "path", (0, 7), 303),
        ("embedded zero", "path", (0, 1), 0),
        ("incorrect length", "length", (1,), 3),
        ("excessive length", "length", (1,), 9),
        ("out-of-range selection index", "src", (0,), 10),
        ("zero attachment AS", "selectedAs", (9,), 0),
    ]
    for label, field, offsets, value in malformed:
        case = deepcopy(baseline)
        target = case[field]
        for offset in offsets[:-1]:
            target = target[offset]
        target[offsets[-1]] = value
        check_case(label, case, False)
    print(f"{len(comparisons) + len(malformed)} witness cases passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--circom", default=os.environ.get("CIRCOM", "circom"))
    parser.add_argument("--modules", default=os.environ.get("NODE_PATH"), type=Path,
                        help="node_modules containing circomlib and snarkjs")
    args = parser.parse_args()
    if args.modules is None:
        parser.error("set NODE_PATH to a node_modules directory or pass --modules")
    with tempfile.TemporaryDirectory(prefix="scion-transit-") as temp:
        run_tests(args.circom, args.modules.resolve(), Path(temp))


if __name__ == "__main__":
    main()
