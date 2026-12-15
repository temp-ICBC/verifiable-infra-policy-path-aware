"""Generate public inputs for the 100 independently signed SCION segments experiment."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from .direct_demo import assignment
from .selection import require

NATIVE = Path(__file__).resolve().parents[1] / "native"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("pki", type=Path, help="scion-pki executable")
    parser.add_argument("output", type=Path, help="new directory for public trust and bundle")
    parser.add_argument("--bazel-output-base", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="stage-pki-") as directory:
        tmp = Path(directory)
        # Reuse the throwaway test PKI generator. The only change is the sequence of
        # segment requests. Every occurrence has a separate segment ID and signatures.
        entries = assignment({"members": [{"key": i} for i in range(100)]}, 100)
        specs = ", ".join(str(idx) for idx in entries.values())
        code = (NATIVE / "generate.go").read_text()
        marker = "names, routes := topologyProfile(ten)"
        require(code.count(marker) == 1, "update generator for new route format")
        replace = marker + """
        originals := routes
        routes = nil
        for _, j := range []int{""" + specs + """} {
            routes = append(routes, originals[j])
        }"""
        (tmp / "generate.go").write_text(code.replace(marker, replace))
        for filename in ["build.py", "main.go"]:
            shutil.copyfile(NATIVE / filename, tmp / filename)
        binary = tmp / "evidence"
        cmd = ["python3", tmp / "build.py", args.checkout, binary]
        if args.bazel_output_base:
            cmd.extend(["--bazel-output-base", args.bazel_output_base])
        subprocess.run(cmd, check=True)
        generated = tmp / "fixture"
        subprocess.run([binary, "generate-ten", args.pki, NATIVE / "topology-ten.yml",
                        generated], check=True)
        # The original generator's named choices assume 20 paths. Discard these
        # and verify all one-segment bundles separately in the timing experiment.
        report = json.loads((generated / "verified.json").read_text())
        require(len({p["id"] for p in report["paths"]}) == 100 and
                len({tuple(p["ases"]) for p in report["paths"]}) == 10,
                "unexpected number of paths or AS sequences")
        args.output.mkdir(parents=True, exist_ok=False)
        for filename in ["bundle.json", "trust.json"]:
            shutil.copyfile(generated / filename, args.output / filename)


if __name__ == "__main__":
    main()
