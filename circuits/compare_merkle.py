"""Compare two four-of-ten Groth16 circuits on one authenticated gateway roster."""
import argparse
import json
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import tempfile


CIRCUITS = Path(__file__).resolve().parent
ROOT = CIRCUITS.parent


def run(*args):
    return subprocess.run([str(arg) for arg in args], check=True, text=True, stdout=subprocess.PIPE).stdout


def last_record(output):
    return json.loads(output.strip().splitlines()[-1])


def compiled_constraints(output):
    plain = re.sub(r"\x1b\[[0-9;]*m", "", output)
    counts = [re.search(rf"^{label} constraints: ([0-9]+)$", plain, re.MULTILINE)
              for label in ("non-linear", "linear")]
    if not all(counts):
        raise ValueError("missing compiled constraint counts")
    return sum(int(match.group(1)) for match in counts)


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True, help="built native SCION verifier")
    parser.add_argument("--output", type=Path, required=True, help="new directory for public receipts only")
    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--dense-keys", type=Path, help="optional independently prepared dense-profile key directory")
    parser.add_argument("--merkle-keys", type=Path, help="optional independently prepared Merkle-profile key directory")
    args = parser.parse_args()
    if args.output.exists() or not 1 <= args.runs <= 100:
        parser.error("choose a new directory and 1 to 100 runs")
    with tempfile.TemporaryDirectory(prefix="scion-merkle-comparison-") as temp:
        private = Path(temp)
        public = private / "publish"
        public.mkdir()
        verified = private / "native.json"
        native_fixture = ROOT / "native" / "fixture"
        verified.write_text(run(args.native.resolve(), "verify", native_fixture / "trust.json", native_fixture / "bundle.json"))
        source = ROOT / "integration" / "fixture"
        snapshot = private / "snapshot.json"
        snapshot.write_text(run(sys.executable, "-B", ROOT / "integration" / "evidence.py",
                                "--trust", source / "trust.json", "--bundle", source / "credentials.json",
                                "--native", verified))
        signer = private / "normalizer.pem"
        run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", signer)
        grants = {mode: private / (mode + "-grant") for mode in ("dense", "merkle")}
        run("node", CIRCUITS / "authorize-providers.cjs", snapshot, signer, grants["dense"])
        sparse_issuance = last_record(run("node", CIRCUITS / "merkle-providers.cjs", "authorize", snapshot, signer,
                                         grants["merkle"], grants["dense"] / "authorization.json"))
        signer.unlink()
        dense_pins, merkle_pins = (read(grants[mode] / "pins.json") for mode in ("dense", "merkle"))
        common = ("issuer", "scope", "epoch", "selection", "context")
        if any(dense_pins[k] != merkle_pins[k] for k in common):
            raise ValueError("the profiles did not bind the same issuer, roster and context")

        summaries = {}
        key_dirs = {"dense": args.dense_keys, "merkle": args.merkle_keys}
        for mode in ("dense", "merkle"):
            key_dir = key_dirs[mode]
            if key_dir is None:
                key_dir = private / (mode + "-keys")
                flags = ["--merkle"] if mode == "merkle" else []
                run("node", CIRCUITS / "setup-providers.cjs", key_dir, *flags)
            auditor = public / mode
            auditor.mkdir()
            shutil.copyfile(grants[mode] / "pins.json", auditor / "pins.json")
            shutil.copyfile(key_dir / "vkey.json", auditor / "vkey.json")
            issued = private / (mode + "-proof")
            if mode == "dense":
                result = run("node", CIRCUITS / "providers-demo.cjs", "--snapshot", snapshot,
                             "--authorization", grants[mode] / "authorization.json",
                             "--setup", key_dir, "--out", issued, "--runs", args.runs)
                verifier = [CIRCUITS / "verify-providers.cjs"]
            else:
                result = run("node", CIRCUITS / "merkle-providers.cjs", "prove", snapshot, grants[mode],
                             key_dir, issued, args.runs)
                verifier = [CIRCUITS / "merkle-providers.cjs", "verify"]
            summaries[mode] = last_record(result)
            summaries[mode]["r1csConstraints"] = compiled_constraints(result)
            shutil.copyfile(issued / "proof.json", auditor / "proof.json")
            run("node", *verifier, auditor / "pins.json", auditor / "proof.json", auditor / "vkey.json")
            if summaries[mode]["status"] != "verified" or len(summaries[mode]["samples"]) != args.runs:
                raise ValueError("incomplete proof run")
        medians = {mode: {key: statistics.median(row[key] for row in data["samples"])
                          for key in ("witnessMs", "proveMs", "verifyMs")} for mode, data in summaries.items()}
        cpu_fields = Path("/proc/cpuinfo")
        cpu = next((line.split(":", 1)[1].strip() for line in cpu_fields.read_text().splitlines()
                    if line.startswith("model name")), "unknown") if cpu_fields.exists() else "unknown"
        write(public / "summary.json", {
            "fixture": "integration/fixture and native/fixture",
            "sameSignedNormalizedInputs": True, "sameRosterCommitment": True, "runs": args.runs,
            "hardware": cpu, "node": run("node", "--version").strip(), "merkleIssuance": sparse_issuance,
            "profiles": summaries, "stageMediansMs": medians
        })
        # copytree refuses an existing destination and transfers public artifacts only.
        shutil.copytree(public, args.output)
        print(json.dumps({"status": "verified", "medians": medians}))


if __name__ == "__main__":
    main()
