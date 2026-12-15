r"""Reproduce the 12-draw checkpoint experiment in an isolated source tree.

Run from the root with the usual dependencies installed under circuits.
To check the published results, run

    python3 -B -m committee.checkpoint12 --verify committee/recorded/checkpoint12

For a new sample set PTAU to the prepared power-17 file and set CIRCOM,
SNARKJS and SCION_EVIDENCE as in the election guide. Then run

    taskset -c 0-11 python3 -B -m committee.checkpoint12 \
        --native "$SCION_EVIDENCE" --collect "$work/checkpoint12"

Each generation uses new laboratory setup randomness. The prover and
verifier run in a private temporary directory. Only public transcripts,
verification material and metrics leave that directory.

The timing design follows checkpoint_bench.md with three blocks, each
containing one immediate success, one late success on draws 9 through 12,
and one exhaustion. The timing strata are deliberately sampled. Availability
is derived exactly and checked separately on 10,000 fresh beacon replays.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EDITS = {
    "circuits/first-draw.circom": [("First(8, 10, 16)", "First(12, 10, 16)")],
    "circuits/first-draw.cjs": [
        ("first <= 8", "first <= 12"), ("draws.length, 8", "draws.length, 12"),
        ("signals.length === 243", "signals.length === 363"),
        ("vk.nPublic, 243", "vk.nPublic, 363"), ("runDemo(name, 16", "runDemo(name, 17")],
    "committee/selection.py": [('"attempts": 8', '"attempts": 12')],
    "committee/first.py": [("len(groups) == 8", "len(groups) == 12"), ("first <= 8", "first <= 12")],
    "committee/quiet_bench.cjs": [("vk.nPublic, 243", "vk.nPublic, 363")],
    "committee/checkpoint_bench.py": [("index >= 5", "index >= 9")],
    "committee/checkpoint_bench_report.py": [
        ("range(9)", "range(13)"), ("exactS8=float(1-(1-p)**8)", "exactS12=float(1-(1-p)**12)")],
}


def variant(destination):
    ignore = shutil.ignore_patterns("node_modules", "__pycache__", "build", "target", "recorded",
                                    "recorded-*", ".git", "*.zkey", "*.ptau")
    for folder in ("committee", "circuits", "native", "integration", "policy"):
        shutil.copytree(ROOT / folder, destination / folder, ignore=ignore)
    for name, changes in EDITS.items():
        path = destination / name
        source = path.read_text()
        for old, new in changes:
            # The JS verifier checks the public signal count at setup and on every call.
            expected = 2 if name.endswith("first-draw.cjs") and old == "vk.nPublic, 243" else 1
            if source.count(old) != expected:
                raise ValueError(f"unexpected source in {name} for {old}")
            source = source.replace(old, new)
        path.write_text(source)
    env = os.environ.copy()
    search = [str(ROOT / "circuits" / "node_modules"), str(ROOT / "node_modules")]
    search.extend(filter(None, env.get("NODE_PATH", "").split(os.pathsep)))
    env["NODE_PATH"] = os.pathsep.join(search)
    env.pop("PYTHONPATH", None)
    if "SNARKJS" not in env:
        local = ROOT / "circuits" / "node_modules" / ".bin" / "snarkjs"
        if local.is_file():
            env["SNARKJS"] = str(local)
    return env


def file_hash(path):
    digest = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def metadata(root, compiler_output, ptau):
    """Keep enough setup information to check dimensions and public key identity."""
    dimensions = {}
    for label in ("non-linear constraints", "linear constraints", "public inputs",
                  "private inputs", "public outputs", "wires", "labels"):
        match = re.search(rf"^{label}: (\d+)$", compiler_output, re.MULTILINE)
        if match is None:
            raise ValueError(f"missing compiler output for {label}")
        dimensions[label] = int(match.group(1))
    keys = root / "keys"
    return dict(budget=12, dimensions=dimensions, phaseOneSHA256=file_hash(ptau),
                provingKeyBytes=(keys / "first-draw.zkey").stat().st_size,
                verificationKeySHA256=file_hash(keys / "first-draw.vkey.json"),
                circuitSHA256=file_hash(root / "circuits" / "first-draw.circom"))


def check_build(root, archive):
    info = json.loads((archive / "build.json").read_text())
    vk = archive / "first-draw.vkey.json"
    circuit = root / "circuits" / "first-draw.circom"
    expected = {"public inputs": 362, "public outputs": 1, "private inputs": 240,
                "non-linear constraints": 69287, "linear constraints": 0}
    if (info["budget"] != 12 or file_hash(vk) != info["verificationKeySHA256"]
            or file_hash(circuit) != info["circuitSHA256"]
            or json.loads(vk.read_text())["nPublic"] != 363
            or any(info["dimensions"][key] != value for key, value in expected.items())):
        raise ValueError("unexpected build or verification key")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify", type=Path, help="audit all transcripts and repeat beacon replays")
    mode.add_argument("--collect", type=Path, help="generate a new sample in a new directory")
    parser.add_argument("--native", type=Path, help="path to the native verifier")
    parser.add_argument("--blocks", type=int, default=3, help="one session of each outcome per block")
    args = parser.parse_args()
    archive = (args.collect or args.verify).resolve()
    if args.collect and (archive.exists() or not args.native or args.blocks < 2):
        parser.error("collection needs --native, at least two blocks and a new output directory")
    with tempfile.TemporaryDirectory(prefix="scion-checkpoint12-") as tmp:
        root = Path(tmp)
        env = variant(root)
        report = [sys.executable, "-B", "-m", "committee.checkpoint_bench_report", archive]
        if args.collect:
            if not env.get("PTAU"):
                parser.error("set PTAU to a prepared power-17 file")
            ptau = Path(env["PTAU"]).resolve(strict=True)
            env["PTAU"] = str(ptau)
            keys = root / "keys"
            print("Compiling the 12-draw circuit and contributing to a fresh setup", flush=True)
            compiled = subprocess.run(["node", "circuits/first-draw.cjs", "setup", keys],
                                      cwd=root, env=env, stdout=subprocess.PIPE, text=True, check=True)
            build = metadata(root, compiled.stdout, ptau)
            print(json.dumps(build, indent=2), flush=True)
            subprocess.run([sys.executable, "-B", "-m", "committee.checkpoint_bench",
                            "--native", args.native.resolve(strict=True), "--keys", keys,
                            "--out", archive, "--blocks", str(args.blocks)],
                           cwd=root, env=env, check=True)
            (archive / "build.json").write_text(json.dumps(build, indent=2) + "\n")
            report.append("--collect")
        check_build(root, archive)
        subprocess.run(report, cwd=root, env=env, check=True)


if __name__ == "__main__":
    main()
