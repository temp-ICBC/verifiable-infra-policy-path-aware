"""Warm single-draw timing on paired synthetic public commitments."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import secrets
from statistics import median, quantiles
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
RECORDED = ROOT.parent / "committee/recorded/decision"
SCRIPT = ROOT / "decision-timing.cjs"
LABELS = 16
VARIANTS = ("positive", "exact")
CELLS = ("positive.pass", "exact.pass", "exact.cap", "exact.quartet")
WARMUPS = 2
TRIALS = 10


def prepare(work):
    compile_case = runpy.run_path(str(ROOT / "positive-counts.py"))["compile_case"]
    local = ROOT / "node_modules/.bin/snarkjs"
    cli = os.getenv("SNARKJS", str(local) if local.is_file() else "snarkjs")
    ptau = Path(os.environ["PTAU"]).resolve()
    lib = subprocess.check_output(["node", "-p",
        'require("path").dirname(require("path").dirname(require.resolve("circomlib")))'],
        text=True, cwd=ROOT).strip()
    meta = dict(ptauSHA256=sha256(ptau.read_bytes()).hexdigest(), variants={})
    for variant in VARIANTS:
        stats = compile_case(work, lib, variant, LABELS)
        folder = work / f"{variant}-{LABELS}"
        for cmd in (["groth16", "setup", "trial.r1cs", str(ptau), "initial.zkey"],
                    ["zkey", "contribute", "initial.zkey", "trial.zkey",
                     "--name=local-test", "-e="+secrets.token_hex(32)],
                    ["zkey", "export", "verificationkey", "trial.zkey", "vk.json"]):
            subprocess.run([cli, *cmd], check=True, cwd=folder, stdout=subprocess.DEVNULL)
        stats["zkeyBytes"] = (folder/"trial.zkey").stat().st_size
        stats["vk"] = json.loads((folder/"vk.json").read_bytes())
        meta["variants"][variant] = stats
        print(variant, stats["constraints"], stats["zkeyBytes"], flush=True)
    (work / "meta.json").write_text(json.dumps(meta))


def summary(cell):
    stats = {}
    for field in ("proveMs", "verifyMs", "proofBytes"):
        values = cell[field]
        if len(values) != TRIALS or min(values) <= 0:
            raise ValueError("invalid trial records")
        stats[field] = dict(median=round(median(values), 4),
            p90=round(quantiles(values, n=10, method="inclusive")[8], 4))
    return stats


def order(i):
    shift = (i // 2) % len(CELLS)
    cells = CELLS[shift:] + CELLS[:shift]
    return list(reversed(cells)) if i % 2 else list(cells)


def measure(work):
    record = json.loads((work / "meta.json").read_bytes())
    record.update(trials=TRIALS, warmups=WARMUPS, order=[], cpus=sorted(os.sched_getaffinity(0)),
                  cells={key:dict(proveMs=[],verifyMs=[],proofBytes=[]) for key in CELLS})
    workers = {key:subprocess.Popen(["node", str(SCRIPT), key], cwd=work/f"{key}-{LABELS}",
                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for key in VARIANTS}
    try:
        for i in range(-WARMUPS, TRIALS):
            if i>=0:
                record["order"].append(order(i))
            for cell in order(i):
                variant, case = cell.split(".")
                p = workers[variant]
                print(case, file=p.stdin, flush=True)
                result = json.loads(p.stdout.readline())
                if i < 0:
                    continue
                stats = record["cells"][cell]
                for key in ("proveMs", "verifyMs", "proofBytes"):
                    stats[key].append(result[key])
                if i == 0:
                    stats["sample"] = {k:result[k] for k in ("proof","publicSignals")}
                record["variants"][variant]["peakRssKiB"] = result["peakRssKiB"]
            print("round", i, flush=True)
    finally:
        for worker in workers.values():
            worker.stdin.close()
        for worker in workers.values():
            if worker.wait():
                raise RuntimeError("prover exited unsuccessfully")
    for cell in record["cells"].values():
        cell["summary"] = summary(cell)
    return record


def verify(path):
    record = json.loads(path.read_bytes())
    if (record["trials"] != TRIALS or record["warmups"] != WARMUPS
            or record["order"] != [order(i) for i in range(TRIALS)]
            or set(record["cells"]) != set(CELLS)):
        raise ValueError("trial configuration differs")
    counts = json.loads((RECORDED.parent/"positive-counts.json").read_bytes())
    for name in VARIANTS:
        variant = record["variants"][name]
        expected = next(row for row in counts if row["labels"]==LABELS and row["variant"]==name)
        if (any(variant[k] != expected[k] for k in expected)
                or variant["zkeyBytes"]<=0 or variant["peakRssKiB"]<=0 or variant["vk"]["nPublic"]!=33):
            raise ValueError("variant metadata differs")
    for name, cell in record["cells"].items():
        if summary(cell) != cell["summary"]:
            raise ValueError("incorrect sample statistics")
        print(name, cell["summary"])
    subprocess.run(["node", str(SCRIPT), "check", str(path.resolve())], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="check the archived samples only")
    parser.add_argument("--output", type=Path, default=RECORDED/"timing.json")
    parser.add_argument("--work", type=Path, help="directory with prepared lab keys")
    args = parser.parse_args()
    if not args.verify:
        with TemporaryDirectory() as tmp:
            work = args.work or Path(tmp)
            if args.work is None:
                prepare(work)
            data = measure(work)
            args.output.parent.mkdir(exist_ok=True,parents=True)
            args.output.write_text(json.dumps(data,indent=2)+"\n")
    verify(args.output)
