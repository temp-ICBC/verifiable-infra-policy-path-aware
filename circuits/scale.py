"""Measure the one-draw compliance circuit. See scale.md for dependencies."""
import argparse
import concurrent.futures
import json
import mmap
import os
from pathlib import Path
import re
import secrets
import statistics
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
RECORDED = HERE / "recorded-scale"
# The k=16 comparison needs N>=16. Only k=4 is timed.
BASE = (10, 4, 16, 5)
CASES = [BASE, (25, 4, 16, 5), (10, 4, 256, 5), (10, 4, 16, 10),
         (10, 4, 64, 5), (50, 4, 16, 5), (10, 4, 16, 7), (10, 4, 16, 9),
         (10, 8, 16, 5), (25, 16, 16, 5), (10, 4, 1024, 5), (100, 4, 16, 5),
         (100, 4, 1024, 10)]
CIRCOM = os.getenv("CIRCOM", "circom")
SNARKJS = os.getenv("SNARKJS", str(HERE / "node_modules/.bin/snarkjs")
                    if (HERE / "node_modules/.bin/snarkjs").exists() else "snarkjs")


def case_name(case):
    return "-".join(map(str, case))


def matrix_entries(path, constraints):
    """Count serialized terms of each linear combination in the R1CS."""
    with path.open("rb") as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as data:
        magic, version, count = struct.unpack_from("<4sII",data)
        assert magic == b"r1cs" and version == 1
        at = 12
        sections = {}
        for _ in range(count):
            tag, length = struct.unpack_from("<IQ",data,at)
            at += 12
            sections[tag] = (at,length)
            at += length
        field_bytes, = struct.unpack_from("<I",data,sections[1][0])
        at, length = sections[2]
        end = at + length
        counts = [0,0,0]
        for _ in range(constraints):
            for idx in range(3):
                terms, = struct.unpack_from("<I",data,at)
                counts[idx] += terms
                at += 4 + terms*(4+field_bytes)
        assert at == end
        return counts


def build(case):
    lib = subprocess.check_output(["node", "-p",
        "require('path').dirname(require('path').dirname(require.resolve('circomlib')))"],
        cwd=HERE, text=True).strip()
    n, k, m, d = case
    out = work / case_name(case)
    out.mkdir(exist_ok=True)
    (out / "trial.circom").write_text(
        'pragma circom 2.2.3; include "scale.circom"; component main {public [scope, '
        'epoch, selection, context, stakes, capBps, evidence, directory, routeRoot, '
        f'positions]}} = Scaled({n},{k},{m},{d});\n')
    log = subprocess.check_output([CIRCOM, "-l", str(HERE), "-l", lib, "--O2",
                                   "--wasm", "--r1cs", "trial.circom"], cwd=out, text=True)

    def field(name):
        return int(re.search("^"+name+r":\s*(\d+)", log, re.M)[1])

    c = field('non-linear constraints') + field('linear constraints')
    if case == BASE:
        assert c == 22658
    stats = dict(N=n, k=k, M=m, D=d, constraints=c, public=field("public inputs"))
    (out / "constraints.json").write_text(json.dumps(stats))
    print("R1CS", stats, flush=True)
    return stats


def summarize(values):
    q1, _, q3 = statistics.quantiles(values, n=4, method="inclusive")
    return [round(x,3) for x in (q1,statistics.median(values),q3)]


def display(stats):
    print(case_name([stats[k] for k in ("N","k","M","D")]), stats["constraints"],
          stats["public"], *(stats.get(k+"Summary","-") for k in ("proveMs","verifyMs","proofBytes")),
          *(round(stats[x]/u,2) if x in stats else "-"
            for x,u in [("peakRssKiB",1024),("zkeyBytes",1024**2)]), flush=True)


def validate(stats,case):
    assert [stats[k] for k in ("N","k","M","D")] == list(case)
    assert stats['validWitness'] and stats['constraints'] > 0
    assert len(stats['matrixEntries']) == 3 and min(stats['matrixEntries']) > 0
    n,_,_,d=case
    cap = 252 // (2*d)
    assert stats['public'] == 9+(n+cap-1)//cap
    if "zkeyBytes" in stats:
        assert stats["zkeyBytes"]>0 and stats["peakRssKiB"]>0
        assert stats["constraints"]+stats["public"]+1 <= 2**stats["ptauPower"]
        sample = stats["sample"]
        assert len(sample["publicSignals"]) == stats["public"] == sample["vk"]["nPublic"]
        encoded = json.dumps(sample["proof"],separators=(",",":")).encode()
        assert len(encoded) == stats["proofBytes"][0]
        for key in ("proveMs","verifyMs","proofBytes"):
            assert len(stats[key]) == len(stats["proveMs"]) >= 2
            assert min(stats[key])>0 and stats[key+"Summary"] == summarize(stats[key])
    if case==BASE:
        assert stats["constraints"] == 22658


def measure(case, args):
    out = work / case_name(case)
    stats = json.loads((out / "constraints.json").read_text())
    stats["matrixEntries"] = matrix_entries(out/"trial.r1cs",stats["constraints"])
    chosen = args.all_timings or (case[1] == 4 and case[3] in (5,10))
    timed = chosen and stats["constraints"] + stats["public"] + 1 <= (1 << args.power)
    if args.only != 'time':
        # Complete checks even if this circuit outgrows the setup.
        subprocess.run(["node", str(HERE / "scale.cjs"), "input", *map(str, case)],
                       cwd=out, check=True)
        subprocess.run([SNARKJS, "wtns", "check", "trial.r1cs", "trial.wtns"],
                       stdout=subprocess.DEVNULL, cwd=out, check=True)
        if timed:
            ptau = Path(os.environ["PTAU"]).resolve()
            for cmd in (["groth16","setup","trial.r1cs",str(ptau),"trial.zkey"],
                        ["zkey","contribute","trial.zkey","proving.zkey","--name=local-test",
                         "-e="+secrets.token_hex(32)],
                        ["zkey","export","verificationkey","proving.zkey","vk.json"]):
                subprocess.run([SNARKJS,*cmd], cwd=out, check=True, stdout=subprocess.DEVNULL)
        (out / "complete").touch()
    if not (out / "complete").exists():
        raise ValueError(f"Prepare the witness and keys for {case_name(case)} before timing")
    stats["validWitness"] = True
    if timed:
        if args.only == 'prepare':
            return
        stats.update(zkeyBytes=(out / "proving.zkey").stat().st_size, ptauPower=args.power)
        result = subprocess.check_output(["node", str(HERE / "scale.cjs"), "run", str(args.reps)],
                                         cwd=out, text=True)
        stats.update(json.loads(result))
        for key in ("proveMs", "verifyMs", "proofBytes"):
            stats[key+"Summary"] = summarize(stats[key])
    validate(stats,case)
    (args.output / (out.name+".json")).write_text(json.dumps(stats, indent=2)+"\n")
    display(stats)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, dest="output", default=RECORDED)
    parser.add_argument("--work", type=Path, help="retain the temporary build tree")
    parser.add_argument("--power", type=int, default=17,
                        help="power of prepared PTAU (0 to check witnesses only)")
    parser.add_argument("--reps", type=int, default=15)
    parser.add_argument("--all-timings", action="store_true",
                        help="also time intermediate depths and secondary k checks if they fit")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--only", choices=["build","prepare","time","check"])
    parser.add_argument("--case", type=int, nargs=4, action="append", metavar=("N","k","M","D"))
    args = parser.parse_args()
    args.output.mkdir(exist_ok=True, parents=True)
    cases = [tuple(row) for row in args.case] if args.case else CASES
    print("N-k-M-D constraints public [prove ms] [verify ms] [proof bytes] RSS MiB zkey MiB")
    if args.only == "check":
        for case in cases:
            row = json.loads((args.output / (case_name(case)+".json")).read_text())
            validate(row,case)
            display(row)
        raise SystemExit(0)
    if args.only and not args.work:
        parser.error("--only build/prepare/time requires --work")
    if args.reps<2 or args.power<0:
        parser.error("require --reps >= 2 and --power >= 0")
    with tempfile.TemporaryDirectory() as tmp:
        work = (args.work or Path(tmp)).resolve()
        work.mkdir(parents=True,exist_ok=True)
        if args.only in (None,'build'):
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as executor:
                list(executor.map(build, cases))
        if args.only != 'build':
            for case in cases:
                measure(case,args)
