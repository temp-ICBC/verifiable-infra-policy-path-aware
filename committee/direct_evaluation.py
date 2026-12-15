"""Measure direct enrollment and audit in fresh sessions, retaining every outcome."""
import argparse
from pathlib import Path
from statistics import median

from .chains import example, normalize
from .demo import load
from .direct_demo import Fixture, run, save
from .selection import STRICT, FALLBACK, digest, encode, require

CHAINS = ("ethereum", "solana", "sui")
TIMES = ("enrollmentMs", "issuanceMs", "verificationMs")


def summary(rows, repeats):
    require(len(rows) == repeats * len(CHAINS) and len({r["directory"] for r in rows}) == len(rows),
            "missing or repeated sessions")
    medians = {}
    for i, row in enumerate(rows):
        require(row["chain"] == CHAINS[(i % 3 + i // 3) % 3] and row["active"] == 1000
                and row["enrolled"] == 100 and row["softwareStub"] is True
                and row["tier"] in (STRICT, FALLBACK)
                and row["verifiedGroth16Proofs"] == int(row["tier"] == STRICT)
                and all(row[name] > 0 for name in TIMES), "different experiment or trial order")
    for chain in CHAINS:
        passed = [r for r in rows if r["chain"] == chain and r["tier"] == STRICT]
        require(passed, "no successful trials to time")
        medians[chain] = {"certified": len(passed), "fallback": repeats - len(passed),
                          **{k: round(median(r[k] for r in passed), 3) for k in TIMES}}
    return medians


def measure(keys, native, out, repeats):
    fixture = Fixture(native)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    archived, rows = set(), []
    for trial in range(repeats):
        for i in range(len(CHAINS)):
            chain = CHAINS[(trial + i) % len(CHAINS)]
            pins, receipt, row = run(normalize(example(chain)), fixture, keys)
            row["directory"] = digest("direct-public-pins", pins)
            print(trial, chain, row["tier"], [row[k] for k in TIMES], flush=True)
            rows.append(row)
            if row["tier"] == STRICT and chain not in archived:
                save(out / chain, pins, receipt)
                archived.add(chain)
    result = dict(repeats=repeats, rows=rows, medians=summary(rows, repeats))
    (out / "timing.json").write_bytes(encode(result) + b"\n")


def check(out):
    data = load(out / "timing.json")
    medians = summary(data["rows"], data["repeats"])
    require(medians == data["medians"], "invalid timing summary")
    for chain in CHAINS:
        first = next(r for r in data["rows"] if r["tier"] == STRICT and r["chain"] == chain)
        pins = load(out / chain / "pins.json")
        require(first["directory"] == digest("direct-public-pins", pins), "different archived pins")
    print(encode(medians).decode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keys", type=Path)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--repeats", type=int, default=9)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    if args.out:
        if not (args.keys and args.native and args.repeats > 0):
            parser.error("supply direct proving keys, the native verifier and a positive repeat count")
        measure(args.keys, args.native, args.out, args.repeats)
    check(args.out or args.verify)
