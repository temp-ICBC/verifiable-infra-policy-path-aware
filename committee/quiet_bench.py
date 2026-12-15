"""Verify a batch of distinct first-draw statements after two warmup checks."""
import argparse
import json
from pathlib import Path
from statistics import median, quantiles
import subprocess

from .chains import example, normalize
from .demo import load
from .first import POLICY, VK, plan
from .selection import encode, require


def collect(folder, trials):
    cases = []
    key = load(folder / "draw-00" / VK)
    for i, trial in enumerate(trials):
        run = folder / f"draw-{i:02d}"
        require(load(run / VK) == key, "inconsistent verification key")
        pins, receipt = load(run / "pins.json"), load(run / "receipt.json")
        snapshot = normalize(example(pins["config"]["chain"]))
        groups, statement = plan(snapshot, pins, POLICY)
        first = receipt["first"]
        require(first == trial["first"], "wrong trial")
        require(receipt["keys"] == (groups[first-1] if first else []), "wrong committee")
        cases.append(dict(statement=dict(statement, first=first), proof=receipt["proof"]))
    return dict(vk=key, cases=cases)


def summarize(trials):
    groups = dict(all=trials, success=[r for r in trials if r["first"]],
                  exhausted=[r for r in trials if not r["first"]])
    summary = {}
    for outcome, rows in groups.items():
        require(len(rows) >= 2, "at least two sessions per outcome required")
        stats = dict(count=len(rows))
        for field in ("proveMs", "auditMs", "verifyMs", "warmMs", "receiptBytes"):
            values = [r[field] for r in rows]
            q = quantiles(values, n=10, method="inclusive")
            stats[field] = dict(p10=q[0], median=median(values), p90=q[-1])
        summary[outcome] = stats
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--collect", type=Path, help="directory produced by committee.first_eval")
    args = parser.parse_args()
    archive = args.archive
    trials = load((args.collect or archive) / "sessions.json")
    batch = collect(args.collect, trials) if args.collect else load(archive / "public.json")
    response = subprocess.run(["node", Path(__file__).with_suffix(".cjs")],
                              input=encode(batch), stdout=subprocess.PIPE, check=True)
    checked = json.loads(response.stdout)
    for record, trial, ms in zip(checked["cases"], trials, checked["warmMs"], strict=True):
        signals = record["signals"]
        require(0 <= trial["first"] <= 8 and signals[0] == str(trial["first"]),
                "different public outcome")
        require(signals[2] == "3000" and signals[-80:] == ["1"] * 80,
                "expected the unit-weight three-member cap")
        if args.collect:
            trial["warmMs"] = ms
    summary = summarize(trials)
    if args.collect:
        archive.mkdir(parents=True, exist_ok=False)
        public = dict(vk=batch["vk"], cases=checked["cases"])
        for name, value in [("public", public), ("sessions", trials), ("summary", summary)]:
            (archive / (name + ".json")).write_bytes(encode(value) + b"\n")
    else:
        require(summary == load(archive / "summary.json"), "summary mismatch")
        print("Fresh warm verification median (ms)", median(checked["warmMs"]))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
