"""Fresh first-draw sessions, with a diagnostic proving/verification batch."""
import argparse
from pathlib import Path
from statistics import median
from .demo import load
from .first import run
from .selection import encode, require, ExposurePolicy


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--keys", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--sessions", type=int, default=30)
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    trials = []
    for i in range(args.sessions):
        folder = args.out / f"draw-{i:02d}"
        t = run("ethereum", args.native, args.keys, folder, repeats=1)
        times = load(folder / "times.json")
        verify, prove = times["verifyAndProveMs"][0]
        trials.append({"first":t, "verifyMs":verify, "proveMs":prove,
                       "auditMs":times["auditMs"], "receiptBytes":(folder / "receipt.json").stat().st_size})
        print(i, trials[-1], flush=True)
        (args.out / "sessions.json").write_bytes(encode(trials) + b"\n")
    for field in ("verifyMs","proveMs","auditMs","receiptBytes"):
        print(field,median(r[field] for r in trials))
    # A separate stress case with both paths and a voting-policy control.
    require(run("ethereum",args.native,args.keys,args.out/"backup",backup=True)==0,
            "all backups share a transit AS")
    run("sui",args.native,args.keys,args.out/"voting",policy=ExposurePolicy("votes",4000))


if __name__ == "__main__":
    main()
