"""Read the recorded checkpoint and disclosure results with the standard library."""
import json
from pathlib import Path

RECORDED = Path(__file__).resolve().parents[1] / "committee" / "recorded"


def read(name):
    return json.loads((RECORDED / name).read_bytes())


def main():
    print("Checkpoint workload (archived medians)")
    print("Draws   Exact    Beacon replay     Prove    Post-beacon   Warm verify")
    for budget, folder in [(8, "checkpoint"), (12, "checkpoint12")]:
        beacons = read(f"{folder}/beacons.json")
        timings = read(f"{folder}/summary.json")["all"]
        exact = beacons[f"exactS{budget}"]
        appointed = beacons["appointed"]
        trials = beacons["n"]
        prove = timings["proveMs"]["median"] / 1000
        post = timings["postMs"]["median"] / 1000
        warm = timings["warmMs"]["median"]
        print(f"{budget:5}  {exact:6.2%}    {appointed:,}/{trials:,}     "
              f"{prove:5.2f} s      {post:5.2f} s      {warm:5.1f} ms")

    replay = read("ris/results.json")["study"]["replay"]
    print(f"\nAS{replay['targetASN']} inference from public outcomes, full union")
    print(f"Recorded RIS aggregates, {replay['blocks']} sequences of "
          f"{replay['rounds']:,} elections each")
    for row in replay["rows"]:
        if row["mode"] == "union" and row["routes"] is None:
            print(f"Draw budget {row['budget']:2}    "
                  f"Median ROC AUC {row['median']['likelihood']:.3f}")


if __name__ == "__main__":
    main()
