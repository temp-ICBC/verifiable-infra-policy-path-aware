"""In-process Groth16 verification of an archived public result. Two warmups."""
import argparse
from pathlib import Path
from statistics import median

from .chains import example, normalize
from .demo import load
from .first import POLICY, bridge, plan, replay
from .selection import encode


def warm(folder, count):
    replay(folder)
    pins, receipt = load(folder / "pins.json"), load(folder / "receipt.json")
    snapshot = normalize(example(pins["config"]["chain"]))
    _, data = plan(snapshot, pins, POLICY)
    req = dict(statement=dict(data, first=receipt["first"]), proof=receipt["proof"])
    rows = bridge(folder, req, "warm", count+2)["trials"]
    values = [time for time, _ in rows[2:]]
    return dict(warmups=2, verifyMs=values, medianMs=median(values))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(encode(warm(parser.parse_args().folder, 30)).decode())
