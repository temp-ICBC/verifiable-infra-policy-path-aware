"""Public verification of the earliest qualifying draw under a finalized log.

Run python3 -m committee.first --help. The stored archive contains only public
inputs. The application supplies the checkpoint, beacon, key mappings and
finalized log independently. In the demo they are loaded from local fixtures.
"""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import subprocess
from time import perf_counter

from .chains import example, normalize
from .demo import ROUND, beacon, load
from .direct import anchor_for, public_draws
from .direct_demo import Fixture, assignment, prepare
from .finality import ApplicationLedger, FrozenLog
from .registration import check_log, configuration, directory, hashing
from .selection import ExposurePolicy, encode, passes, require
from .service import ROOT, check_beacon

PROGRAM = ROOT / "circuits" / "first-draw.cjs"
POLICY = ExposurePolicy("members", 3)
VK = "first-draw.vkey.json"


def bridge(keys, request, mode="verify", repeats=1):
    response = subprocess.run(["node", PROGRAM, mode, keys, str(repeats)],
                              input=encode(request), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=False)
    require(response.returncode == 0, "invalid first-draw proof or inputs")
    return json.loads(response.stdout)


def plan(snapshot, pins, policy):
    config, log, seed = pins["config"], pins["log"], pins["beacon"]
    weights = {m["key"]: m["weight"] for m in snapshot["members"]}
    anchor = anchor_for(config, log, pins["quote"])
    check_beacon(seed, anchor)
    groups, _ = public_draws(anchor, seed, log, weights)
    require(len(groups) == 8, "fewer than ten participants")
    leaves = {e["key"]: e["leaf"] for e in log["entries"]}
    def row(k):
        return dict(key=k, leaf=leaves[k], weight=str(policy.coefficient(weights[k])))
    return groups, dict(directory=directory(config), capBps=policy.cap_bps,
                        draws=[[row(k) for k in group] for group in groups])


def verify(snapshot, pins, finalized, receipt, at, keys, *, policy=POLICY):
    """Return a certified key list or [] for proved exhaustion. Never elect a fallback."""
    require(type(finalized) is FrozenLog, "independent finality pin required")
    require(set(pins) == {"config", "log", "signers", "beacon", "quote"}, "unexpected pins")
    cfg, signers, log = pins["config"], pins["signers"], pins["log"]
    finalized.check(cfg, log)
    expected = configuration(snapshot, policy, keys, signers, cfg["attestor"], cfg["key"],
                             cfg["nonce"], cfg["labels"], cfg["trust"], cfg["window"], cfg["round"])
    require("first-draw" in expected["verificationKeys"] and encode(cfg) == encode(expected),
            "different checkpoint, policy or circuit")
    require(type(at) is int and cfg["window"][0] <= at < cfg["window"][1], "expired record")
    with hashing() as compute:
        check_log(cfg, signers, log, compute)
    groups, statement = plan(snapshot, pins, policy)
    require(type(receipt) is dict and set(receipt) == {"first", "keys", "proof"}, "invalid receipt")
    first = receipt["first"]
    require(type(first) is int and 0 <= first <= 8, "bad attempt index")
    expected = groups[first-1] if first else []
    require(receipt["keys"] == expected, "different ordered committee")
    require(bridge(keys, dict(statement=dict(statement, first=first), proof=receipt["proof"])) is True,
            "first-draw verification failed")
    return expected


def issue(snapshot, pins, stub, keys, *, policy=POLICY, repeats=1):
    """Run inside the software selector. Intermediate verdicts stay local."""
    require(stub._state == "ready" and stub._policy == policy, "wrong or consumed session")
    stub._state = "spent"
    groups, statement = plan(snapshot, pins, policy)
    candidates = {c.key: c for c in stub._pool}
    first = next((t for t, g in enumerate(groups, 1)
                  if passes([candidates[k] for k in g], policy)), 0)
    def opening(k):
        return dict(mask=candidates[k].upper, salt=stub._openings[k]["salt"])
    request = dict(statement=dict(statement, first=first),
                   openings=[[opening(k) for k in g] for g in groups])
    report = bridge(keys, request, "bench", repeats)
    return dict(first=first, keys=groups[first-1] if first else [], proof=report["proof"]), report["trials"]


def run(chain, native, keys, out, *, backup=False, repeats=1, policy=POLICY):
    snapshot = normalize(example(chain))
    fixture = Fixture(native)
    pins, stub = prepare(snapshot, fixture, keys, assignment(snapshot, 100),
                         policy=policy, backup=backup, filter_before_close=True)
    ledger = ApplicationLedger()
    ledger.finalize(pins["config"], pins["signers"], pins["log"], at_round=ROUND-1)
    frozen = ledger.read(pins["config"])
    pins["beacon"] = beacon()
    receipt, trials = issue(snapshot, pins, stub, keys, policy=policy, repeats=repeats)
    start = perf_counter()
    verify(snapshot, pins, frozen, receipt, fixture.window[0], keys, policy=policy)
    audit = 1000*(perf_counter()-start)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    (out / VK).write_bytes((keys / VK).read_bytes())
    for name, value in [("pins", pins), ("finalized", asdict(frozen)), ("receipt", receipt),
                        ("times", dict(auditMs=audit, verifyAndProveMs=trials))]:
        (out / (name + ".json")).write_bytes(encode(value) + b"\n")
    return receipt["first"]


def replay(folder, policy=POLICY):
    pins = load(folder / "pins.json")
    return verify(normalize(example(pins["config"]["chain"])), pins,
                  FrozenLog(**load(folder / "finalized.json")), load(folder / "receipt.json"),
                  pins["config"]["window"][0], folder, policy=policy)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", default="ethereum", choices=("ethereum", "solana", "sui"))
    parser.add_argument("--native", type=Path)
    parser.add_argument("--keys", type=Path)
    parser.add_argument("--backup", action="store_true")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--vote-bps", type=int)
    parser.add_argument("--intersection", action="store_true")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    mode = "intersection" if args.intersection else "union"
    policy = ExposurePolicy("members", 3, mode) if args.vote_bps is None else ExposurePolicy("votes", args.vote_bps, mode)
    if args.verify:
        selected = replay(args.verify, policy)
        print("Verified", len(selected), "seats" if selected else "qualifying draws")
    else:
        if not (args.native and args.keys and args.repeats > 0):
            parser.error("Provide --native, --keys and a positive repeat count")
        print("Verified first index (0 = exhausted)", run(args.chain, args.native, args.keys,
              args.out, backup=args.backup, repeats=args.repeats, policy=policy))
