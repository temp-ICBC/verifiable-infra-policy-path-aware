"""Measure the direct protocol in stages with public synthetic test data."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import platform
from statistics import median, quantiles
import subprocess
import sys
from time import perf_counter_ns

from .demo import load
from .direct import native_paths
from .direct_demo import assignment
from .selection import digest, require

HERE = Path(__file__).resolve().parent
SIGNED = HERE / "recorded" / "stages" / "signed"


def elapsed(start):
    return round((perf_counter_ns() - start) / 1e6, 6)


def margins(rows):
    require(len(rows) >= 2 and all(r.keys() == rows[0].keys() for r in rows),
            "insufficient or incomplete timing samples")
    out = {}
    for key in rows[0]:
        samples = [row[key] for row in rows]
        q = quantiles(samples, n=10, method="inclusive")
        out[key] = dict(p10=round(q[0], 3), median=round(median(samples), 3),
                        p90=round(q[-1], 3))
    return out


def environment(native):
    cpu = next(l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines()
               if l.startswith("model name"))
    return dict(cpu=cpu, os=platform.system(), kernel=platform.release(),
                machine=platform.machine(), python=platform.python_version(),
                go=subprocess.check_output(["go", "version", native], text=True).split()[-1],
                nativeSha256=hashlib.sha256(native.read_bytes()).hexdigest())


def native_stages(args):
    signed = args.signed
    file = signed / "trust.json"
    trust = load(file)
    raw = load(signed / "bundle.json")
    bundles, route_order, first = [], [], {}
    for segment in raw["core_segments_proto"]:
        bundle = dict(raw, core_segments_proto=[segment])
        path, = native_paths(args.native, file, trust, bundle)
        bundles.append(bundle)
        key = tuple(path["ases"])
        route_order.append(key)
        first.setdefault(key, bundle)
    require(len(bundles) == len(set(raw["core_segments_proto"])) == 100
            and sorted(Counter(route_order).values()) == [2] * 6 + [22] * 4,
            "wrong segment distribution")
    repeated = [first[seq] for seq in route_order]

    def workload(batches, caching):
        # Time only the cache lookup and Go path checker for each decrypted record.
        # This reproduces the per-session cache in DirectStub.close. Uncached
        # operation omits digesting and the lookup. No client or proof work here.
        verified, count, verified_order = {}, 0, []
        start = perf_counter_ns()
        for bundle in batches:
            tag = digest("native-bundle", bundle) if caching else None
            if caching and tag in verified:
                path = verified[tag]
            else:
                path, = native_paths(args.native, file, trust, bundle)
                count += 1
                if caching:
                    verified[tag] = path
            verified_order.append(tuple(path["ases"]))
        ms = elapsed(start)
        require(verified_order == route_order and
                count == (10 if caching and batches is repeated else 100),
                "unexpected native output or cache reuse")
        return ms

    cases = [("tenCached", repeated, True), ("tenUncached", repeated, False),
             ("hundredCached", bundles, True)]
    rows = []
    for i in range(args.repeats):
        shift = i % len(cases)
        order = cases[shift:] + cases[:shift]
        rows.append({label: workload(batch, caching) for label, batch, caching in order})
        print(i + 1, rows[-1], file=sys.stderr, flush=True)
    fingerprint = hashlib.sha256((signed / "bundle.json").read_bytes()).hexdigest()
    return dict(stage="native", bundleSha256=fingerprint,
                rowsMs=rows, summaryMs=margins(rows))


def protocol_stages(args):
    from contextlib import contextmanager
    from unittest.mock import patch
    from . import direct
    from .chains import example, normalize
    from .demo import beacon
    from .direct_demo import Fixture, prepare
    from .finality import FrozenLog
    from .selection import ExposurePolicy, STRICT, encode, select
    from .registration import PROFILE
    from .service import PROGRAM

    require(args.keys is not None, "supply committee-direct keys")
    helper = HERE / "benchmark_stages.cjs"
    snapshot = normalize(example("ethereum"))
    policy = ExposurePolicy("members", 3)
    fixture = Fixture(args.native)
    enrolled = assignment(snapshot, 100)
    enrollment, cases = [], []
    for i in range(args.repeats):
        start = perf_counter_ns()
        pins, stub = prepare(snapshot, fixture, args.keys, enrolled, policy=policy)
        enrollment.append({"enrollment": elapsed(start)})
        frozen = FrozenLog.from_log(pins["config"], pins["log"])
        pins["beacon"] = beacon()
        anchor = stub._anchor
        tier, members = select(stub._pool, anchor["snapshot"], pins["beacon"], policy=policy)
        if tier == STRICT:
            # The opaque transport field is a deterministic placeholder. No packet
            # processing, simulated or real, enters the timing of any stage.
            result = dict(keys=[m.key for m in members], tier=tier, exchanges=len(members),
                          eventsDigest=digest("benchmark-no-network", []))
            data = direct.direct_statement(anchor, pins["beacon"], result, stub._weights,
                                           policy, pins["config"], pins["log"])
            data.update(upper=[m.upper for m in members],
                        openings=[stub._openings[m.key] for m in members])
            cases.append((stub, frozen, pins, result, data))
        print("enroll", i + 1, enrollment[-1], "certifiable", len(cases), file=sys.stderr,
              flush=True)
    require(cases, "no certifiable draws, rerun with more enrollment sessions")

    # The log and proof subprocess intervals are nested in audit. Trace only the
    # timing and public values. Recheck each proof with the unmodified verifier.
    hashing, bridge = direct.hashing, direct.bridge

    @contextmanager
    def timing_hashing():
        start = perf_counter_ns()
        with hashing() as compute:
            yield compute
        row["logCold"] = elapsed(start)

    def timing_bridge(*args, **kwargs):
        start = perf_counter_ns()
        proof = bridge(*args, **kwargs)
        row["proofBridgeCold"] = elapsed(start)
        return proof

    proofs, samples, sizes = [], [], []
    for i in range(args.repeats):
        stub, frozen, pins, result, data = cases[i % len(cases)]
        start = perf_counter_ns()
        p = subprocess.run(["node", "--require", helper, PROGRAM, "prove-direct",
                            args.keys, "--stdio"], input=encode({"statement": data}),
                           capture_output=True, check=True)
        proof = json.loads(p.stdout)
        outer = elapsed(start)
        metrics = json.loads(p.stderr)
        row = dict(metrics["timings"], proverBridgeCold=outer)
        proofs.append(dict(signals=metrics["signals"], proof=proof["proof"]))
        body = dict(anchor=digest("direct-anchor", stub._anchor), beacon=pins["beacon"],
                    result=result, proof=proof)
        signature = stub._key.sign(encode([PROFILE, "receipt", body])).hex()
        receipt = dict(body=body, signature=signature)
        sizes.append(dict(proof=len(encode(proof["proof"])), receipt=len(encode(receipt)),
                          log=len(encode(pins["log"]))))
        with (patch.object(direct, "hashing", timing_hashing),
              patch.object(direct, "bridge", timing_bridge)):
            start = perf_counter_ns()
            tier = direct.verify_direct(snapshot, pins, receipt, fixture.window[0], args.keys,
                                        policy=policy, finalized=frozen)
            row["audit"] = elapsed(start)
        require(tier == STRICT and row["audit"] >= row["logCold"] + row["proofBridgeCold"],
                "incomplete cold audit")
        samples.append(row)
        print("proof", i + 1, row, file=sys.stderr, flush=True)

    # Warm helpers re-use initialized cryptography. Each check recomputes all
    # signatures and Merkle nodes, or verifies a fresh proof and public inputs.
    with hashing() as compute:
        for i in range(-1, args.repeats):
            pins = cases[max(0, i) % len(cases)][2]
            start = perf_counter_ns()
            direct.check_log(pins["config"], pins["signers"], pins["log"], compute)
            if i >= 0:
                samples[i]["logWarm"] = elapsed(start)
    vk = args.keys / "committee-direct.vkey.json"
    warm = json.loads(subprocess.check_output(["node", helper, vk], input=encode(proofs)))
    for sample, duration in zip(samples, warm.pop("times"), strict=True):
        sample["verifyWarm"] = duration
    return dict(stage="protocol", policy="members-3", workload="concentrated",
                active=len(snapshot["members"]), enrolled=len(enrolled),
                verificationKeySha256=hashlib.sha256(vk.read_bytes()).hexdigest(),
                certifiedEnrollmentSessions=len(cases), proofSamples=len(samples),
                enrollmentRowsMs=enrollment, proofRowsMs=samples,
                summaryMs={**margins(samples), **margins(enrollment)},
                serializationRowsBytes=sizes, summaryBytes=margins(sizes),
                verifierWarmupMs=warm.pop("first"), **warm)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("native", "protocol"))
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--signed", type=Path, default=SIGNED)
    parser.add_argument("--keys", type=Path)
    parser.add_argument("--repeats", type=int, default=30)
    args = parser.parse_args()
    require(args.repeats >= 2, "need at least two samples")
    data = dict(system=environment(args.native), repeats=args.repeats)
    data.update(native_stages(args) if args.stage == "native" else protocol_stages(args))
    print(json.dumps(data, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
