"""Run offline fixtures or verify an archived laboratory presentation."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import secrets
import subprocess
from time import perf_counter

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .chains import example, normalize
from .endorsements import issue_for_snapshot
from .selection import (BENCHMARK, VERSION, checkpoint, chosen_policy, digest, encode, freeze,
                        policy_options, require, select)
from .service import ROOT, SoftwareStub, public, verify_lab

NATIVE = ROOT / "native" / "fixture-ten"
REPORT_HASH = "b7269beb52e961f27e9cf54d1d7fcafd06fcde63c730fb9a55f1e8eff40389db"
ROUND = 43


def load(path):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON key")
        return obj
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique)


def catalog(native=None):
    cache = NATIVE / "verified.json"
    require(sha256(cache.read_bytes()).hexdigest() == REPORT_HASH, "unexpected lab catalog")
    report = load(cache)
    if native:
        output = subprocess.check_output([native, "verify", NATIVE / "trust.json", NATIVE / "bundle.json"])
        require(json.loads(output) == report, "different native replay")
    return report


def enrollment(snapshot, report, eligible=100, shared=False, *, balanced=False):
    """Assign synthetic validator keys to authenticated laboratory paths."""
    registry = Ed25519PrivateKey.from_private_bytes(sha256(b"public-test-registrar").digest())
    window = [report["epoch"], report["epoch"] + 300]
    names = load(NATIVE / "selections.json")["shared_bridge" if shared else "baseline"]
    paths = {p["id"]: p for p in report["paths"]}
    members = snapshot["members"]
    require(0 <= eligible <= len(members), "invalid eligible count")
    slots = {i * len(members) // eligible: i for i in range(eligible)}
    records = []
    for pos, member in enumerate(members):
        key = member["key"]
        if pos not in slots:
            records.append({"key": key, "status": "absent"})
            continue
        i = slots[pos]
        # In each block of 100, 88 use four disjoint routes and 12 use six others.
        offset = i % 100
        route = offset % 4 if offset < 88 else 4 + offset % 6
        if balanced:
            # Each of the ten routes gets ten enrollees.
            route = (offset + offset // 10) % 10
        path = paths[names[route]]
        records.append(dict(key=key, path=path["id"], attachment=path["src"],
                            start=window[0], end=window[1]))
    body = dict(checkpoint=checkpoint(snapshot), window=window, records=records)
    batch = {"body": body, "signature": registry.sign(encode([VERSION, "enrollment", body])).hex()}
    # Published fixture salts allow exact replay of the selection experiment.
    salts = [digest("public-test-salt", [body["checkpoint"]["activeRoot"], i])
             for i in range(len(members))]
    return batch, public(registry), salts, window


def beacon(round_id=ROUND):
    return {"round": round_id, "value": digest("public-test-beacon", round_id)}


def run(snapshot, report, eligible=100, shared=False, keys=None, *,
        unbound=False, preparation=None, policy=BENCHMARK):
    batch, issuer, salts, window = enrollment(snapshot, report, eligible, shared)
    evidence = None
    pins = {}
    if keys is not None and not unbound:
        started = perf_counter()
        evidence = issue_for_snapshot(snapshot, batch, issuer, report, salts, window, ROUND,
                                      policy=policy)
        if preparation is not None:
            preparation.append(perf_counter() - started)
        # Provision independently of the service and its receipt.
        pins["applicationKey"] = evidence.application_key
    stub = SoftwareStub(snapshot, batch, issuer, report, salts, window,
                        ROUND, secrets.token_hex(32), keys, unbound=unbound, evidence=evidence,
                        policy=policy)
    pins["anchor"] = stub.anchor()
    if evidence is not None:
        require(pins["anchor"]["certificate"] == evidence.certificate, "wrong published roots")
    pins["beacon"] = beacon()
    return pins, stub.issue(pins["beacon"])


def replay_selection(snapshot, report, pins, receipt, eligible=100, shared=False, *,
                     policy=BENCHMARK):
    """Reconstruct the public fixture independently of the stub. Requires the private rows."""
    batch, issuer, salts, window = enrollment(snapshot, report, eligible, shared)
    frozen, pool = freeze(snapshot, batch, issuer, report, salts, window, policy=policy)
    require(pins["anchor"]["snapshot"] == frozen and pins["beacon"] == beacon(),
            "unexpected lab directory or beacon")
    tier, members = select(pool, frozen, beacon(), policy=policy)
    result = receipt["body"]["result"]
    require(tier == result["tier"] and [m.key for m in members] == result["keys"],
            "different selection under the lab inputs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--chain", choices=["ethereum", "solana", "sui"])
    source.add_argument("--snapshot", type=Path, help="offline chain projection, network records remain synthetic")
    proof = parser.add_mutually_exclusive_group()
    proof.add_argument("--keys", type=Path, help="use one Groth16 proof of both policies")
    proof.add_argument("--unbound-keys", type=Path, help="use the unauthenticated-input baseline")
    parser.add_argument("--native", type=Path, help="replay signed SCION fixture with the native verifier")
    parser.add_argument("--eligible", type=int, default=100)
    parser.add_argument("--shared", action="store_true", help="force the common-transit control")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--out", type=Path)
    action.add_argument("--verify", type=Path, help="offline lab audit at the pinned historical instant")
    parser.add_argument("--require-diversity", action="store_true",
                        help="reject fallback or no committee (use --keys to verify the proof)")
    policy_options(parser)
    args = parser.parse_args()
    policy = chosen_policy(args)
    unbound = args.unbound_keys is not None
    keys = args.unbound_keys or args.keys
    snapshot = normalize(example(args.chain) if args.chain else load(args.snapshot))
    report = catalog(args.native)
    if args.verify:
        pins = load(args.verify / "pins.json")
        receipt = load(args.verify / "receipt.json")
    else:
        pins, receipt = run(snapshot, report, args.eligible, args.shared, keys, unbound=unbound,
                            policy=policy)
    replay_selection(snapshot, report, pins, receipt, args.eligible, args.shared, policy=policy)
    frozen = pins["anchor"]["snapshot"]
    tier = verify_lab(snapshot, pins, receipt, report["epoch"], keys, args.require_diversity,
                      unbound=unbound, policy=policy)
    if args.out:
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        for filename, data in [("pins.json", pins), ("receipt.json", receipt)]:
            (args.out / filename).write_bytes(encode(data) + b"\n")
    result = receipt["body"]["result"]
    print(json.dumps({"chain": frozen["chain"], "targetEpoch": frozen["target"],
                      "active": frozen["activeCount"], "eligible": frozen["eligibleCount"],
                      "unit": policy.unit, "limit": policy.limit,
                      "selected": len(result["keys"]), "tier": tier,
                      "softwareStub": True, "simulatedExchanges": result["exchanges"],
                      "authenticatedPolicyProof": bool(args.keys and receipt["body"]["proof"]),
                      "verifiedGroth16Proofs": 1 if receipt["body"]["proof"] else 0}))


if __name__ == "__main__":
    main()
