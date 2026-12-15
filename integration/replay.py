"""Replay the controlled, historical SCION-to-Groth16 experiment."""

import argparse
import json
from itertools import combinations
from pathlib import Path
from platform import machine, python_version
import shutil
import statistics
import subprocess
import tempfile
from time import perf_counter_ns

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from evidence import as_label, join, message, read_json, require


ROOT = Path(__file__).resolve().parents[1]
CIRCUITS = ROOT / "circuits"
APP = ROOT / "integration" / "fixture"
NATIVE = ROOT / "native" / "fixture"


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def timed(call):
    start = perf_counter_ns()
    result = call()
    return result, (perf_counter_ns() - start) / 1_000_000


def run(args):
    proc = subprocess.run([str(arg) for arg in args], stdout=subprocess.PIPE, text=True)
    if proc.returncode:
        raise RuntimeError("failed command " + Path(args[0]).name + "\n" + proc.stdout[-2500:])
    return proc.stdout


def expect_rejection(args, diagnostic):
    proc = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    require(proc.returncode != 0 and diagnostic in proc.stdout + proc.stderr,
            "negative replay did not reject for the expected reason")


def compatible(sets, count):
    return any(all(sets[i].isdisjoint(sets[j]) for i, j in combinations(group, 2))
               for group in combinations(range(len(sets)), count))


def provider_verdict(snapshot):
    universe = set(snapshot["providers"])
    upper = [universe if r["upper"] is None else set(r["upper"]) for r in snapshot["rows"]]
    return compatible(upper, 4)


def execute(args, private):
    logical = args.profile == "logical"
    app_dir = APP.with_name("fixture-ten") if logical else APP
    native_dir = NATIVE.with_name("fixture-ten") if logical else NATIVE
    source = (read_json(app_dir / "trust.json"), read_json(app_dir / "credentials.json"))
    if not logical:
        batch_inputs = (read_json(app_dir / "batch-trust.json"), read_json(app_dir / "batch-credentials.json"))
    join_stage = "asProjectionJoinMs" if logical else "merkleJoinMs"
    timings = {key: [] for key in ("nativeProcessMs", join_stage,
                                    "plaintextPolicyMs", "verdictSignatureMs", "verdictVerificationMs")}
    if not logical:
        timings["signedBatchJoinMs"] = []
    # The lab owns all roles but deliberately transfers only signed data to
    # the prover. Generate the normalizer key before proving or key setup.
    signer = Ed25519PrivateKey.generate()
    key_path = private / "normalizer.pem"
    key_path.write_bytes(signer.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    key_path.chmod(0o600)
    for _ in range(args.runs):
        native, elapsed = timed(lambda: json.loads(run([args.native, "verify", native_dir / "trust.json",
                                                       native_dir / "bundle.json"])))
        timings["nativeProcessMs"].append(elapsed)
        snapshot, elapsed = timed(lambda: join(*source, native))
        timings[join_stage].append(elapsed)
        if not logical:
            batch, elapsed = timed(lambda: join(*batch_inputs, native))
            timings["signedBatchJoinMs"].append(elapsed)
            require(snapshot["rows"] == batch["rows"], "private credential formats disagree")
        verdict, elapsed = timed(lambda: provider_verdict(snapshot))
        timings["plaintextPolicyMs"].append(elapsed)
        require(verdict, "no surviving four-member witness in this positive replay")
        body = {"epoch": snapshot["epoch"], "scope": snapshot["scope"], "context": snapshot["context"],
                "policy": "four-of-ten/" + args.profile + "/disjoint/v1", "pass": verdict}
        signed, elapsed = timed(lambda: signer.sign(message("verdict", body)))
        timings["verdictSignatureMs"].append(elapsed)
        _, elapsed = timed(lambda: signer.public_key().verify(signed, message("verdict", body)))
        timings["verdictVerificationMs"].append(elapsed)

    roster = source[1]["selection"]["body"]["rows"]
    paths = {p["id"]: p for p in native["paths"]}
    transit = [{as_label(ia) for ia in paths[r["path"]]["ases"][1:-1]} for r in roster]
    max_transit = max(k for k in range(1, 11) if compatible(transit, k))
    all_ases = [{as_label(ia) for ia in paths[r["path"]]["ases"]} for r in roster]
    max_all_ases = max(k for k in range(1, 11) if compatible(all_ases, k))
    control = {}
    if logical:
        bridge = join(read_json(app_dir / "bridge-trust.json"),
                      read_json(app_dir / "bridge-credentials.json"), native)
        require([r["node"] for r in bridge["rows"]] == [r["node"] for r in snapshot["rows"]],
                "control changed enrolled services")
        require(not provider_verdict(bridge), "common-transit control unexpectedly passed")
        for name, rows in [("baseline", snapshot["rows"]), ("sharedBridge", bridge["rows"])]:
            groups = [[set(r["upper"]) for r in four] for four in combinations(rows, 4)]
            control[name + "PassingSubsets"] = sum(compatible(group, 4) for group in groups)
        require(control == {"baselinePassingSubsets": 1, "sharedBridgePassingSubsets": 0},
                "unexpected number of passing four-member subsets")
        unfavorable = bridge
    else:
        # Withhold just one intact opening. Root, roster, paths, issuers,
        # and public time are identical; only the disclosed upper bounds change.
        tree = source[1]["inventory"]
        withheld = {**source[1], "inventory": {**tree, "openings": tree["openings"][1:]}}
        unfavorable = join(source[0], withheld, native)
        require(not provider_verdict(unfavorable), "three gateway disclosures unexpectedly suffice")
    snapshot_path = private / "records.json"
    write_json(snapshot_path, snapshot)
    auth = private / "authorized"
    _, auth_ms = timed(lambda: run(["node", CIRCUITS / "authorize-providers.cjs", snapshot_path, key_path, auth]))
    alternative_path, alt_auth = private / "alternative.json", private / "alternative-authorization"
    write_json(alternative_path, unfavorable)
    run(["node", CIRCUITS / "authorize-providers.cjs", alternative_path, key_path, alt_auth])
    key_path.unlink()
    setup = private / "keys"
    _, setup_ms = timed(lambda: run(["node", CIRCUITS / "setup-providers.cjs", setup]))
    # Keep an independent verifier copy before the prover starts.
    pins, vk = private / "auditor-pins.json", private / "auditor-vk.json"
    shutil.copyfile(auth / "pins.json", pins)
    shutil.copyfile(setup / "vkey.json", vk)
    receipt = private / "proof"
    log = run(["node", CIRCUITS / "providers-demo.cjs", "--snapshot", snapshot_path,
               "--authorization", auth / "authorization.json", "--setup", setup,
               "--out", receipt, "--runs", args.runs])
    proof_stats = json.loads(log.strip().splitlines()[-1])
    require(proof_stats["status"] == "verified", "proving did not finish")
    run(["node", CIRCUITS / "verify-providers.cjs", pins, receipt / "proof.json", vk])
    expect_rejection(["node", CIRCUITS / "verify-providers.cjs", alt_auth / "pins.json", receipt / "proof.json", vk],
                     "Provider proof rejected")
    expect_rejection(["node", CIRCUITS / "providers-demo.cjs", "--snapshot", alternative_path,
                      "--authorization", alt_auth / "authorization.json", "--setup", setup],
                     "No four disjoint upper envelopes")
    cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")), machine())
    report = {
        "profile": source[0]["inventory_format"], "auditEpoch": native["epoch"],
        "hardware": cpu, "architecture": machine(), "python": python_version(),
        "node": run(["node", "--version"]).strip(), "runs": args.runs,
        "members": len(roster), "distinctDirectedPaths": len({r["path"] for r in roster}),
        "merkleOpenings": 0 if logical else len(source[1]["inventory"]["openings"]),
        "namespaceSize": len(snapshot["providers"]), "certifiedFourPairwiseDisjoint": verdict,
        "maximumPairwiseEndpointInclusiveAsDisjointMembers": max_all_ases,
        "maximumPairwiseTransitAsDisjointMembers": max_transit,
        "shortestValiditySecondsAtAudit": min(
            min(path["expires"] for path in paths.values()),
            *(env["body"]["end"] for env in source[1].values())) - native["epoch"],
        "stageSamplesMs": timings, "stageMediansMs": {k: statistics.median(v) for k, v in timings.items()},
        "routeSelectionControl": control, "alternativeCertificateRejected": True,
        "alternativeWitnessUnavailable": True,
        "authorizationProcessMs": auth_ms, "setupProcessMs": setup_ms, "groth16": proof_stats,
    }
    # Only publish outputs after all validations. Keep private witnesses and
    # proving secrets in the temporary working directory.
    args.output.mkdir(parents=True, exist_ok=False)
    for src, name in [(pins, "pins.json"), (vk, "vkey.json"), (receipt / "proof.json", "proof.json")]:
        shutil.copyfile(src, args.output / name)
    write_json(args.output / "summary.json", report)
    print(json.dumps({"status": "verified", "samples": args.runs, "output": str(args.output)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", required=True, type=Path, help="compiled scion-evidence verifier")
    parser.add_argument("--output", required=True, type=Path, help="new directory for public outputs")
    parser.add_argument("--profile", choices=("gateway", "logical"), default="gateway")
    parser.add_argument("--runs", type=int, default=10)
    args = parser.parse_args()
    if not 1 <= args.runs <= 100 or args.output.exists():
        parser.error("choose a new output directory and between 1 and 100 runs")
    with tempfile.TemporaryDirectory(prefix="zk-scion-replay-") as work:
        execute(args, Path(work))


if __name__ == "__main__":
    main()
