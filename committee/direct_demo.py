"""Offline validator-to-TEE experiment with encrypted native SCION submissions."""
import argparse
from pathlib import Path
import secrets
from time import perf_counter

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .chains import example, normalize
from .demo import NATIVE, ROUND, beacon, catalog, load
from .direct import DirectStub, native_paths, verify_direct
from .endorsements import public
from .registration import PublicLog, configuration, hashing, submit
from .selection import BENCHMARK, STRICT, chosen_policy, encode, policy_options, require


class Fixture:
    """Prepare local client inputs. No plaintext passes to the log or policy owner."""
    def __init__(self, native):
        self.native = native
        self.trust = load(NATIVE / "trust.json")
        self.bundle = load(NATIVE / "bundle.json")
        self.paths = {p["id"]: p for p in catalog()["paths"]}
        self.labels = sorted({ia.split("-", 1)[1] for p in self.paths.values() for ia in p["ases"]})
        self.window = [self.trust["epoch"], self.trust["epoch"] + 300]
        self.names = load(NATIVE / "selections.json")
        self.segments = {}
        # Fixture preparation indexes the unordered signed segments. The
        # receiver verifies each actual submission again after decryption.
        for segment in self.bundle["core_segments_proto"]:
            part = dict(self.bundle, core_segments_proto=[segment])
            path, = native_paths(native, NATIVE / "trust.json", self.trust, part)
            require(path == self.paths[path["id"]], "unexpected local fixture")
            self.segments[path["id"]] = segment
        require(set(self.segments) == set(self.paths), "incomplete signed fixture")

    def client_input(self, route, shared=False, backup=False):
        names = [self.names["shared_bridge" if shared else "baseline"][route]]
        if backup:
            names.append(self.names["shared_bridge"][route])
        paths = [self.paths[name] for name in names]
        bundle = dict(self.bundle, core_segments_proto=[self.segments[name] for name in names])
        return dict(routes=names, attachment=paths[0]["src"], bundle=bundle), paths


def assignment(snapshot, count):
    require(0 <= count <= min(len(snapshot["members"]), 1024), "invalid enrollment count")
    return {snapshot["members"][i * len(snapshot["members"]) // count]["key"]:
            (i % 4 if i % 100 < 88 else 4 + i % 6) for i in range(count)}


def prepare(snapshot, fixture, keys, enrolled, *, policy=BENCHMARK, shared=False,
            backup=False, round_id=ROUND, filter_before_close=False):
    require(not (shared and backup), "choose either the shared route or both routes")
    # Independent ephemeral Ed25519 delegations model authenticated
    # registration keys for the synthetic checkpoint identifiers.
    clients = {key: Ed25519PrivateKey.generate() for key in enrolled}
    signers = {key: public(client) for key, client in clients.items()}
    attestor = Ed25519PrivateKey.generate()
    nonce = secrets.token_hex(32)
    stub = DirectStub(snapshot, policy, keys, signers, attestor, nonce, fixture.labels,
                      NATIVE / "trust.json", fixture.window, round_id, fixture.native)
    config = configuration(snapshot, policy, keys, signers, public(attestor),
                           stub.parameters()["key"], nonce, fixture.labels,
                           fixture.trust, fixture.window, round_id)
    require(config == stub.parameters(), "unexpected service configuration")
    submissions = []
    # The simulation amortizes Poseidon initialization over local client calls.
    # No client receives another's records or the log's private data.
    with hashing() as compute:
        for key, client in clients.items():
            record, paths = fixture.client_input(enrolled[key], shared, backup)
            challenge = secrets.token_hex(32)
            entry, ciphertext = submit(key, client, record, paths, config, stub.quote(challenge),
                                       challenge, compute)
            submissions.append((entry, ciphertext))
    if filter_before_close:
        published, quote = stub.admit(submissions)
    else:
        # The full-log benchmark measures a complete batch of valid submissions.
        log = PublicLog(config, signers)
        for entry, _ in submissions:
            log.add(entry)
        published = log.close()
        quote = stub.close(published, [msg for _, msg in reversed(submissions)])
    pins = dict(config=config, signers=signers, log=published, quote=quote)
    return pins, stub


def run(snapshot, fixture, keys, eligible=100, *, policy=BENCHMARK, shared=False, backup=False):
    enrolled = assignment(snapshot, eligible)
    start = perf_counter()
    pins, stub = prepare(snapshot, fixture, keys, enrolled, policy=policy,
                         shared=shared, backup=backup)
    closed = perf_counter()
    pins["beacon"] = beacon()
    receipt = stub.issue(pins["beacon"])
    issued = perf_counter()
    tier = verify_direct(snapshot, pins, receipt, fixture.window[0], keys,
                         policy=policy, require_compliance=False)
    end = perf_counter()
    info = dict(chain=snapshot["chain"], active=len(snapshot["members"]), enrolled=eligible,
                tier=tier, verifiedGroth16Proofs=int(tier == STRICT), softwareStub=True,
                enrollmentMs=round((closed - start) * 1000, 3),
                issuanceMs=round((issued - closed) * 1000, 3),
                verificationMs=round((end - issued) * 1000, 3))
    return pins, receipt, info


def save(folder, pins, receipt):
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, value in [("pins", pins), ("receipt", receipt)]:
        (folder / f"{name}.json").write_bytes(encode(value) + b"\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", required=True, choices=["ethereum", "solana", "sui"])
    parser.add_argument("--native", required=True, type=Path, help="native SCION verifier")
    parser.add_argument("--keys", required=True, type=Path, help="committee-direct proving keys")
    parser.add_argument("--out", type=Path, help="new directory for public log, pins and receipt")
    parser.add_argument("--eligible", type=int, default=100)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--shared", action="store_true", help="use only the shared bridge")
    mode.add_argument("--backup", action="store_true", help="authorize both routes per key")
    policy_options(parser)
    args = parser.parse_args()
    snapshot = normalize(example(args.chain))
    result = run(snapshot, Fixture(args.native), args.keys, args.eligible,
                 policy=chosen_policy(args), shared=args.shared, backup=args.backup)
    pins, receipt, info = result
    if args.out:
        save(args.out, pins, receipt)
    print(encode(info).decode())


if __name__ == "__main__":
    main()
