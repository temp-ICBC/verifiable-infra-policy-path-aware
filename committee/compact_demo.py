"""Generate and independently verify signed-row audits for a named committee."""
import argparse
from pathlib import Path
import secrets

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import compact
from .chains import example, normalize
from .delegation import check_delegations, delegate
from .demo import NATIVE, ROUND, load
from .direct import DirectStub
from .direct_boundaries import synthetic_checkpoint
from .direct_demo import Fixture
from .endorsements import public
from .finality import ApplicationLedger
from .first import POLICY
from .registration import hashing, submit
from .selection import encode, require

HERE = Path(__file__).parent / "recorded"


def generate(native, keys, folder):
    fixture = Fixture(native)
    raw, nodes = synthetic_checkpoint(102)
    snapshot = normalize(raw)
    clients = {key: Ed25519PrivateKey.generate() for key in nodes}
    signers = {key: public(client) for key, client in clients.items()}
    service = DirectStub(snapshot, POLICY, keys, signers, Ed25519PrivateKey.generate(),
                         secrets.token_hex(32), fixture.labels, NATIVE / "trust.json",
                         fixture.window, ROUND, native)
    config = service.parameters()
    certificates = [delegate(config, node, signers[key]) for key, node in nodes.items()]
    signers = check_delegations(snapshot, config, certificates)
    selected = list(nodes)[:10]
    pairs = []
    with hashing() as compute:
        for i, (key, client) in enumerate(clients.items()):
            if i == 101:  # no submission
                continue
            record, paths = fixture.client_input(i % 10, backup=i == 100)
            challenge = secrets.token_hex(32)
            # The 101st validator claims only its primary despite submitting a backup.
            pairs.append(submit(key, client, record, paths[:1], config, service.quote(challenge),
                                challenge, compute))
    log, _ = service.admit([pairs[-1], *pairs[:-1], pairs[0]])
    require({e["key"] for e in log["entries"]} == set(list(nodes)[:100]), "admission error")
    pins = dict(config=config, log=log, signers=signers)
    header, rows = compact.finalize(ApplicationLedger(), snapshot, pins, POLICY, keys, ROUND-1)
    receipt = compact.prove_named(service, header, rows, selected)
    compact.verify_named(header, selected, receipt, fixture.window[0], keys, POLICY)
    folder.mkdir(exist_ok=True, parents=True)
    for name, value in [("header", header), ("committee", selected), ("audit", receipt)]:
        (folder / (name + ".json")).write_bytes(encode(value) + b"\n")


def replay(folder, keys):
    header = load(folder / "header.json")
    selected = load(folder / "committee.json")
    receipt = load(folder / "audit.json")
    compact.verify_named(header, selected, receipt, header["config"]["window"][0], keys, POLICY)
    summary("Named", receipt["bundle"])
    # The archived election is an independent full-log reference. Derive a
    # compact view with the identical pins and validate the original proof.
    first = HERE / "first" / "repeated"
    pins = load(first / "pins.json")
    snapshot = normalize(example(pins["config"]["chain"]))
    header, rows = compact.finalize(ApplicationLedger(), snapshot, pins, POLICY, first, ROUND-1)
    beacon = pins["beacon"]
    indices = compact.draw_indices(header, beacon)
    bundle = compact.opening(header, rows, {i for group in indices for i in group})
    compact.verify_first(header, beacon, bundle, load(first / "receipt.json"),
                         header["config"]["window"][0], first, POLICY)
    summary("Election", bundle)


def summary(label, bundle):
    print(label, len(bundle["rows"]), "rows,", len(bundle["siblings"]), "siblings,",
          len(encode(bundle)), "bundle bytes")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--folder", type=Path, default=HERE / "compact")
    p.add_argument("--keys", type=Path, default=HERE / "direct" / "keys")
    p.add_argument("--generate", type=Path, metavar="SCION_EVIDENCE")
    args = p.parse_args()
    if args.generate:
        generate(args.generate, args.keys, args.folder)
    replay(args.folder, args.keys)
