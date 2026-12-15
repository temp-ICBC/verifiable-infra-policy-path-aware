"""Differential test of the evidence relation on ten synthetic validators.

Use two incompatible directories. The expected one violates the policy.
The second describes a qualifying assignment for the very same public keys.
Check whether each verifier notices when the service certifies the latter.
"""

import argparse
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import secrets
from subprocess import CalledProcessError
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .chains import example, normalize
from .demo import ROUND, beacon, catalog, enrollment, load
from .endorsements import descriptor, issue, public, verify_endorsement
from .selection import STRICT, VERSION, encode, freeze, passes, require, bounded_exposure, disjoint_group
from .service import SoftwareStub, bridge, statement, verify_lab


def fixture(case):
    snapshot = normalize(example("ethereum", 10))
    report = catalog()
    honest = enrollment(snapshot, report, 10)
    _, passing = freeze(snapshot, honest[0], honest[1], report, honest[2], honest[3])
    # Falsify exactly one policy condition in each signed enrollment.
    # All registrations use genuine paths from the verified laboratory catalog.
    batch, registrar, salts, window = enrollment(snapshot, report, 10, balanced=True)
    signer = Ed25519PrivateKey.from_private_bytes(sha256(b"AS-control-lab-only").digest())
    records = batch["body"]["records"]
    if case == "exposure":
        # Five keys on path one, still covering all four disjoint paths.
        mapping = [0, 1, 2, 3, 0, 0, 0, 0, 1, 2]
    else:
        # Eliminate one of the four distinguished paths without breaking the cap.
        mapping = [8, 1, 2, 3, 4, 5, 6, 7, 8, 9]
    batch["body"]["records"] = [dict(records[j], key=row["key"])
                                  for row, j in zip(records, mapping, strict=True)]
    batch["signature"] = signer.sign(encode([VERSION, "enrollment", batch["body"]])).hex()
    registrar = public(signer)
    params = snapshot, batch, registrar, report, salts, window
    frozen, enrolled = freeze(*params)
    require(passes(passing) and not passes(enrolled), "invalid differential control")
    require(bounded_exposure(enrolled) == (case == "quartet")
            and disjoint_group(enrolled) == (case == "exposure"), "confounded control")
    maximum = max(sum(c.weight for c in enrolled if c.upper & (1 << j)) for j in range(16))
    total = sum(c.weight for c in enrolled)
    expected = {"exposure": 159, "quartet": 124}[case]
    require(maximum * 311 == total * expected, "different control exposure")
    require([c.key for c in passing] == [c.key for c in enrolled], "different keys")
    return params, frozen, enrolled, passing


def presentation(case, mode, keys):
    params, frozen, enrolled, passing = fixture(case)
    directory = descriptor(frozen, ROUND)
    ids = [c.key for c in enrolled]
    evidence = None
    pins = {}
    if mode == "authenticated":
        evidence = issue(directory, ids, [c.upper for c in enrolled])
        pins["applicationKey"] = evidence.application_key
    service = SoftwareStub(*params, ROUND, secrets.token_hex(32), keys,
                           unbound=mode == "unbound", evidence=evidence)
    pins.update(anchor=service.anchor(), beacon=beacon())
    sample = {"pins": pins}
    # Keep the actual service key, pinned anchor, weights and proof context.
    # Construct an internally valid proof using an alternate application tree.
    if evidence is not None:
        alternate = issue(directory, ids, [c.upper for c in passing])
        field = "routeRoot"
        sample["alternateRoot"] = alternate.certificate["root"]
        service._roots[field] = sample["alternateRoot"]
        for key in ids:
            evidence.openings[key] = alternate.openings[key]
    submitted = [replace(c, upper=p.upper)
                 for c, p in zip(enrolled, passing, strict=True)]
    with patch("committee.service.select", return_value=(STRICT, submitted)):
        sample["receipt"] = service.issue(pins["beacon"])
    return sample


def check(case, mode, keys, sample):
    params, frozen, enrolled, _ = fixture(case)
    snapshot, _, _, report, _, _ = params
    pins, receipt = sample["pins"], sample["receipt"]
    anchor = pins["anchor"]
    require(anchor["snapshot"] == frozen and pins["beacon"] == beacon(), "changed source context")
    require(receipt["body"]["result"]["keys"] == [c.key for c in enrolled], "changed committee")
    if mode != "authenticated":
        verify_lab(snapshot, pins, receipt, report["epoch"], keys, unbound=mode == "unbound")
        return "accepted"
    roots = verify_endorsement(descriptor(frozen, ROUND), anchor["certificate"], pins["applicationKey"])
    field = "routeRoot"
    require(roots[field] != sample["alternateRoot"], "missing alternate root")
    roots[field] = sample["alternateRoot"]
    result = receipt["body"]["result"]
    alternate = statement(anchor, beacon(), result, {c.key: c.weight for c in enrolled})
    # Positive control at the raw proof layer. No alternate root is supplied
    # to the actual verifier. An invalid outer signature fails this test.
    bridge(keys, {**alternate, **roots}, receipt["body"]["proof"])
    try:
        verify_lab(snapshot, pins, receipt, report["epoch"], keys)
    except CalledProcessError as error:
        if (error.returncode == 1 and error.cmd[2] == "verify"
                and error.stderr.strip() == b"committee-policy rejected"):
            return "rejected"
        raise
    raise AssertionError("an alternate directory passed verification")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keys", required=True, type=Path)
    parser.add_argument("--unbound-keys", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    if args.out:
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for case in ("exposure", "quartet"):
        for profile, keys in (("signed", None), ("unbound", args.unbound_keys),
                              ("authenticated", args.keys)):
            file = (args.out or args.verify) / (case + "-" + profile + ".json")
            sample = presentation(case, profile, keys) if args.out else load(file)
            outcome = check(case, profile, keys, sample)
            if args.out:
                file.write_bytes(encode(sample) + b"\n")
            print(f"{case} substitution, {profile} verifier: {outcome}")


if __name__ == "__main__":
    main()
