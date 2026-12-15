"""Issue a controlled ten-service fixture for a verified four-source route set.

No private signing key is serialized. Each invocation represents a new
enrollment and generates a new relying-party configuration.
"""

import argparse
from pathlib import Path
import secrets

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from evidence import PROFILE, ROLES, as_label, digest, encode, join, message, read_json, require
from merkle_inventory import issue_tree


def public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def fixture(native, *, shared=False, selections=None):
    # One directed route per distinct origin. Selection is deterministic in
    # the path descriptors and independent of the four hidden proof positions.
    by_src = {}
    for path in sorted(native["paths"], key=lambda p: p["id"]):
        by_src.setdefault(path["src"], path)
    require(len(by_src) >= 4, "controlled four-origin profile needs four verified origins")
    routes = [by_src[src] for src in sorted(by_src)[:4]]
    epoch = native["epoch"]
    scope = "testbed/gateway-access"
    providers = ["access-A", "access-B", "access-C", "access-D", "shared-X"]
    logical = selections is not None
    roles = ("selection", "enrollment") if logical else ROLES
    if logical:
        lookup = {p["id"]: p for p in native["paths"]}
        ids = selections["baseline"]
        alternates = selections["shared_bridge"]
        require(len(ids) == len(alternates) == 10 and len(set(ids + alternates)) == 20,
                "expected two distinct ten-route selections")
        routes = [lookup[identifier] for identifier in ids]
        for p, alt in zip(routes, alternates):
            require((p["src"], p["dst"]) == (lookup[alt]["src"], lookup[alt]["dst"]),
                    "control changed source or destination")
        providers = sorted({as_label(ia) for p in native["paths"] for ia in p["ases"]})
        scope = "testbed/selected-logical-as"
    keys = {role: Ed25519PrivateKey.generate() for role in roles}
    rows = {role: [] for role in roles}
    for i in range(10):
        route = routes[i % len(routes)]
        service = Ed25519PrivateKey.generate()
        node = public(service)
        binding = {"scope": scope, "epoch": epoch, "node": node, "attachment": route["src"]}
        possession = service.sign(message("possession", binding)).hex()
        rows["enrollment"].append({"node": node, "attachment": route["src"], "possession": possession})
        rows["selection"].append({"node": node, "path": route["id"]})
        if logical:
            continue
        # These are controlled assertions about local gateway access only.
        # Six rows are unknown and expand to the entire five-provider universe.
        upper = [providers[i % 4]] if i in (0, 3, 6, 9) else None
        if shared:
            upper = [providers[i % 4], "shared-X"]
        rows["inventory"].append({"node": node, "path": route["id"], "upper": upper})
    bundle = {}
    current = {}
    for role in roles:
        body = {"scope": scope, "start": epoch, "end": epoch + 300,
                "salt": secrets.token_hex(32), "rows": rows[role]}
        current[role] = digest(role, body)
        bundle[role] = {"body": body, "signature": keys[role].sign(message(role, body)).hex()}
    trust = {"profile": PROFILE, "scope": scope, "epoch": epoch, "providers": providers,
             "keys": {role: public(keys[role]) for role in roles}, "current": current,
             "roots": native["roots"], "inventory_format": "signed-batch"}
    if logical:
        trust["inventory_format"] = "native-as-sequence/v1"
        join(trust, bundle, native)
        control = {**bundle["selection"]["body"], "salt": secrets.token_hex(32),
                   "rows": [{"node": r["node"], "path": p}
                            for r, p in zip(rows["selection"], alternates)]}
        alternative = {**bundle, "selection": {"body": control, "signature":
                       keys["selection"].sign(message("selection", control)).hex()}}
        control_trust = {**trust, "current": {**current, "selection": digest("selection", control)}}
        join(control_trust, alternative, native)
        return {"trust": trust, "credentials": bundle,
                "bridge-trust": control_trust, "bridge-credentials": alternative}
    baseline = join(trust, bundle, native)
    root, openings = issue_tree(rows["inventory"], encode)
    header = {"scope": scope, "start": epoch, "end": epoch + 300, "salt": secrets.token_hex(32),
              "root": root, "selection": current["selection"], "providers": providers}
    tree_bundle = {**bundle, "inventory": {"body": header,
                   "signature": keys["inventory"].sign(message("inventory-tree", header)).hex(),
                   "openings": [o for o in openings if o["row"]["upper"] is not None]}}
    tree_trust = {**trust, "inventory_format": "merkle-16/v1",
                  "current": {**current, "inventory": digest("inventory-tree", header)}}
    selective = join(tree_trust, tree_bundle, native)
    require(selective["rows"] == baseline["rows"], "encoding variants disagree")
    return {"trust": tree_trust, "credentials": tree_bundle,
            "batch-trust": trust, "batch-credentials": bundle}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--selections", type=Path, help="native-AS baseline and bridge route choices")
    args = parser.parse_args()
    issued = fixture(read_json(args.native), selections=read_json(args.selections) if args.selections else None)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, value in issued.items():
        (args.output / (name + ".json")).write_bytes(encode(value) + b"\n")


if __name__ == "__main__":
    main()
