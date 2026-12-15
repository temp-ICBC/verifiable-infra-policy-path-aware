"""Join an authenticated selector and provider inventory to replayed SCION paths.

Inputs are local private-prover material. Trust configuration is installed by
the relying party. File parsing is deliberately strict for this fixed profile.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
if __package__:
    from .merkle_inventory import root_from
else:
    from merkle_inventory import root_from


PROFILE = "scion-private-gateway-access/v1"
ROLES = ("selection", "enrollment", "inventory")
HEX32 = re.compile(r"[0-9a-f]{64}")
HEX64 = re.compile(r"[0-9a-f]{128}")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_json(path):
    def distinct(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=distinct)


def encode(value):
    # The application schema accepts ASCII keys and values, integral times,
    # and arrays. No floats or implementation-specific binary encodings.
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def message(role, payload):
    return (PROFILE + "/" + role).encode("ascii") + b"\0" + encode(payload)


def digest(role, payload):
    return hashlib.sha256(message(role, payload)).hexdigest()


def fields(obj, *names):
    require(type(obj) is dict and set(obj) == set(names), "incorrect fields: " + ", ".join(names))


def hex32(value):
    return type(value) is str and HEX32.fullmatch(value) is not None


def verify_signature(key, role, body, signature):
    require(hex32(key) and type(signature) is str and HEX64.fullmatch(signature),
            "malformed public key or signature")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
        bytes.fromhex(signature), message(role, body))


def valid_epoch(value):
    return type(value) is int and 0 <= value < 2**64


def current_body(role, env, trust, authority):
    body = env["body"]
    require(body["scope"] == trust["scope"] and hex32(body["salt"]), "invalid credential scope or salt")
    require(valid_epoch(body["start"]) and valid_epoch(body["end"]) and
            body["start"] <= trust["epoch"] < body["end"], role + " outside validity")
    verify_signature(trust["keys"][authority], role, body, env["signature"])
    require(digest(role, body) == trust["current"][authority], role + " differs from pinned snapshot")
    return body


def verify_batch(role, env, trust):
    fields(env, "body", "signature")
    fields(env["body"], "scope", "start", "end", "salt", "rows")
    body = current_body(role, env, trust, role)
    require(type(body["rows"]) is list and len(body["rows"]) == 10, role + " needs ten rows")
    for row in body["rows"]:
        require(type(row) is dict and hex32(row.get("node")), "invalid enrolled service key")
    require(len({row["node"] for row in body["rows"]}) == 10, role + " repeats a service key")
    return body["rows"]


def verify_inventory(env, trust, selected):
    if trust["inventory_format"] == "signed-batch":
        return {r["node"]: r for r in verify_batch("inventory", env, trust)}
    require(trust["inventory_format"] == "merkle-16/v1", "unsupported inventory format")
    fields(env, "body", "signature", "openings")
    fields(env["body"], "scope", "start", "end", "salt", "root", "selection", "providers")
    body = current_body("inventory-tree", env, trust, "inventory")
    require(body["selection"] == trust["current"]["selection"] and
            body["providers"] == trust["providers"] and hex32(body["root"]), "invalid inventory header")
    require(type(env["openings"]) is list and len(env["openings"]) <= 10, "invalid opening count")
    # Omitting a row enlarges its upper bound to the entire signed namespace.
    # This interface only authorizes positive disjointness presentations.
    inventory = {r["node"]: {"node": r["node"], "path": r["path"], "upper": None} for r in selected}
    seen = set()
    for opening in env["openings"]:
        fields(opening, "slot", "salt", "row", "siblings")
        slot, row, siblings = opening["slot"], opening["row"], opening["siblings"]
        require(type(slot) is int and 0 <= slot < 10 and slot not in seen, "invalid or repeated leaf slot")
        seen.add(slot)
        fields(row, "node", "path", "upper")
        require(row["node"] == selected[slot]["node"] and row["path"] == selected[slot]["path"],
                "opening does not describe this signed selection slot")
        require(hex32(opening["salt"]) and type(siblings) is list and len(siblings) == 4 and
                all(hex32(s) for s in siblings), "malformed inclusion proof")
        require(root_from(slot, opening["salt"], row, siblings, encode) == body["root"],
                "inventory inclusion proof failed")
        inventory[row["node"]] = row
    return inventory


def as_label(ia):
    # The reference path verifier emits canonical ISD-AS identifiers. The
    # logical profile compares 48-bit AS numbers across both authorized ISDs.
    _, asn = ia.split("-", 1)
    if ":" in asn:
        groups = asn.split(":")
        require(len(groups) == 3 and all(re.fullmatch(r"[0-9a-f]{1,4}", g) for g in groups),
                "invalid AS number in native output")
        value = int("".join(g.zfill(4) for g in groups), 16)
    else:
        require(re.fullmatch(r"[0-9]{1,10}", asn) and int(asn) < 2**32, "invalid decimal AS number")
        value = int(asn)
    return f"as-{value:012x}"


def join(trust, bundle, native):
    fields(trust, "profile", "scope", "epoch", "providers", "keys", "current", "roots", "inventory_format")
    logical = trust["inventory_format"] == "native-as-sequence/v1"
    roles = ("selection", "enrollment") if logical else ROLES
    fields(bundle, *roles)
    fields(trust["keys"], *roles)
    fields(trust["current"], *roles)
    require(trust["profile"] == PROFILE and valid_epoch(trust["epoch"]), "unknown profile or audit time")
    require(type(trust["scope"]) is str and re.fullmatch(r"[A-Za-z0-9._/-]{1,128}", trust["scope"]),
            "invalid application scope")
    require(all(hex32(k) for k in trust["keys"].values()) and len(set(trust["keys"].values())) == len(roles),
            "invalid or repeated issuer key")
    providers = trust["providers"]
    require(type(providers) is list and 1 <= len(providers) <= 16 and
            all(type(v) is str and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", v) for v in providers) and
            providers == sorted(set(providers)), "invalid ordered provider namespace")
    require(native["epoch"] == trust["epoch"] and type(native["epoch"]) is int,
            "native evidence verified at a different epoch")
    def roots(entries):
        require(type(entries) is list and entries, "empty or invalid native root set")
        for entry in entries:
            require(type(entry) is dict and type(entry.get("isd")) is int and
                    0 < entry["isd"] <= 65535 and hex32(entry.get("sha256")), "invalid native root")
        require(len({entry["isd"] for entry in entries}) == len(entries), "duplicate ISD root")
        return sorted((entry["isd"], entry["sha256"]) for entry in entries)
    require(roots(native["roots"]) == roots(trust["roots"]), "native trust roots differ")
    paths = {p["id"]: p for p in native["paths"]}
    require(paths and len(paths) == len(native["paths"]), "duplicate or missing native path")

    selected = verify_batch("selection", bundle["selection"], trust)
    enrolled = {r["node"]: r for r in verify_batch("enrollment", bundle["enrollment"], trust)}
    require({r["node"] for r in selected} == set(enrolled), "rosters disagree")
    if not logical:
        inventory = verify_inventory(bundle["inventory"], trust, selected)
        require(set(inventory) == set(enrolled), "inventory roster differs")
    rows = []
    for choice in selected:
        fields(choice, "node", "path")
        node, path_id = choice["node"], choice["path"]
        require(hex32(path_id) and path_id in paths, "selected path lacks native evidence")
        path = paths[path_id]
        require(valid_epoch(path["expires"]) and path["expires"] > trust["epoch"], "expired path")
        registration = enrolled[node]
        fields(registration, "node", "attachment", "possession")
        require(path["src"] == registration["attachment"], "path starts at different attachment")
        consent = {"scope": trust["scope"], "epoch": trust["epoch"], "node": node,
                   "attachment": registration["attachment"]}
        verify_signature(node, "possession", consent, registration["possession"])
        if logical:
            upper = sorted({as_label(ia) for ia in path["ases"]})
            require(upper, "native path empty")
        else:
            bound = inventory[node]
            fields(bound, "node", "path", "upper")
            require(bound["path"] == path_id, "inventory describes a different directed path")
            upper = bound["upper"]
        require(upper is None or (type(upper) is list and all(v in providers for v in upper) and
                upper == sorted(set(upper))), "invalid provider upper bound")
        rows.append({"node": node, "upper": upper})
    # Snapshot identifiers bind the detailed member/route/upper-bound joins.
    # The authorizations have independent 256-bit salts. A per-run selector
    # can refresh its signed selection when unlinkable presentations are needed.
    return {"scope": trust["scope"], "epoch": str(trust["epoch"]),
            "context": digest("audit-context", trust), "providers": providers, "rows": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("trust", "bundle", "native"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    try:
        normalized = join(read_json(args.trust), read_json(args.bundle), read_json(args.native))
    except (ValueError, KeyError, TypeError, OSError, InvalidSignature) as error:
        sys.exit("evidence rejected: " + (str(error) or type(error).__name__))
    print(encode(normalized).decode("ascii"))


if __name__ == "__main__":
    main()
