"""Public audit with a jointly finalized signed-row index and mask tree.

The application processes the whole active checkpoint and log ONCE. A mirror
serves selected rows and a canonical binary Merkle multiproof. Each verifier
obtains the header and its requested committee (or beacon) independently.
"""
from . import first
from .registration import configuration, directory, verify_entry
from .selection import below, digest, encode, is_digest, require
from .service import bridge, check_beacon, keyset


def leaf(context, idx, row):
    return digest("audit-row", [context, idx, row])


def branch(left, right):
    return digest("audit-pair", [left, right])


def tree(context, rows):
    size = 1 << (len(rows)-1).bit_length()
    level = [leaf(context, i, row) for i, row in enumerate(rows)]
    level.extend([digest("audit-pad", context)] * (size-len(rows)))
    levels = [level]
    while len(level) > 1:
        level = [branch(*level[i:i+2]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels


def finalize(ledger, snapshot, pins, policy, keys, at_round):
    """Called by the application, using its own checkpoint and key mapping.

    A single state transition produces both roots over identical positions.
    The host application must authenticate the returned header as a unit.
    """
    cfg, log, signers = pins["config"], pins["log"], pins["signers"]
    expected = configuration(snapshot, policy, keys, signers, cfg["attestor"], cfg["key"],
                             cfg["nonce"], cfg["labels"], cfg["trust"], cfg["window"], cfg["round"])
    require(encode(cfg) == encode(expected), "wrong configuration")
    weights = {m["key"]: m["weight"] for m in snapshot["members"]}
    rows = [dict(entry=e, signer=signers[e["key"]], weight=weights[e["key"]])
            for e in log["entries"]]
    require(10 <= len(rows) <= 1024, "ineligible log size")
    root = tree(directory(cfg), rows)[-1][0]
    frozen = ledger.finalize(cfg, signers, log, at_round=at_round, row_root=root)
    return dict(config=cfg, count=frozen.count, rowRoot=frozen.row_root,
                routeRoot=frozen.root, signedLog=frozen.signed_log), rows


def opening(header, rows, indices):
    """Untrusted mirror. Sibling order is determined by the row indices."""
    levels = tree(directory(header["config"]), rows)
    active = set(indices)
    siblings = []
    for level in levels[:-1]:
        siblings.extend(level[i ^ 1] for i in sorted(active) if (i ^ 1) not in active)
        active = {i >> 1 for i in active}
    return dict(rows=[[i, rows[i]] for i in sorted(set(indices))], siblings=siblings)


def authenticate(header, bundle, keys, policy, at):
    config, count = header["config"], header["count"]
    d = directory(config)
    require(10 <= count <= 1024 and config["policy"] == policy.commitment()
            and config["verificationKeys"] == keyset(keys, direct=True), "wrong audit policy")
    require(type(at) is int and config["window"][0] <= at < config["window"][1], "expired")
    require(set(bundle) == {"rows", "siblings"} and 1 <= len(bundle["rows"]) <= 80,
            "wrong row bundle")
    rows, nodes = {}, {}
    last = -1
    for i, row in bundle["rows"]:
        require(type(i) is int and last < i < count, "invalid position")
        last = i
        nodes[i] = leaf(d, i, row)
        rows[i] = row
    auth = bundle["siblings"]
    require(type(auth) is list and len(auth) <= 800 and all(map(is_digest, auth)), "bad siblings")
    ptr = 0
    for _ in range((count-1).bit_length()):
        parents = {}
        for i in sorted({idx >> 1 for idx in nodes}):
            pair = []
            for child in (2*i, 2*i+1):
                if child in nodes:
                    pair.append(nodes[child])
                else:
                    require(ptr < len(auth), "missing sibling")
                    pair.append(auth[ptr])
                    ptr += 1
            parents[i] = branch(*pair)
        nodes = parents
    require(nodes == {0: header["rowRoot"]} and ptr == len(auth), "wrong row root or proof length")
    for row in rows.values():
        verify_entry(d, row["signer"], row["entry"])
        require(type(row["weight"]) is int and 0 < row["weight"] < 2**64, "invalid weight")
    return rows


def statement(header, rows, selected, policy):
    index = {row["entry"]["key"]: i for i, row in rows.items()}
    require(len(index) == len(rows) == len(set(selected)) == len(selected) == 10
            and set(selected) == index.keys(), "wrong committee")
    return dict(scope="named-committee/v1", epoch=str(header["config"]["target"]),
                context=digest("named-committee", header), keys=selected,
                weights=[str(policy.coefficient(rows[index[k]]["weight"])) for k in selected],
                capBps=str(policy.cap_bps), directory=directory(header["config"]),
                routeRoot=header["routeRoot"],
                positions=str(sum(index[k] << (10*i) for i, k in enumerate(selected))))


def prove_named(stub, header, rows, selected):
    require(stub._state == "ready", "not ready")
    stub._state = "spent"
    public = {i: row for i, row in enumerate(rows) if row["entry"]["key"] in selected}
    inputs = statement(header, public, selected, stub._policy)
    masks = {c.key: c.upper for c in stub._pool}
    inputs.update(upper=[masks[k] for k in selected], openings=[stub._openings[k] for k in selected])
    return dict(bundle=opening(header, rows, public), proof=bridge(stub._keys, inputs, direct=True))


def verify_named(header, selected, receipt, at, keys, policy):
    require("committee-direct" in header["config"]["verificationKeys"]
            and type(receipt["proof"]) is dict, "wrong circuit")
    rows = authenticate(header, receipt["bundle"], keys, policy, at)
    bridge(keys, statement(header, rows, selected, policy), receipt["proof"], direct=True)
    return True


def draw_indices(header, beacon):
    """Order statistic after deleting at most nine positions. No key list."""
    cfg = header["config"]
    check_beacon(beacon, cfg)
    snapshot = dict(cfg, signedLog=header["signedLog"], routeRoot=header["routeRoot"],
                    eligibleCount=header["count"])
    seed = digest("draw", [snapshot, beacon])
    groups = []
    for t in range(8):
        tape = digest("uniform", [seed, t])
        indices = []
        for pos in range(10):
            idx = below(tape, pos, header["count"]-pos)
            for used in sorted(indices):
                if idx >= used:
                    idx += 1
            indices.append(idx)
        groups.append(indices)
    return groups


def verify_first(header, beacon, bundle, receipt, at, keys, policy):
    require("first-draw" in header["config"]["verificationKeys"], "wrong circuit")
    groups = draw_indices(header, beacon)
    rows = authenticate(header, bundle, keys, policy, at)
    require(set(rows) == {i for group in groups for i in group}, "wrong draw positions")
    def seat(i):
        row = rows[i]
        return dict(key=row["entry"]["key"], leaf=row["entry"]["leaf"],
                    weight=str(policy.coefficient(row["weight"])))
    t = receipt["first"]
    require(type(t) is int and 0 <= t <= 8, "invalid first index")
    statement = dict(directory=directory(header["config"]), capBps=policy.cap_bps, first=t,
                     draws=[[seat(i) for i in group] for group in groups])
    expected = [seat(i)["key"] for i in groups[t-1]] if t else []
    require(receipt["keys"] == expected and
            first.bridge(keys, dict(statement=statement, proof=receipt["proof"])) is True,
            "incorrect first draw")
    return expected
