"""Chain-independent selection for a fixed, externally authenticated projection."""

from dataclasses import dataclass
from hashlib import sha256
from itertools import combinations
import json
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

VERSION = "scion-application-committee/as-exposure-v2"
# This legacy digest describes one active route per key in a state. The
# direct-validator-enrollment/v1 profile tests the union across allowed states.
POLICY = {"seats": 10, "exposure": "each AS across the full committee", "capBps": 4000, "disjoint": 4,
          "attempts": 8, "paths": "one directed path per key including endpoints",
          "fallback": "sequential weight-proportional draws without replacement"}
STRICT = "diversity"
FALLBACK = "weighted-fallback"
EMPTY = "insufficient-enrollment"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def is_digest(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(tag, value):
    return sha256(encode([VERSION, tag, value])).hexdigest()


@dataclass(frozen=True)
class ExposurePolicy:
    """The application chooses the unit and bound independently of the prover."""
    unit: str
    limit: int
    aggregation: str = "union"

    def __post_init__(self):
        require(self.aggregation in ("union", "intersection"), "invalid AS projection")
        require(self.unit in ("members", "votes"), "unknown exposure unit")
        maximum = POLICY["seats"] if self.unit == "members" else 10000
        require(type(self.limit) is int and 0 <= self.limit <= maximum,
                "invalid per-AS limit")

    @property
    def cap_bps(self):
        # Ten seats make integer member limits exactly representable.
        return self.limit * (10000 // POLICY["seats"]) if self.unit == "members" else self.limit

    def coefficient(self, checkpoint_weight):
        return 1 if self.unit == "members" else checkpoint_weight

    def commitment(self):
        # The archived vote-weighted profile uses the original descriptor.
        config = dict(POLICY, capBps=self.cap_bps)
        if self.aggregation == "intersection":
            config["projection"] = "ASes common to all declared routes"
        if self.unit == "members":
            config["exposure"] = "count distinct committee members per AS"
        return digest("policy", config)


BENCHMARK = ExposurePolicy("votes", POLICY["capBps"])


def policy_options(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--max-members-per-as", type=int, metavar="N",
                       help="count each member once per AS (0 to 10)")
    group.add_argument("--max-vote-bps", type=int, metavar="B",
                       help="bound the share of voting weight per AS in basis points (0 to 10000)")
    group.add_argument("--disjoint-only", action="store_true",
                       help="require four disjoint routes without a further sharing limit")


def chosen_policy(args):
    if args.disjoint_only:
        return ExposurePolicy("members", POLICY["seats"])
    if args.max_members_per_as is not None:
        return ExposurePolicy("members", args.max_members_per_as)
    if args.max_vote_bps is not None:
        return ExposurePolicy("votes", args.max_vote_bps)
    return BENCHMARK


def root(tag, rows):
    """Length-bound binary Merkle tree over indexed leaves. Pad to a power of two."""
    n = len(rows)
    level = [digest(tag + "/leaf", [i, row]) for i, row in enumerate(rows)]
    size = 1 << (max(n, 1) - 1).bit_length()
    level += [digest(tag + "/pad", None)] * (size - n)
    while len(level) > 1:
        level = [digest(tag + "/branch", level[i:i+2]) for i in range(0, len(level), 2)]
    return digest(tag + "/root", [n, level[0]])


def checkpoint(snapshot):
    metadata = {k: v for k, v in snapshot.items() if k != "members"}
    require(0 <= metadata["epoch"] < 2**64 - 1, "invalid target epoch")
    return dict(metadata, target=snapshot["epoch"] + 1,
                activeRoot=root("active", snapshot["members"]),
                activeCount=len(snapshot["members"]))


@dataclass(frozen=True)
class Candidate:
    key: str
    weight: int
    upper: int
    path_id: str
    path: tuple[str, ...]


def freeze(snapshot, signed, issuer, report, salts, window, *, policy=BENCHMARK):
    """Check a complete laboratory enrollment batch, including explicit absences."""
    anchor = checkpoint(snapshot)
    body = signed["body"]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(issuer)).verify(
        bytes.fromhex(signed["signature"]), encode([VERSION, "enrollment", body]))
    require(body["checkpoint"] == anchor and body["window"] == window, "wrong enrollment context")
    start, end = window
    require(report["epoch"] == start and start < end, "wrong evidence time")
    records, members = body["records"], snapshot["members"]
    require(len(records) == len(members) == len(salts), "incomplete directory")
    require(all(map(is_digest, salts)) and len(set(salts)) == len(salts), "invalid salts")
    paths = {p["id"]: p for p in report["paths"]}
    # The logical-AS profile deliberately compares equal AS numbers across ISDs.
    labels = sorted({ia.split("-", 1)[1] for p in paths.values() for ia in p["ases"]})
    require(0 < len(labels) <= 16, "AS namespace exceeds circuit width")
    bits = {label: 1 << i for i, label in enumerate(labels)}
    eligible, leaves, qualified = [], [], []
    for i, (row, member, salt) in enumerate(zip(records, members, salts)):
        key = member["key"]
        require(row["key"] == key, "missing or reordered member")
        leaf = [salt, member, row]
        leaves.append(leaf)
        if row.get("status") == "absent":
            require(set(row) == {"key", "status"}, "malformed absence")
            continue
        require(set(row) == {"key", "path", "attachment", "start", "end"},
                "malformed registration")
        path = paths.get(row["path"])
        require(path is not None and row["attachment"] == path["src"], "incorrect attachment")
        require(type(row["start"]) is int and type(row["end"]) is int
                and row["start"] <= start < end <= min(row["end"], path["expires"]),
                "insufficient validity")
        upper = 0
        for ia in path["ases"]:
            upper |= bits[ia.split("-", 1)[1]]
        eligible.append(Candidate(key, member["weight"], upper,
                                  path["id"], tuple(path["ases"])))
        qualified.append([i, leaf, upper])
    frozen = dict(anchor, issuer=issuer, window=window, policy=policy.commitment(),
                  catalog=digest("verified-paths", report), evidenceRoot=root("directory", leaves),
                  eligibleRoot=root("eligible", qualified), eligibleCount=len(qualified))
    return frozen, tuple(eligible)


def bounded_exposure(group, policy=BENCHMARK):
    rows = [(c.upper, policy.coefficient(c.weight)) for c in group]
    limit = policy.cap_bps * sum(w for _, w in rows)
    return all(10000 * sum(w for mask, w in rows if mask & (1 << j)) <= limit
               for j in range(16))


def disjoint_group(group):
    return any(all((a.upper & b.upper) == 0 for a, b in combinations(four, 2))
               for four in combinations(group, POLICY["disjoint"]))


def passes(group, policy=BENCHMARK):
    return (len(group) == POLICY["seats"] and len({c.key for c in group}) == len(group)
            and all(0 < c.upper < 2**16 and 0 < c.weight < 2**64 for c in group)
            and bounded_exposure(group, policy) and disjoint_group(group))


def below(seed, index, stop):
    """Unbiased sampling assuming independent hash outputs for distinct inputs."""
    require(0 < stop <= 2**256, "invalid sample range")
    limit = (2**256 // stop) * stop
    counter = 0
    while True:
        u = int(digest("ticket", [seed, index, counter]), 16)
        if u < limit:
            return u % stop
        counter += 1


def draw(pool, seed, weighted=False):
    remaining = list(pool)
    result = []
    for position in range(POLICY["seats"]):
        if weighted:
            ticket = below(seed, position, sum(c.weight for c in remaining))
            for j, member in enumerate(remaining):
                ticket -= member.weight
                if ticket < 0:
                    break
        else:
            j = below(seed, position, len(remaining))
        result.append(remaining.pop(j))
    return tuple(result)


def select(pool, frozen, beacon, *, policy=BENCHMARK):
    require(frozen["policy"] == policy.commitment(), "wrong selection policy")
    if len(pool) < POLICY["seats"]:
        return EMPTY, ()
    seed = digest("draw", [frozen, beacon])
    for trial in range(POLICY["attempts"]):
        group = draw(pool, digest("uniform", [seed, trial]))
        if passes(group, policy):
            return STRICT, group
    return FALLBACK, draw(pool, digest("fallback", seed), weighted=True)
