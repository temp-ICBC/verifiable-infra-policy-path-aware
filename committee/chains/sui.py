"""Sui RPC v2 ValidatorCommittee projected with protobuf JSON field names."""

from base64 import b64decode, b64encode

from .common import decimal, fields, lab_bytes, rows


UNIT = "committee_voting_power"
TOTAL = 10_000


def weights(data, epoch):
    fields(data, "epoch", "members")
    if decimal(data["epoch"]) != epoch:
        raise ValueError("Sui committee epoch mismatch")
    members = {}
    for row in rows(data["members"]):
        fields(row, "publicKey", "weight")
        key = row["publicKey"]
        if (type(key) is not str or len(key) != 128 or
                len(b64decode(key, validate=True)) != 96 or key in members):
            raise ValueError("invalid or duplicate Sui protocol key")
        members[key] = decimal(row["weight"])
    if sum(members.values()) != TOTAL:
        raise ValueError("expected the complete Sui voting power of 10,000")
    return {key: power for key, power in members.items() if power}


def fixture(count, epoch):
    if count > TOTAL:
        raise ValueError("Sui fixture exceeds available voting power")
    base, extra = divmod(TOTAL, count)
    members = []
    for i in range(count):
        weight = base + (i < extra)
        if base >= 5 and i < count - count % 2:
            weight += 1 if i % 2 else -1
        members.append({"publicKey": b64encode(lab_bytes("sui/key", i, 96)).decode("ascii"),
                        "weight": str(weight)})
    return {"epoch": str(epoch), "members": members}
