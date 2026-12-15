"""Projected getVoteAccounts response from one pinned bank."""

from .common import fields, lab_bytes, rows, uint


UNIT = "activated_stake_lamports"
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _encode(raw):
    value = int.from_bytes(raw, "big")
    result = ""
    while value:
        value, digit = divmod(value, 58)
        result = _BASE58[digit] + result
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + result


def _address(text):
    if type(text) is not str or not 32 <= len(text) <= 44:
        raise ValueError("invalid Solana address length")
    value = 0
    for c in text:
        value = value * 58 + _BASE58.index(c)
    if value >= 1 << 256 or _encode(value.to_bytes(32, "big")) != text:
        raise ValueError("noncanonical Solana address")
    return text


def weights(data, epoch):
    fields(data, "current", "delinquent")
    seen_votes = set()
    members = {}
    for category in ("current", "delinquent"):
        for row in rows(data[category]):
            fields(row, "nodePubkey", "votePubkey", "activatedStake", "epochVoteAccount")
            node, vote = _address(row["nodePubkey"]), _address(row["votePubkey"])
            if vote in seen_votes or type(row["epochVoteAccount"]) is not bool:
                raise ValueError("duplicate vote account or invalid epoch flag")
            seen_votes.add(vote)
            weight = uint(row["activatedStake"])
            if row["epochVoteAccount"] and weight:
                members[node] = uint(members.get(node, 0) + weight)
    return members


def fixture(count, epoch):
    current = [{"nodePubkey": _encode(lab_bytes("solana/node", i, 32)),
                "votePubkey": _encode(lab_bytes("solana/vote", i, 32)),
                "activatedStake": (100 + i % 7) * 10**9, "epochVoteAccount": True}
               for i in range(count)]
    return {"current": current, "delinquent": []}
