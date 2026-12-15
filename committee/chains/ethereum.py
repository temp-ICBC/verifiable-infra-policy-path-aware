"""Projected BeaconState.validators registry at a single finalized epoch."""

import re

from .common import decimal, fields, lab_bytes, rows


UNIT = "effective_balance_gwei"


def weights(data, epoch):
    seen = set()
    members = {}
    for row in rows(data):
        fields(row, "pubkey", "activation_epoch", "exit_epoch", "effective_balance")
        key = row["pubkey"]
        if type(key) is not str or not re.fullmatch(r"0x[0-9a-f]{96}", key) or key in seen:
            raise ValueError("invalid or duplicate Ethereum validator key")
        seen.add(key)
        start, end = decimal(row["activation_epoch"]), decimal(row["exit_epoch"])
        balance = decimal(row["effective_balance"])
        if start > end:
            raise ValueError("invalid Ethereum activation interval")
        if start <= epoch < end and balance:
            members[key] = balance
    return members


def fixture(count, epoch):
    return [{"pubkey": "0x" + lab_bytes("ethereum/key", i, 48).hex(),
             "activation_epoch": "0", "exit_epoch": str(2**64 - 1),
             "effective_balance": str((32 - i % 3) * 10**9)}
            for i in range(count)]
