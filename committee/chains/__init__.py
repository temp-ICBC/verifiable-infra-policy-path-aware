"""Adapters for externally authenticated, offline projections of chain state."""

import re

from . import ethereum, solana, sui
from .common import fields, lab_bytes, uint


_ADAPTERS = {"ethereum": ethereum, "solana": solana, "sui": sui}


def _adapter(chain):
    if type(chain) is not str or chain not in _ADAPTERS:
        raise ValueError("unsupported chain")
    return _ADAPTERS[chain]


def example(chain: str, count: int = 1000) -> dict:
    """Return a deterministic JSON fixture with key-shaped, synthetic IDs."""
    adapter = _adapter(chain)
    if type(count) is not int or count < 1:
        raise ValueError("count must be a positive integer")
    epoch = 42
    return {
        "chain": chain,
        "network": chain + "-lab",
        "checkpoint": "0x" + lab_bytes(f"{chain}/checkpoint/{epoch}", count, 32).hex(),
        "epoch": epoch,
        "data": adapter.fixture(count, epoch),
    }


def normalize(snapshot: dict) -> dict:
    """Produce positive-weight candidates ordered by canonical ASCII identity."""
    fields(snapshot, "chain", "network", "checkpoint", "epoch", "data")
    adapter = _adapter(snapshot["chain"])
    network, checkpoint = snapshot["network"], snapshot["checkpoint"]
    if type(network) is not str or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}", network):
        raise ValueError("invalid network")
    if type(checkpoint) is not str or not re.fullmatch(r"0x[0-9a-f]{64}", checkpoint):
        raise ValueError("invalid checkpoint digest")
    epoch = uint(snapshot["epoch"])
    weights = adapter.weights(snapshot["data"], epoch)
    if not weights:
        raise ValueError("empty positive-weight candidate pool")
    members = [{"key": key, "weight": uint(weights[key])} for key in sorted(weights)]
    return {"chain": snapshot["chain"], "network": network, "checkpoint": checkpoint,
            "epoch": epoch, "unit": adapter.UNIT, "members": members}
