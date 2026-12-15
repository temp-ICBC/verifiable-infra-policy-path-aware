"""Offline application state transition for a pre-beacon enrollment checkpoint.

The application provides a unique finalized state, expected election parameters
and the current round. This module models their use. It implements neither a
consensus protocol nor a client for authenticating a chain's state.
"""
from dataclasses import dataclass

from .registration import check_log, directory, hashing
from .selection import digest, require


@dataclass(frozen=True)
class FrozenLog:
    """Small value independently read from the application's finalized state."""
    context: str
    signed_log: str
    root: str
    count: int
    row_root: str | None = None

    @classmethod
    def from_log(cls, config, log, row_root=None):
        return cls(directory(config), digest("signed-log", log["entries"]),
                   log["root"], len(log["entries"]), row_root)

    def check(self, config, log):
        """Compare pins, in addition to validating the signatures and Merkle root."""
        require(self == FrozenLog.from_log(config, log, self.row_root), "different finalized log")


class ApplicationLedger:
    """Serial, write-once model of one application's finalized election slots.

    An operator cannot open another slot by changing its key, policy, nonce,
    beacon round or root. The chain, network and target epoch identify the slot.
    The at_round argument represents the round of finality supplied by the
    application, never a timestamp claimed by the selector.
    """
    def __init__(self):
        self._slots = {}
        self._round = 0

    @staticmethod
    def _slot(config):
        return config["chain"], config["network"], config["target"]

    def finalize(self, config, signers, log, *, at_round, row_root=None):
        require(type(at_round) is int and self._round <= at_round < config["round"],
                "backdated or late finalization")
        slot = self._slot(config)
        require(slot not in self._slots, "election slot already finalized")
        with hashing() as compute:
            check_log(config, signers, log, compute)
        frozen = FrozenLog.from_log(config, log, row_root)
        self._slots[slot] = frozen
        self._round = at_round
        return frozen

    def read(self, config):
        slot = self._slot(config)
        require(slot in self._slots, "election slot not finalized")
        return self._slots[slot]
