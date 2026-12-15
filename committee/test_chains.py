"""Offline chain projection boundary tests."""

import json
import unittest

from committee.chains import example, normalize


CHAINS = ("ethereum", "solana", "sui")


class ChainProfiles(unittest.TestCase):
    def test_examples_are_stable_distinct_and_canonical(self):
        for chain in CHAINS:
            with self.subTest(chain=chain):
                source = example(chain)
                self.assertEqual(source, example(chain))
                snapshot = normalize(json.loads(json.dumps(source)))
                self.assertEqual(set(snapshot), {"chain", "network", "checkpoint", "epoch",
                                                 "unit", "members"})
                keys = [m["key"] for m in snapshot["members"]]
                self.assertEqual(len(keys), 1000)
                self.assertEqual(keys, sorted(set(keys)))
                for member in snapshot["members"]:
                    self.assertEqual(set(member), {"key", "weight"})
                    self.assertIs(type(member["weight"]), int)
                    self.assertTrue(0 < member["weight"] < 2**64)
                data = source["data"]
                rows = data if chain == "ethereum" else data["current" if chain == "solana" else "members"]
                rows.reverse()
                self.assertEqual(normalize(source), snapshot)
                rows.append(rows[0])
                with self.assertRaises(ValueError):
                    normalize(source)

    def test_common_envelope(self):
        source = example("ethereum", 2)
        for patch in ({"chain": "unknown"}, {"chain": "sui"}, {"chain": []},
                      {"checkpoint": ""}, {"network": " "}, {"epoch": True},
                      {"epoch": 1.0}, {"epoch": -1}, {"epoch": 2**64},
                      {"extra": "field"}, {"data": []}):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                normalize({**source, **patch})
        for count in (False, 0, -1, 2.5):
            with self.assertRaises(ValueError):
                example("solana", count)

    def test_beacon_interval_and_effective_balance(self):
        source = example("ethereum", 4)
        a, b, c, d = source["data"]
        a.update(activation_epoch="42", exit_epoch="43")
        b["exit_epoch"] = "42"
        c["activation_epoch"] = "43"
        d["effective_balance"] = "0"
        self.assertEqual(normalize(source)["members"],
                         [{"key": a["pubkey"], "weight": 32_000_000_000}])
        for bad in (True, 1, 1.1, "01", "-1", str(2**64)):
            a["effective_balance"] = bad
            with self.assertRaises(ValueError):
                normalize(source)

    def test_vote_accounts_aggregate_across_statuses(self):
        source = example("solana", 4)
        a, b, c, d = source["data"]["current"]
        source["data"]["current"] = [a, c, d]
        source["data"]["delinquent"] = [b]
        b["nodePubkey"] = a["nodePubkey"]
        c["epochVoteAccount"] = False
        d["activatedStake"] = 0
        self.assertEqual(normalize(source)["members"], [
            {"key": a["nodePubkey"], "weight": a["activatedStake"] + b["activatedStake"]}])
        b["activatedStake"] = 2**64 - 1
        with self.assertRaises(ValueError):
            normalize(source)
        b.update(activatedStake=10, votePubkey=a["votePubkey"])
        with self.assertRaises(ValueError):
            normalize(source)

    def test_vote_account_rejects_mistyped_data(self):
        for name, value in (("epochVoteAccount", 1), ("activatedStake", 0.1),
                            ("nodePubkey", "0" * 44), ("votePubkey", "1" * 33)):
            source = example("solana", 1)
            source["data"]["current"][0][name] = value
            with self.assertRaises(ValueError):
                normalize(source)

    def test_epoch_committee_complete_weight(self):
        for count in (1, 13, 1000, 10000):
            snapshot = normalize(example("sui", count))
            self.assertEqual(sum(m["weight"] for m in snapshot["members"]), 10_000)
        with self.assertRaises(ValueError):
            example("sui", 10001)
        source = example("sui", 4)
        with self.assertRaises(ValueError):
            normalize({**source, "epoch": 43})
        source["data"]["members"].pop()
        with self.assertRaises(ValueError):
            normalize(source)

    def test_bad_validator_identity(self):
        eth = example("ethereum", 1)
        eth["data"][0]["pubkey"] = "0x" + "AB" * 48
        sui = example("sui", 1)
        sui["data"]["members"][0]["publicKey"] = "!" * 128
        for source in (eth, sui):
            with self.assertRaises(ValueError):
                normalize(source)


if __name__ == "__main__":
    unittest.main()
