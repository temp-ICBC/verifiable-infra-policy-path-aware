"""Integrity checks for the direct protocol timing artifact."""
from collections import Counter
import hashlib
from pathlib import Path
import os
from unittest import TestCase, skipUnless

from committee.benchmark_stages import margins
from committee.demo import NATIVE, catalog, load
from committee.direct import native_paths
from committee.direct_demo import assignment

BASE = Path(__file__).resolve().parent / "recorded"
STAGES = BASE / "stages"
NATIVE_EXE = os.environ.get("SCION_EVIDENCE")


class BenchmarkTests(TestCase):
    def test_protocol_summary(self):
        data = load(STAGES / "protocol.json")
        key = BASE / "direct" / "keys" / "committee-direct.vkey.json"
        self.assertEqual(hashlib.sha256(key.read_bytes()).hexdigest(), data["verificationKeySha256"])
        self.assertEqual(data["policy"], "members-3")
        self.assertTrue(0 < data["certifiedEnrollmentSessions"] <= data["repeats"])
        self.assertEqual(data["repeats"], 30)
        for group in ("enrollmentRowsMs", "proofRowsMs", "serializationRowsBytes"):
            self.assertEqual(len(data[group]), data["repeats"])
        self.assertEqual(data["summaryMs"], {**margins(data["enrollmentRowsMs"]),
                                             **margins(data["proofRowsMs"])})
        self.assertEqual(data["summaryBytes"], margins(data["serializationRowsBytes"]))
        for row in data["proofRowsMs"]:
            self.assertGreater(min(row.values()), 0)
            self.assertGreater(row["audit"], row["logCold"] + row["proofBridgeCold"])
            self.assertGreater(row["proverBridgeCold"],
                               row["witness"] + row["prove"] + row["selfCheck"])

    def test_native_summary(self):
        data = load(STAGES / "native.json")
        bundle = STAGES / "signed" / "bundle.json"
        self.assertEqual(hashlib.sha256(bundle.read_bytes()).hexdigest(), data["bundleSha256"])
        self.assertEqual(len(set(load(bundle)["core_segments_proto"])), 100)
        self.assertEqual(len(data["rowsMs"]), 30)
        self.assertEqual(data["summaryMs"], margins(data["rowsMs"]))
        self.assertEqual(set(data["summaryMs"]), {"tenCached", "tenUncached", "hundredCached"})

    @skipUnless(NATIVE_EXE, "set SCION_EVIDENCE for SCION path verification")
    def test_signed_assignments(self):
        trust = STAGES / "signed" / "trust.json"
        paths = native_paths(NATIVE_EXE, trust, load(trust), load(STAGES / "signed" / "bundle.json"))
        baseline = load(NATIVE / "selections.json")["baseline"]
        ases = {p["id"]: tuple(p["ases"]) for p in catalog()["paths"]}
        order = assignment({"members": [{"key": i} for i in range(100)]}, 100)
        expected = Counter(ases[baseline[i]] for i in order.values())
        self.assertEqual(len(set(p["id"] for p in paths)), 100)
        self.assertEqual(Counter(tuple(p["ases"]) for p in paths), expected)
