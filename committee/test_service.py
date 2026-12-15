"""Exercise the local selector, signed transcript and failure handling offline."""

from copy import deepcopy
from bisect import bisect_right
from itertools import accumulate
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from committee import demo, epic, evaluate
from committee.chains import example, normalize
from committee.selection import (EMPTY, FALLBACK, POLICY, STRICT, VERSION, below,
                                 digest, draw, encode, freeze, passes)
from committee.service import STUB, SoftwareStub, public, verify_lab


class ServiceTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo.catalog()
        cls.at = cls.report["epoch"]
        cls.snapshot = normalize(example("ethereum"))
        cls.pins, cls.receipt = demo.run(cls.snapshot, cls.report)

    def setUp(self):
        self.small = normalize(example("solana", 20))
        self.batch, self.issuer, self.salts, self.window = demo.enrollment(
            self.small, self.report, eligible=15)

    def stub(self, nonce="aa" * 32, round_id=demo.ROUND):
        return SoftwareStub(self.small, self.batch, self.issuer, self.report,
                            self.salts, self.window, round_id, nonce)

    def test_strict_on_all_chains(self):
        for chain in ("ethereum", "solana", "sui"):
            with self.subTest(chain=chain):
                snapshot = normalize(example(chain))
                pins, receipt = demo.run(snapshot, self.report)
                self.assertEqual(verify_lab(snapshot, pins, receipt, self.at), STRICT)
                frozen = pins["anchor"]["snapshot"]
                self.assertEqual((frozen["activeCount"], frozen["eligibleCount"]), (1000, 100))
                self.assertEqual(frozen["target"], snapshot["epoch"] + 1)
                batch, issuer, salts, window = demo.enrollment(snapshot, self.report)
                state, pool = freeze(snapshot, batch, issuer, self.report, salts, window)
                self.assertEqual(state, frozen)
                lookup = {row.key: row for row in pool}
                result = receipt["body"]["result"]
                self.assertTrue(passes([lookup[k] for k in result["keys"]]))
                self.assertEqual(result["exchanges"], 10)
                self.assertIsNone(receipt["body"]["proof"])
                self.assertEqual(pins["anchor"]["mode"], STUB)
                self.assertEqual(pins["anchor"]["packetMode"], epic.MODE)
                # The public transcript includes the selected keys and opaque digests.
                for field in (b'"records"', b'"possible"', b'"upper"', b'"attachment"', b'"path"'):
                    self.assertNotIn(field, encode([pins, receipt]))

    def test_replay_rejects_replacing_first_draw_with_another_qualifying_roster(self):
        batch, issuer, salts, window = demo.enrollment(self.snapshot, self.report)
        frozen, pool = freeze(self.snapshot, batch, issuer, self.report, salts, window)
        seed = digest("draw", [frozen, self.pins["beacon"]])
        draws = [draw(pool, digest("uniform", [seed, i])) for i in range(POLICY["attempts"])]
        valid = [[m.key for m in draw_] for draw_ in draws if passes(draw_)]
        self.assertGreaterEqual(len(valid), 2)
        self.assertEqual(self.receipt["body"]["result"]["keys"], valid[0])
        demo.replay_selection(self.snapshot, self.report, self.pins, self.receipt)
        other = deepcopy(self.receipt)
        other["body"]["result"]["keys"] = valid[1]
        # Check the selection independently of the outer signature.
        with self.assertRaises(ValueError):
            demo.replay_selection(self.snapshot, self.report, self.pins, other)

    @staticmethod
    def tree_stub(command, *, input):
        # No Node runtime in the Python-only tests. Keep actual Ed25519
        # endorsements while replacing the private tree construction.
        import json
        payload = json.loads(input)
        path = {"salt": "5", "branch": [], "pick": []}
        return encode({"root": str(99 + payload["role"]), "openings": [path] * len(payload["rows"])})

    @patch("committee.endorsements.subprocess.check_output", new=tree_stub)
    def test_proof_mode_is_pinned_before_draw(self):
        # Exercise the Python/Node interface without requiring fresh proving keys.
        with TemporaryDirectory() as work:
            for circuit in ("committee-policy", "committee-unbound"):
                (Path(work) / (circuit + ".vkey.json")).write_text(circuit)
            for unbound in (False, True):
                fmt = "committee-groth16/v5" if unbound else "committee-groth16/v4"
                suffix = "-unbound" if unbound else ""
                expected = {"committee-unbound"} if unbound else {"committee-policy"}
                with self.subTest(unbound=unbound), patch("committee.service.subprocess.run") as node:
                    def dispatch(command, *, check, stderr):
                        action, _, source, target = command[2:]
                        self.assertTrue(check)
                        rows = demo.load(source)
                        if not unbound:
                            self.assertEqual(rows["routeRoot"], "100")
                            self.assertEqual(len(rows["directory"]), 64)
                        if action == "prove" + suffix:
                            if not unbound:
                                self.assertEqual(len(rows["openings"]), 10)
                            self.assertNotIn("possible", rows)
                            self.assertEqual(len(rows["upper"]), 10)
                            target.write_bytes(encode({"format": fmt}))
                        else:
                            self.assertEqual(action, "verify" + suffix)
                            self.assertNotIn("openings", rows)
                            self.assertNotIn("upper", rows)
                            self.assertNotIn("possible", rows)
                    node.side_effect = dispatch
                    pins, receipt = demo.run(self.snapshot, self.report, keys=work, unbound=unbound)
                    self.assertEqual(set(pins["anchor"]["verificationKeys"]), expected)
                    self.assertEqual(verify_lab(self.snapshot, pins, receipt, self.at, work,
                                                unbound=unbound), STRICT)
                    for directory, flag in ((work, not unbound), (None, False)):
                        with self.assertRaisesRegex(ValueError, "different proof configuration"):
                            verify_lab(self.snapshot, pins, receipt, self.at, directory, unbound=flag)
                    self.assertEqual(node.call_count, 2)

    @patch("committee.endorsements.subprocess.check_output", new=tree_stub)
    def test_failed_unified_proof_does_not_trigger_fallback(self):
        with TemporaryDirectory() as work, patch("committee.service.bridge") as prove:
            (Path(work) / "committee-policy.vkey.json").write_text("test")
            prove.side_effect = RuntimeError("proving failed")
            with self.assertRaisesRegex(RuntimeError, "proving failed"):
                demo.run(self.snapshot, self.report, keys=work)
            self.assertEqual(prove.call_count, 1)
            pins, receipt = demo.run(self.snapshot, self.report, keys=work, shared=True)
            self.assertIsNone(receipt["body"]["proof"])
            self.assertEqual(verify_lab(self.snapshot, pins, receipt, self.at, work,
                                        require_diversity=False), FALLBACK)
            self.assertEqual(prove.call_count, 1)

    def test_measure_matches_rosters_and_rotates_order(self):
        with patch.object(evaluate, "run") as issue, patch.object(evaluate, "verify_lab"):
            def simulate(*args, **kwargs):
                kwargs["preparation"].append(0)
                return self.pins, self.receipt
            issue.side_effect = simulate
            timing = evaluate.measure(self.snapshot, self.report, "new", 3, unbound_keys="old")
            self.assertEqual(timing["order"], [["signed", "authenticated", "unbound"],
                                                ["authenticated", "unbound", "signed"],
                                                ["unbound", "signed", "authenticated"]])
            self.assertEqual(len(timing["samples"]), 8)
            self.assertTrue(all(len(rows) == 3 for rows in timing["samples"].values()))
            other = deepcopy(self.receipt)
            other["body"]["result"]["keys"].reverse()
            issue.side_effect = [(self.pins, self.receipt), (self.pins, other)]
            with self.assertRaisesRegex(ValueError, "different committees"):
                evaluate.measure(self.snapshot, self.report, "new", 1)

    def test_fallback_and_insufficient_enrollment_are_explicit(self):
        for count, shared, expected in [(100, True, FALLBACK), (9, False, EMPTY), (0, False, EMPTY)]:
            with self.subTest(eligible=count):
                pins, receipt = demo.run(self.snapshot, self.report, eligible=count, shared=shared)
                result = receipt["body"]["result"]
                self.assertEqual(verify_lab(self.snapshot, pins, receipt, self.at,
                                            require_diversity=False), expected)
                self.assertEqual(len(set(result["keys"])), 10 if expected == FALLBACK else 0)
                self.assertIsNone(receipt["body"]["proof"])
                if expected == FALLBACK:
                    batch, issuer, salts, window = demo.enrollment(self.snapshot, self.report,
                                                                   count, shared)
                    frozen, pool = freeze(self.snapshot, batch, issuer, self.report, salts, window)
                    seed = digest("fallback", digest("draw", [frozen, pins["beacon"]]))
                    remaining = list(pool)
                    for seat, key in enumerate(result["keys"]):
                        bounds = list(accumulate(m.weight for m in remaining))
                        ticket = below(seed, seat, bounds[-1])
                        self.assertEqual(remaining.pop(bisect_right(bounds, ticket)).key, key)
                with self.assertRaises(ValueError):
                    verify_lab(self.snapshot, pins, receipt, self.at)

    def test_frozen_inputs_and_single_use(self):
        stub = self.stub()
        second = self.stub(nonce="bb" * 32)
        anchor = stub.anchor()
        self.batch["body"]["records"].clear()
        self.salts.clear()
        self.window[0] += 1
        stub.anchor()["snapshot"]["eligibleCount"] = 0
        self.assertEqual(stub.anchor(), anchor)
        receipt = stub.issue(demo.beacon())
        with self.assertRaises(ValueError):
            stub.issue(demo.beacon())
        # A fresh software session cannot reroll the same draw via a new signing key.
        replay = second.issue(demo.beacon())
        self.assertEqual(receipt["body"]["result"]["keys"], replay["body"]["result"]["keys"])
        pins = {"anchor": second.anchor(), "beacon": demo.beacon()}
        with self.assertRaises(ValueError):
            verify_lab(self.small, pins, receipt, self.at, require_diversity=False)

    def test_signed_batch_cannot_be_edited_or_reused_on_another_network(self):
        record = self.batch["body"]["records"][0]
        record["end"] += 1
        with self.assertRaises(InvalidSignature):
            self.stub()
        record["end"] -= 1
        self.small["network"] = "elsewhere"
        with self.assertRaises(ValueError):
            self.stub()

    def test_signed_but_malformed_registrations(self):
        # Issue a valid signature over invalid records to exercise semantic checks.
        signer = Ed25519PrivateKey.generate()
        body = self.batch["body"]
        cases = [
            lambda rows: rows.pop(),
            lambda rows: rows.reverse(),
            lambda rows: rows[0].update(key=rows[1]["key"]),
            lambda rows: rows[0].update(upper=1),
            lambda rows: rows[0].update(possible=1),
            lambda rows: rows[0].update(attachment="invalid"),
            lambda rows: rows[0].update(path="ee" * 32),
            lambda rows: rows[0].update(end=self.window[1] - 1),
            lambda rows: rows[0].update(start=self.window[0] + 1),
            lambda rows: rows[0].update(status="absent"),
        ]
        for i, change in enumerate(cases):
            modified = deepcopy(body)
            change(modified["records"])
            signature = signer.sign(encode([VERSION, "enrollment", modified])).hex()
            signed = {"body": modified, "signature": signature}
            with self.subTest(case=i), self.assertRaises(ValueError):
                freeze(self.small, signed, public(signer), self.report, self.salts, self.window)

    def test_masks_are_derived_only_from_authenticated_path_entries(self):
        _, pool = freeze(self.small, self.batch, self.issuer, self.report, self.salts, self.window)
        asns = sorted({ia.split("-", 1)[1] for p in self.report["paths"] for ia in p["ases"]})
        for row in pool:
            path = next(p for p in self.report["paths"] if p["id"] == row.path_id)
            expected = {ia.split("-", 1)[1] for ia in path["ases"]}
            self.assertEqual({a for j, a in enumerate(asns) if row.upper & 1 << j}, expected)

    def test_wrong_report_time_and_expired_paths(self):
        expired = deepcopy(self.report)
        for path in expired["paths"]:
            path["expires"] = self.window[1] - 1
        for report in (expired, {**self.report, "epoch": self.at + 1}):
            with self.assertRaises(ValueError):
                freeze(self.small, self.batch, self.issuer, report, self.salts, self.window)

    def test_session_inputs(self):
        for nonce in ("", "AB" * 32, "x" * 64):
            with self.assertRaises(ValueError):
                self.stub(nonce=nonce)
        for bad in (True, -1, 2**64):
            with self.assertRaises(ValueError):
                self.stub(round_id=bad)
        for beacon in (demo.beacon(demo.ROUND + 1), {"round": demo.ROUND},
                       {**demo.beacon(), "other": 1}, {**demo.beacon(), "value": "a"}):
            with self.assertRaises(ValueError):
                self.stub().issue(beacon)
        for salt in ("", "00" * 31, "ABC" * 21 + "A"):
            self.salts[0] = salt
            with self.assertRaises(ValueError):
                self.stub()

    def test_external_pins_chain_and_time(self):
        end = self.pins["anchor"]["snapshot"]["window"][1]
        self.assertEqual(verify_lab(self.snapshot, self.pins, self.receipt, end - 1), STRICT)
        for at in (self.at - 1, end, float(self.at)):
            with self.assertRaises(ValueError):
                verify_lab(self.snapshot, self.pins, self.receipt, at)
        reweighted = deepcopy(self.snapshot)
        reweighted["members"][0]["weight"] += 1
        for snap in (normalize(example("sui")), reweighted, {**self.snapshot, "epoch": 1},
                     {**self.snapshot, "checkpoint": "0x" + "bb" * 32}):
            with self.assertRaises(ValueError):
                verify_lab(snap, self.pins, self.receipt, self.at)
        for field in ("policy", "activeRoot", "eligibleRoot", "evidenceRoot", "catalog"):
            pins = deepcopy(self.pins)
            pins["anchor"]["snapshot"][field] = "ff" * 32
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_lab(self.snapshot, pins, self.receipt, self.at)
        other = deepcopy(self.pins)
        other["beacon"]["value"] = "cc" * 32
        with self.assertRaises(ValueError):
            verify_lab(self.snapshot, other, self.receipt, self.at)

    def test_unsigned_edits_and_malformed_signed_outputs(self):
        modified = deepcopy(self.receipt)
        modified["body"]["result"]["keys"].reverse()
        with self.assertRaises(InvalidSignature):
            verify_lab(self.snapshot, self.pins, modified, self.at)
        # An authorized software signer can still emit malformed results.
        signer = Ed25519PrivateKey.generate()
        for target in ("duplicate", "outsider", "missing exchange", "ineligible", "unexpected proof"):
            pins, body = deepcopy(self.pins), deepcopy(self.receipt["body"])
            pins["anchor"]["key"] = public(signer)
            result = body["result"]
            if target == "duplicate":
                result["keys"][0] = result["keys"][1]
            elif target == "outsider":
                result["keys"][0] = "0x" + "ff" * 48
            elif target == "missing exchange":
                result["exchanges"] -= 1
            elif target == "ineligible":
                pins["anchor"]["snapshot"]["eligibleCount"] = 9
            else:
                body["proof"] = {}
            body["anchor"] = digest("anchor", pins["anchor"])
            receipt = {"body": body, "signature": signer.sign(encode([STUB, body])).hex()}
            with self.subTest(target=target), self.assertRaises(ValueError):
                verify_lab(self.snapshot, pins, receipt, self.at)

    def test_epic_failure_cannot_downgrade_or_retry(self):
        for change in ({"mode": "disabled"}, {"p5": False}, {"p6": False}):
            stub = self.stub()
            event = {"mode": epic.MODE, "p5": True, "p6": True,
                     "transcript": "77" * 32, **change}
            with patch.object(epic, "simulate", return_value=event), self.assertRaises(ValueError):
                stub.issue(demo.beacon())
            with self.assertRaises(ValueError):
                stub.issue(demo.beacon())
