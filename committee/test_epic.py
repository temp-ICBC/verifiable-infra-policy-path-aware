"""Regression and adversarial tests for the offline EPIC L3 exchange."""

from dataclasses import replace
import unittest

from committee.epic import MODE, _Direction, _SECOND, simulate


class EpicTests(unittest.TestCase):
    def setUp(self):
        self.path = ["AS1", "AS2", "AS3"]
        keys = {label: bytes([i * 17]) * 16 for i, label in enumerate(self.path, 1)}
        self.out = _Direction(self.path, keys, l3=True)
        self.back = _Direction(self.path[::-1], keys, l3=False)
        self.request = self.out.send(b"committee-demo", _SECOND)

    def test_lab_vector(self):
        # Independently calculated with Node's AES-128-CBC and fixed lab keys.
        self.assertEqual(b"".join(self.request.segments).hex(), "a40332cd5526")
        self.assertEqual(b"".join(self.request.hvfs).hex(), "c67a624dda997f6465")
        self.assertEqual(self.request.tag.hex(), "5bf45008d3a33c87cf6c2ef57097f62d")
        arrived = self.out.deliver(self.request, _SECOND)
        self.assertEqual(b"".join(arrived.hvfs).hex(), "0debbe51261dbd4540")
        ack = self.out.receive(arrived, _SECOND)
        reply = self.back.send(ack, 2 * _SECOND)
        self.assertEqual(reply.tag.hex(), "19a3398817da67a2a87c96ae0a521676")
        returned = self.back.deliver(reply, 2 * _SECOND)
        self.assertEqual(returned.hvfs, reply.hvfs)
        verified = self.back.receive(returned, 2 * _SECOND)
        self.out.confirm(verified)
        with self.assertRaisesRegex(ValueError, "unsolicited"):
            self.out.confirm(verified)

    def test_missing_transit_and_altered_binding_fail_p6(self):
        packet = self.out.forward(self.request, 0, 0, _SECOND)
        skipped = self.out.forward(packet, 2, 2, _SECOND)
        with self.assertRaisesRegex(ValueError, "endpoint authentication"):
            self.out.receive(skipped, _SECOND)
        # The independent hop updates allow late processing to pass. The
        # endpoint fields alone cannot establish the temporal order of visits.
        completed = self.out.forward(skipped, 1, 1, _SECOND)
        self.out.receive(completed, _SECOND)
        modified = replace(completed, payload=b"different epoch")
        with self.assertRaisesRegex(ValueError, "endpoint authentication"):
            self.out.receive(modified, _SECOND)

    def test_altered_l2_payload_and_wrong_echo_fail_p5(self):
        ack = self.out.receive(self.out.deliver(self.request, _SECOND), _SECOND)
        reply = self.back.deliver(self.back.send(ack, _SECOND), _SECOND)
        with self.assertRaisesRegex(ValueError, "endpoint authentication"):
            self.back.receive(replace(reply, payload=ack[:-1]), _SECOND)
        # An authenticated reply with the wrong final fields must also fail.
        wrong = self.back.send(ack[:12] + bytes(9), 2 * _SECOND)
        verified = self.back.receive(self.back.deliver(wrong, 2 * _SECOND), 2 * _SECOND)
        with self.assertRaisesRegex(ValueError, "incorrect confirmation"):
            self.out.confirm(verified)

    def test_hop_checks_and_replay_cache(self):
        with self.assertRaisesRegex(ValueError, "ingress"):
            self.out.forward(self.request, 0, 5, _SECOND)
        with self.assertRaisesRegex(ValueError, "segment ID"):
            self.out.deliver(replace(self.request, segments=(bytes(2),) * 3), _SECOND)
        with self.assertRaisesRegex(ValueError, "hop validation"):
            self.out.deliver(replace(self.request, hvfs=(bytes(3),) * 3), _SECOND)
        self.out.deliver(self.request, _SECOND)  # Failed tags cannot poison the cache.
        with self.assertRaisesRegex(ValueError, "replayed"):
            self.out.deliver(self.request, _SECOND)

    def test_wrong_path(self):
        replacement = {"AS1": b"\x11" * 16, "AS4": b"\x44" * 16, "AS3": b"\x33" * 16}
        other = _Direction(["AS1", "AS4", "AS3"], replacement, l3=True)
        with self.assertRaises(ValueError):
            other.deliver(self.request, _SECOND)

    def test_freshness_and_expiry(self):
        for now in (0, 4 * _SECOND):
            with self.assertRaisesRegex(ValueError, "timestamp"):
                self.out.deliver(self.request, now)
        with self.assertRaisesRegex(ValueError, "expired hop"):
            self.out.deliver(self.out.send(b"late", 60 * _SECOND), 60 * _SECOND)
        arrival = self.out.deliver(self.request, _SECOND)
        with self.assertRaisesRegex(ValueError, "timestamp"):
            self.out.receive(arrival, 4 * _SECOND)

    def test_simulation_boundary(self):
        result = simulate(self.path, b"private application event")
        self.assertEqual(set(result), {"mode", "p5", "p6", "transcript"})
        self.assertEqual(result["mode"], MODE)
        self.assertTrue(result["p5"] and result["p6"])
        self.assertRegex(result["transcript"], "^[a-f0-9]{64}$")
        for bad in ([], ["AS1"], ["AS1", "AS1"], ["AS1", ""]):
            with self.assertRaises(ValueError):
                simulate(bad, b"test")
        with self.assertRaises(ValueError):
            simulate(self.path, b"")
