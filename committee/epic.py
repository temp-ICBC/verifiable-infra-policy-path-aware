"""In-memory EPIC L3 path validation and L2 confirmation with synthetic keys.

See epic.md for the profile, trust assumptions and limits of the receipt.
"""

from dataclasses import dataclass, replace
from hashlib import sha256
from hmac import compare_digest
from secrets import token_bytes
from struct import pack, unpack

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


MODE = "epic-l3-lab/v1"
_BASE = pack(">I", 1_700_000_000)  # Fixed virtual path issue time, in seconds.
_SECOND = 10**9                    # All packet times are offsets in nanoseconds.
_LIFETIME = 2 * _SECOND
_EXPIRY = 60


def _mac(key, *parts):
    """Length-prefixed, zero-padded AES-128 CBC-MAC (§6.1)."""
    data = b"".join(parts)
    data = pack(">Q", len(data)) + data
    data += bytes(-len(data) % 16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
    return (cipher.update(data) + cipher.finalize())[-16:]


@dataclass(frozen=True)
class _Packet:
    offset: int
    hops: tuple[bytes, ...]
    segments: tuple[bytes, ...]
    hvfs: tuple[bytes, ...]
    tag: bytes
    payload: bytes

    @property
    def timestamp(self):
        return pack(">Q", self.offset)

    def check_age(self, now):
        if not 0 <= self.offset <= now <= self.offset + _LIFETIME:
            raise ValueError("packet timestamp outside acceptance window")


class _Direction:
    """One local path with fixed endpoints, path timestamp and protocol level."""

    def __init__(self, path, secrets, *, l3):
        self.l3 = l3
        self.keys = tuple(secrets[asn] for asn in path)
        # Local AS numbers model the paper's 4-byte AS + 4-byte host addresses.
        labels = sorted(secrets)
        addresses = {name: pack(">II", i, 0xC6120000 + i)
                     for i, name in enumerate(labels, start=1)}
        self.src, self.dst = addresses[path[0]], addresses[path[-1]]
        self.ksd = _mac(_mac(self.keys[-1], self.src[:4]), self.dst[4:], self.src[4:])
        self.seen = set()
        self.pending = {}

        # Emulate beacon construction from destination to source (Eqs. 6–7).
        # Each synthetic HI contains expiry, beacon ingress and beacon egress.
        n = len(path)
        self.hops = tuple(pack(">IHH", _EXPIRY, i + 1 if i < n - 1 else 0, i)
                          for i in range(n))
        auth = [b""] * n
        previous = b""
        for i in reversed(range(n)):
            auth[i] = _mac(self.keys[i], _BASE, self.hops[i], previous)
            previous = auth[i][:2]
        self.auth = tuple(auth)

    def _ci(self, i, timestamp, sigma):
        # Eqs. 3, 4a, 9a, 12. Model local DRKey derivation for both roles.
        host_key = _mac(_mac(self.keys[i], self.src[:4]), self.src[4:])
        return _mac(host_key, timestamp, self.src, sigma)

    def _tag(self, packet, final):
        # PATH in Eq. 1b, followed by updated HVFs for L3 only (Eqs. 11, 14).
        return _mac(self.ksd, packet.timestamp, _BASE, self.src, self.dst,
                    *packet.hops, *(final if self.l3 else ()), packet.payload)

    def send(self, payload, offset):
        ts = pack(">Q", offset)
        cs = [self._ci(i, ts, sigma) for i, sigma in enumerate(self.auth)]
        final = tuple(c[3:6] for c in cs)
        packet = _Packet(offset, self.hops, tuple(s[:2] for s in self.auth),
                         tuple(c[:3] for c in cs), b"", payload)
        if self.l3:
            if ts in self.pending:
                raise ValueError("packet timestamp already outstanding")
            self.pending[ts] = b"".join(final)
        return replace(packet, tag=self._tag(packet, final))

    def forward(self, packet, i, ingress, now):
        # Algorithm 2. The forwarding direction is opposite to beaconing.
        expiry, _, expected_ingress = unpack(">IHH", packet.hops[i])
        if ingress != expected_ingress or now >= expiry * _SECOND:
            raise ValueError("wrong ingress or expired hop")
        packet.check_age(now)
        previous = packet.segments[i+1] if i + 1 < len(self.keys) else b""
        sigma = _mac(self.keys[i], _BASE, packet.hops[i], previous)
        if not compare_digest(sigma[:2], packet.segments[i]):
            raise ValueError("wrong segment ID")
        c = self._ci(i, packet.timestamp, sigma)
        if not compare_digest(c[:3], packet.hvfs[i]):
            raise ValueError("hop validation failed")
        # Replay cache per AS, scoped to this source and path timestamp (Eq. 2).
        origin = (i, packet.offset)
        if origin in self.seen:
            raise ValueError("replayed packet")
        self.seen.add(origin)
        if self.l3:
            values = packet.hvfs
            packet = replace(packet, hvfs=values[:i] + (c[3:6],) + values[i+1:])
        return packet

    def deliver(self, packet, now):
        for i in range(len(self.keys)):
            packet = self.forward(packet, i, ingress=i, now=now)
        return packet

    def receive(self, packet, now):
        # Algorithm 3, or Eq. 11 for the L2 reply. Fail closed on bad tags.
        packet.check_age(now)
        if (packet.hops != self.hops or len(packet.hvfs) != len(self.keys)
                or any(len(value) != 3 for value in packet.hvfs)):
            raise ValueError("unexpected path or field sizes")
        if not compare_digest(packet.tag, self._tag(packet, packet.hvfs)):
            raise ValueError("endpoint authentication failed")
        if self.l3:
            return _BASE + packet.timestamp + b"".join(packet.hvfs)
        return packet.payload

    def confirm(self, verified_reply):
        # Algorithm 1. Consume the outstanding entry once, after authenticating
        # the L2 packet and checking its echoed timestamps and all final HVFs.
        ts = verified_reply[4:12]
        if verified_reply[:4] != _BASE or ts not in self.pending:
            raise ValueError("unsolicited confirmation")
        if not compare_digest(verified_reply[12:], self.pending[ts]):
            raise ValueError("incorrect confirmation fields")
        del self.pending[ts]


def simulate(path: list[str], binding: bytes) -> dict:
    """Exchange one application packet and confirmation over an in-memory path.

    The call returns only on success at both endpoints. Fresh AS keys scope all
    checks to this experiment. The digest is an opaque reference for the caller.
    """
    if (not isinstance(path, (list, tuple)) or not 2 <= len(path) <= 65536 or
            any(not isinstance(ia, str) or not ia for ia in path) or
            len(set(path)) != len(path)):
        raise ValueError("expected a simple directed AS path")
    if not isinstance(binding, bytes) or not binding:
        raise ValueError("expected nonempty application binding")
    keys = {ia: token_bytes(16) for ia in path}
    out = _Direction(path, keys, l3=True)
    back = _Direction(path[::-1], keys, l3=False)
    original = out.send(binding, _SECOND)
    arrival = out.deliver(original, _SECOND)
    acknowledgment = out.receive(arrival, _SECOND)  # P6
    reply = back.send(acknowledgment, 2 * _SECOND)
    returned = back.deliver(reply, 2 * _SECOND)
    out.confirm(back.receive(returned, 2 * _SECOND))  # P5
    transcript = sha256(MODE.encode() + b"\0" + original.tag + reply.tag)
    return {"mode": MODE, "p5": True, "p6": True, "transcript": transcript.hexdigest()}
