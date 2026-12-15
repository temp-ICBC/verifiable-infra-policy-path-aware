# EPIC L3 laboratory exchange

[`epic.py`](epic.py) evaluates one synthetic application packet and the reply in memory. All roles run in the same process, with fresh laboratory keys for every call. **No traffic crosses a router.** This experiment measures the behavior of the checks in the paper. It makes no claim that a deployed SCION network runs this protocol.

Run `python3 -B -m unittest -v committee.test_epic` from the repository root with Python 3.10+ and `cryptography`. The tests include an independently calculated fixed-key vector, tampered packets, a missed transit, a different path, a wrong confirmation, time checks and replays.

## What the exchange checks

The caller supplies a directed sequence of distinct AS labels and the bytes to authenticate as payload. For committee use, bind the network, epoch, selection, sender, directed route identifier and message identifier to those bytes. The harness uses the supplied path to construct new lab hop fields. It does not import operational AS secrets, authenticate a control-plane segment, or bind an actual validator process to a host. Those responsibilities belong to separate evidence sources.

The computation follows [Legner et al., EPIC, §§3.2–4.4 and Algorithms 1–3](https://netsec.ethz.ch/publications/papers/Legner_Usenix2020_EPIC.pdf#page=7).

1. Construct hop authenticators from destination to source. Derive the AS and host keys locally following Eqs. 3–4 and 9. Generate each initial hop field and its expected replacement from disjoint slices of one MAC. The destination tag covers the packet time, intended path, expected replacements and payload.
2. Each simulated AS checks the ingress interface, freshness, hop expiry, segment identifier and initial hop tag. After authentication it rejects duplicates using a cache local to that direction and AS. It then writes the replacement tag.
3. The destination checks the final tag and timestamp (P6), then returns the original timestamps and final hop tags inside an authenticated EPIC L2 packet on the reverse lab path.
4. The source checks the reply and matches the echoed values against its outstanding packet (P5). A successful confirmation consumes that entry. Both checks must pass before `simulate` emits the summary.

The return value contains a laboratory mode label, two success indicators and a SHA-256 digest of the mode and both endpoint tags. This digest identifies a run. It cannot serve as transferable evidence of traversal. A later signature over this summary binds the signer's report only. The verifier still relies on how the report was obtained.

## Scope and implementation choices

The [paper's Table 3 and §6.1](https://netsec.ethz.ch/publications/papers/Legner_Usenix2020_EPIC.pdf#page=11) motivate the two-byte segment identifiers, three-byte per-hop validation fields, 16-byte endpoint MACs and length-prefixed AES-128 CBC-MAC. Our explicit lab encoding uses a big-endian eight-byte input length, zero block padding and a zero IV. The virtual path timestamp occupies four bytes. Packet offsets are eight-byte nanosecond counts. A hop has a four-byte relative expiry followed by two two-byte interface IDs. Eight-byte endpoint addresses pair a local AS index with a synthetic host address. This is a local encoding without transport headers or a wire compatibility claim.

The harness uses a 60-second path lifetime, a two-second packet acceptance window and zero clock skew. The replay cache lasts for one simulated exchange only. The virtual clock is independent of the application's epoch and credential validity checks. The experiment assumes secure DRKey distribution and honest endpoint roles. It does not benchmark packet throughput or clock synchronization.

Under [§5.6 and Table 2](https://netsec.ethz.ch/publications/papers/Legner_Usenix2020_EPIC.pdf#page=10), the source relies on its own AS being honest. The destination also relies on the source host and both endpoint ASes. P5 and P6 concern the honest ASes on one packet's intended path. The endpoint fields do not establish the order of AS processing, absence of unobserved intermediaries, physical carrier diversity, or use of the same path for other traffic. One test deliberately completes an omitted hop late to illustrate the ordering limitation. SCION's documented [EPIC-HP packet format](https://docs.scion.org/en/latest/protocols/scion-header.html#path-type-epic-hp) strengthens final-link authorization and has different semantics.
