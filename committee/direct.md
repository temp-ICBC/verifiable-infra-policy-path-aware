# Compliance baseline with direct enrollment

The [election circuit](first.md) verifies the first qualifying draw. This page describes the separate baseline.

The [compact audit](compact.md) checks a committee independently of the election. This document describes the earlier full-log benchmark. The [v6 demo](README.md#direct-enrollment-v6) separates who sees network records from who determines the signed inputs to the proof. In Figure 1 each validator sends a ciphertext to the selector and a signed commitment to an independent log. The application supplies the checkpoint and policy. The selector receives no authority to replace another key's commitment.

This is an offline protocol experiment. All parties run on the same host. The channel encryption, signatures, SCION evidence checks and Groth16 proof are executed. A local Ed25519 test key models a hardware attestor. No hardware protection, real validator delegation, deployed log or live beacon is provided.

## Trust and data flow

| Role | Receives or computes | Published data |
|---|---|---|
| Application | Chain checkpoint, AS numbering, policy, trust configuration, round and interval | Public parameters |
| Validator | Own attachment, route identifiers, signed path segments, certificate material and fresh salt | Key, signed record commitment and signed AS leaf |
| Independent log | Public signatures and commitments in canonical validator key order | Signed entries and root fixed before the beacon |
| Proposed TEE | Decrypted records, native SCION verification, mask construction, selection and proving | Closing statement, signed result and proof on a qualifying draw |
| Auditor | Independently obtained public parameters and log, receipt and verification key | Verdict on the signed AS sets |

The simulator models a separately authorized Ed25519 key for each participating synthetic checkpoint identity. A deployment needs a chain-specific way to authenticate those delegations. A validator signature establishes who made the declaration. An AS certificate binds a SCION control-plane key to its ISD–AS identifier. A separate trust assumption connects the validator to the attachment and covers the completeness of its declared routes.

The signed log reveals participating keys. The transcript exposes the AS index, weights from the public checkpoint, selected keys and outcome. It omits raw routes, per-key masks, salts and qualifying subset membership. The fixture assignments are published as source code, so these examples cannot provide anonymity. Encrypted requests are padded to 4 KiB boundaries. Traffic metadata, size buckets, caching behavior, repeated draws and any malicious workload can reveal information. Hardware would also have to protect the prover, native helper, memory and channels between them.

## Protocol

1. The [public configuration](registration.py) binds the checkpoint, target epoch, interval, policy, AS index, verifier keys, enrollment key map digest, trust pins, receipt key, test attestor, challenge and designated beacon round. Its digest is fixed before creating any leaves. The direct profile interprets the shared draw policy as one active route per validator in each state and takes the union over all authorized alternatives.
2. Each client chooses a fresh challenge and checks the [channel statement](channel.py) against the expected configuration and attestor key. The software measurement is a constant profile label. The stub signs this label, the challenge, the context and its X25519 public key. An ephemeral client X25519 key, HKDF-SHA-256 and AES-256-GCM protect the request. The validator sends the signed native segment material, attachment, ordered route IDs, validator key and salt through this channel.
3. The same client signs its key, the public context, a salted SHA-256 commitment to the record and a [Poseidon commitment](../circuits/registration.cjs) to the AS union. The log checks authorization and uniqueness, sorts by checkpoint key and constructs the four-way root from public leaves only. The log is a local object. Publication time, availability, consistency across observers and inclusion of all timely submissions remain assumptions.
4. The [selector](direct.py) checks the log, opens every ciphertext and matches it by key. Each distinct signed bundle is verified by the [native adapter](../native/README.md) using the independent trust file. The stub checks route identifiers, common endpoints, the validity interval, and both commitments. An inconsistency after closure aborts this full-batch control. The compact interface excludes malformed submissions before finalization. A separate software statement with purpose `close` binds the session and closed log. An enrollment challenge cannot authorize closure.
5. The selector consumes one beacon, tests up to eight uniform draws and simulates EPIC exchanges. A qualifying draw carries a signed receipt and a proof. Exhaustion produces a weighted fallback. Too few participants produce an empty result. Both are explicitly uncertified. The public compliance verifier rejects either outcome.
6. The auditor obtains the log and trust inputs independently of the untrusted receipt. It replays the ordered candidate draws and requires an exact match to one of them for a certified result. For an optional uncertified fallback, it checks the exact weighted sequence. Earlier rejection decisions remain private in this baseline. It verifies enrollment signatures, rebuilds the root and derives the ordered log positions from the winning keys. The [circuit](../circuits/committee-opening.circom) verifies these positions with one 100-bit public input. This prevents a different signer from supplying an alternate leaf for a winner. The proof covers policy checks on those committed masks. Correct extraction from SCION evidence still depends on the enrollment checks. Sampling order, physical location and actual forwarding remain outside the proof.

## Reproduce the experiments

Follow the [setup instructions](README.md#generate-a-fresh-direct-proof) to obtain the executable and direct proving key. Run from the repository root on Linux. The native adapter reads private input through a pipe at `/dev/stdin`. The prover also uses pipes. Use new output directories.

```sh
SCION_EVIDENCE=/tmp/scion-evidence sh committee/check.sh
node circuits/committee-direct.test.cjs
python3 -B -m committee.direct_evaluation --keys /tmp/direct-keys --native /tmp/scion-evidence --out /tmp/direct-times
python3 -B -m committee.direct_controls --keys /tmp/direct-keys --native /tmp/scion-evidence --out /tmp/direct-controls
```

[Historical adapter data](recorded/direct/timing.json) includes all 27 sessions. The experiment rotates the adapter order and regenerates salts and keys. These affect the seed, so the draw outcomes may differ on a new run. Each adapter's medians use its certified sessions only. Timings start after client fixture preparation and end with public verification. The local process batches client hash operations to amortize initialization and caches identical submitted bundles per session. The experiment includes no network delay or hardware attestation. The 9,000 sampling trials in the adapter experiment use fixed synthetic directories independently of this timing experiment.

[Substitution controls](direct_controls.py) use the same ten Ethereum fixture keys in both tests. Each substituted proof must verify against the alternative root. Verification under the independently reconstructed log root must then fail at the proof check. Signature failures and malformed transcripts are not counted as successful controls. The signed-only and selector-supplied baselines use [the earlier controls](controls.py).

The archive supplies one public certified example per chain, a separate Ethereum member-count example, the timing samples, negative controls and public verification keys. To audit the count example, use the direct audit command with `--chain ethereum --max-members-per-as 3` and both files from `committee/recorded/direct/member-limit`. A fresh setup generates different verification keys. Use the same key directory for proving and auditing a fresh run.
