# Direct enrollment and proof timing

This experiment measures the direct Groth16 implementation with ten seats, a fixed disjoint subset of four, a limit of three members per AS, 16 mask bits and a 1,024-slot directory. The enrollment and native measurements use 100 registrations distributed over ten three-AS sequences. Four sequences have 22 registrations each and six have two each. These are synthetic inputs. The protocol is a software simulation on one Linux machine.

## Reproduction

Run these commands at the repository root. Set `SCION_EVIDENCE` to the [native verifier](../native/README.md) executable. Install Python with `cryptography`, Node, Go and the [Circom tools](../circuits/committee-proof.md). The optional `PTAU` variable points to a phase-2-prepared BN254 Powers of Tau file of power 15 or higher. The setup command creates new laboratory keys.

```sh
npm --prefix circuits install
work=$(mktemp -d)
node circuits/committee-proof.cjs setup-direct "$work/keys"
taskset -c 0-11 python3 -B -m committee.benchmark_stages protocol \
  --native "$SCION_EVIDENCE" --keys "$work/keys" > "$work/protocol.json"
taskset -c 12-19 python3 -B -m committee.benchmark_stages native \
  --native "$SCION_EVIDENCE" > "$work/native.json"
```

Adjust or remove the CPU affinity for other machines. Each invocation writes raw samples and summaries to standard output. The [protocol results](recorded/stages/protocol.json) and [native results](recorded/stages/native.json) record 30 samples per measurement on a shared Core i7-13700H Linux host. Protocol measurements used logical CPUs 0 through 11 and the separate native cache study used logical CPUs 12 through 19. Other jobs shared the machine, including CPU, cache and memory resources. Compare cache conditions within the native experiment. The two benchmark commands ran sequentially. Wall time uses monotonic clocks in Python and Node. The summaries give the median and linearly interpolated empirical 10th and 90th percentiles over all samples. They describe run-to-run variation on that host. Fresh keys, salts and proof randomness change the output bytes and may change which committees qualify.

## Protocol measurements

Each of 30 fresh sessions starts with the same synthetic Ethereum checkpoint of 1,000 active identities. A fixed synthetic beacon value, fresh log and new session keys determine the draws. Every enrollment contributes to the enrollment timings. In the recorded run, 17 sessions contained an acceptable draw. For timing proof generation, we cycle in order through those 17 successful statements to obtain 30 independently randomized proofs. The proof samples therefore reuse some committed statements. They do not measure 30 independent elections.

| Measurement in milliseconds | Operations included |
|---|---|
| `enrollment` | Fresh Ed25519 enrollment keys, client encryption, publication and verification of the signed log, decryption, native SCION verification, matching commitments and signing the closing statement. Ten signed bundles repeat across 100 records. Each session begins with an empty bundle cache. |
| `witness` | snarkjs witness calculation from the prepared input, including loading and running the WASM generator. |
| `prove` | Groth16 proving using the in-memory witness. Includes reading the proving key and first use of the required runtime. |
| `selfCheck` | The prover's own verification of the newly generated proof. |
| `proverBridgeCold` | Fresh Node process for input checks, commitments, proof generation and self-check. Contains all three preceding intervals. |
| `logCold` | Validate 100 public signatures and reconstruct and compare the root, including starting and stopping the Poseidon process. |
| `proofBridgeCold` | Start a new Node process, check the receipt format and public commitments and verify Groth16 using the supplied key. |
| `audit` | Complete call to the direct auditor. Includes the preceding two intervals and checks on the session, pinned log, receipt and ordered candidate draw. |
| `logWarm` | Recheck every signature and reconstruct the root in a persistent Poseidon process after one untimed check. |
| `verifyWarm` | Verify each of the 30 fresh proofs using a resident verification key and precomputed public inputs after one warm-up call. |

A [Node preload](benchmark_stages.cjs) splits snarkjs proving into its in-memory witness and proof operations. The independent public audit uses the standard bridge and checks each proof. The public log pin models independently finalized data. The benchmark excludes fixture preparation, setup, checking a live chain's finality, key delegation from a live chain, network traffic, actual hardware attestation and consensus. Committee search and signing the outcome occur outside the timed proof stages. A fixed digest occupies the legacy transport field. There are no simulated packet exchanges in these measurements.

A cold process starts with fresh Node state. Operating system caches may remain populated. The proof and audit intervals overlap, as indicated in the table. In particular, summing medians cannot recover a measured end-to-end latency. The serialization measurements use compact ASCII JSON and include separate byte counts for the proof object, signed receipt and signed public log. The receipt already contains the proof.

## Cache measurements

A separate [public test fixture](recorded/stages/signed/) uses a fresh laboratory PKI with the same ten primary AS sequences as the protocol experiment. All 100 signed segments have distinct segment identifiers and separately generated signatures. Every submission in this fixture uses the same two root configurations and 13 chains. Each call checks one three-AS segment together with both pinned roots and all 13 chains. The native stage includes process startup, input serialization, SCION checks, path normalization and JSON output parsing. It excludes encryption and log handling.

Each replicate runs three workloads in cyclically rotated order. The first two replay the same ten signed bundles with a fresh cache or with caching disabled. The third uses 100 distinct signed bundles with caching enabled. The harness verifies that each workload produces the same ordered AS sequences and executes exactly 10, 100 and 100 native checks, respectively. The cache key is the digest of the submitted bundle. It is local to one workload execution. Concurrent compilation jobs affected part of the native run. All 30 triples are included. Compare paired measurements within each triple to account for varying host load.

To check the archived summaries, verify the signatures of the 100 test segments, and compute the median within-triple speedup, run the following from the repository root.

```sh
SCION_EVIDENCE="$SCION_EVIDENCE" python3 -B -m unittest -v committee.test_benchmark_stages
python3 -B - <<'PY'
from committee.demo import load
from committee.benchmark_stages import margins
rows = load("committee/recorded/stages/native.json")["rowsMs"]
print(margins([{"speedup": r["tenUncached"] / r["tenCached"]} for r in rows]))
PY
```

To generate a new fixture with fresh credentials, use a matching `scion-pki` and the [pinned SCION checkout](../native/README.md). The generator makes a temporary copy of the test PKI generator and requests one signed segment per assignment. Only public inputs are exported.

```sh
python3 -B -m committee.generate_stages "$SCION_CHECKOUT" "$SCION_PKI" "$work/signed"
python3 -B -m committee.benchmark_stages native --signed "$work/signed" \
  --native "$SCION_EVIDENCE" > "$work/fresh-native.json"
```

The optional generator argument `--bazel-output-base` accepts a populated Bazel cache. Replaying the recorded public inputs requires only the native executable.
