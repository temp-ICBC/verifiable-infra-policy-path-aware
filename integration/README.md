# Replaying a four-of-ten certificate

Two experiments join signed service enrollment and selection to SCION control-plane evidence. Each issues a positive Groth16 presentation and tests it against an unfavorable selection or disclosure. All participants, keys, topologies and provider assertions are controlled laboratory data. The archived receipts are historical audits of the epochs in the fixture trust files.

| Profile | What the ten private masks represent | Control |
| --- | --- | --- |
| `logical` | The AS numbers on ten selected, directed service-to-gateway paths, including both endpoints. The normalizer derives masks from the reference implementation's authenticated forwarding descriptors. | An independently signed choice of alternative paths for the same ten service keys and source/destination pairs passes through one common transit AS. Of 210 four-member subsets, one works on the original selection and zero work on the alternative. |
| `gateway` | Upper bounds on the members' **local gateway-access dependencies** in an issuer-defined universe of five providers. Four rows open under a signed application Merkle root. Each of the six unpresented rows receives the whole provider universe. | Withhold any one of the four openings. The original root and selection remain valid, but the resulting conservative bounds no longer support a positive proof. The full native AS paths in this fixture all share core ASes. |

The verifier for the final proof pins five field elements, a normalizer public key and a verification key. Its public output hides the four chosen positions given these public inputs. Researchers can recover the experimental choice from the intentionally public fixtures. Reusing the same public commitment also links presentations. A TEE is compatible with this design. These measurements used ordinary local processes.

## Reproduce

Use Python 3.10 or later with `cryptography` (tested with 41.0.7), Node 22, Circom 2.2.3, and the SCION Go checkout documented in the [native adapter](../native/README.md). Install the pinned JavaScript packages. Ensure `circom` and `snarkjs` are on PATH. Alternatively set `CIRCOM` and `SNARKJS` to their executables. Setting `PTAU` to an existing phase-2 prepared BN254 Powers-of-Tau file speeds up circuit setup. Without that file the demo runs its own test ceremony.

```sh
npm --prefix circuits install
export PATH="$PWD/circuits/node_modules/.bin:$PATH"
python3 native/build.py /path/to/scion /tmp/scion-evidence --test
python3 -B -m unittest discover -s integration -v
python3 -B integration/replay.py --native /tmp/scion-evidence --profile logical --runs 10 --output /tmp/logical-replay
python3 -B integration/replay.py --native /tmp/scion-evidence --profile gateway --runs 10 --output /tmp/gateway-replay
```

Each output directory must be new. It receives the public verifier pins, verification key, proof with its endorsement, and measurements. The working directory for the private witness, blindings and ephemeral normalizer key is temporary. Lab setup and role separation run on the same machine. A deployment needs an independently provisioned trust store, a trusted Groth16 setup for the accepted circuit, credential governance and, if used, actual remote attestation.

The matched Merkle comparison uses the same gateway snapshot, normalizer key, randomized roster commitment and context in both arms. The second arm checks four private Poseidon branches inside the proof. Run `python3 -B circuits/compare_merkle.py --native /tmp/scion-evidence --runs 10 --output /tmp/merkle-comparison`. A supplied `PTAU` must support power 13 or greater for this circuit. The [recorded comparison](../circuits/recorded-merkle/summary.json) reports each individual sample. Each arm authenticates its own representation of the rows. No proof of equivalence between a PLANTS certificate, SHA-256 directory and Poseidon root is claimed.

To check an archived public receipt without generating a witness or setting up the circuit:

```sh
node circuits/verify-providers.cjs integration/recorded-ten/pins.json integration/recorded-ten/proof.json integration/recorded-ten/vkey.json
node circuits/verify-providers.cjs integration/recorded/pins.json integration/recorded/proof.json integration/recorded/vkey.json
```

Treat the reference pins and verification key as independently obtained auditor inputs. Taking their replacements from the proof sender would allow the sender to change the statement and the circuit.

## How the evidence is joined

1. Replay every AS chain, signed core-segment entry and directed route from the native bundle against the pinned ISD roots and test time. The JSON report is a private intermediate value. Both replay commands invoke the Go verifier directly. Unit tests use its archived expected output.
2. Authenticate two independently signed, current batches for the application selection and registrar enrollment. For each selected service verify a possession signature and require its certified attachment to match the starting IA of the selected native path. The registrar's assignment remains a factual assumption. A possession signature by itself cannot locate a process.
3. In the logical profile, project the traversed ASes including endpoints into a common 48-bit AS-number namespace. In the gateway profile, the inventory authority signs a salted, selection-bound directory header. Each leaf binds its slot, secret 256-bit salt, service key, directed path ID and upper bound. Six padding slots take the tree to depth four. Leaves and branches use separate SHA-256 prefixes. This is an application directory. Its wire format differs from PLANTS Merkle Tree Certificates. A signed full-inventory batch over the same ten services provides the comparison.
4. Authenticate the full roster and treat missing gateway openings conservatively. Because enlarging a dependency set cannot make two sets more disjoint, withholding evidence cannot turn a failing robust four into a passing one. A missing opening is insufficient evidence for a negative statement about the physical world.
5. The normalizer signs commitments to the normalized masks and roster using independent fresh blindings. A separate proving process must use those openings. The final verifier compares the presentation with its independently retained fields, issuer and circuit key. The policy circuit checks distinct identities, exactly four private flags and per-provider disjointness. Its soundness for network facts depends on the normalizer authenticating the original evidence. The circuit does not replay native signature verification.

The raw measurements report native verification as a fresh process (including input/output and parsing), application verification with the fixtures already read, local signed-verdict computation, and separate witness, proving and verification stages. Node CLI stages can include process startup and file I/O. Ten repeated samples on one machine characterize these fixtures. The 300-second application credential window was chosen for the laboratory. It does not measure how quickly independent operators can issue, disclose or refresh records.
