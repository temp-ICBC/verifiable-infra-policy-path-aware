# Proofs over committed nodes and paths

## First qualifying draw

[First-draw proof](../committee/first.md) verifies eight candidate committees in one circuit. [Scaling benchmarks](scale.md) separately study the one-draw compliance baseline.

## Direct committee enrollment (v6)

The [direct circuit](committee-direct.circom) checks each selected validator's private AS set against its position in a public log of signed commitments. The same ten sets support a private disjoint group and a limit on the number or voting weight of members using each AS. The [committee replay](../committee/README.md) verifies a recorded v6 proof and the signed log.

Run the [witness tests](committee-direct.test.cjs) from this directory with Node 22 and Circom 2.2.3. They exercise scattered log positions, reordered keys, substituted masks and invalid policy witnesses without a proving key.

```sh
npm install
node committee-direct.test.cjs
```

The [proof specification](committee-proof.md) distinguishes v6 from the earlier application-signed directory (v4) and selector-supplied masks (v5). Each circuit uses its own verification key.

## Earlier attachment and overlap experiments

The attachment demo generates a Groth16 proof that ten different committed node identifiers have at least four distinct attachment AS numbers in an issuer-endorsed snapshot. The joint demo also proves the two-leg transit-overlap policy for the same ten peers. Both use the ten entries selected in [the policy fixture](../policy/example.json). The signer is a local test authority that accepts the synthetic enrollment and path records as true.

## Run the demo

Install Circom 2.2.3 on your PATH. From this directory, install the pinned Node dependencies and run the demo. The default run generates its test parameters locally and removes its build directory on completion.

```sh
npm install
npm run demo:attachment
npm run demo:joint
```

The optional environment variables `CIRCOM` and `SNARKJS` select other executable locations. `PTAU` accepts an existing phase-2-prepared BN254 Powers of Tau file with power at least 11 for attachment or 13 for the joint circuit. The local ceremony, proving and verification run under the same operator. A relying party needs an independently trusted setup and verification-key distribution for deployment. [Circom](https://github.com/iden3/circom) · [snarkjs setup and verification](https://github.com/iden3/snarkjs)

## Statement and wire format

The four public inputs, in order, are `scope`, `epoch`, `selection`, and `evidence`. The epoch is an unsigned 64-bit integer. The private inputs are ten ordered node identifiers, ten corresponding AS numbers, and two independent secret blindings. Each AS number lies in the inclusive range from 1 to 2⁴⁸−1. The circuit enforces ten distinct nonzero node identifiers. It counts the first occurrence of each AS number and enforces a minimum count of four. The four distinct ASes may appear at any positions in the selection. The complete count stays private.

The commitments use circomlib's fixed-arity Poseidon instances over the BN254 scalar field. Subscripts give the exact input count, and arrays expand in selection order. The numerical tags and arities are fixed in the circuit. Each blinding in the demo consists of 31 fresh random bytes interpreted as an unsigned big-endian integer. [circomlib](https://github.com/iden3/circomlib) · [Poseidon](https://www.usenix.org/conference/usenixsecurity21/presentation/grassi)

```text
selection = Poseidon₁₄(1, scope, epoch, selectionBlind, node[0], …, node[9])
evidence  = Poseidon₁₃(2, selection, evidenceBlind, asn[0], …, asn[9])
```

Both sides must agree on the bytes identifying each node and scope. For the fixture, a node ID is the first 31 bytes of SHA-256 over ASCII `zk-scion/attachment/v1/node`, a zero byte, and the UTF-8 fixture name. The same procedure with ASCII `zk-scion/attachment/v1/scope` encodes the scope. Integers use big-endian byte order. A deployment must define a unique encoding for each application's registered key, including its algorithm, and authenticate its association to the AS. The modeled AS label here is a single numeric identifier in an agreed registry and namespace.

The example issuer signs ASCII `zk-scion/attachment-diversity/v1/issuer`, a zero byte, and the four public values each encoded as an unsigned 32-byte big-endian scalar. The verifier rejects noncanonical decimal public inputs and checks the issuer's Ed25519 signature on this exact message. Exported function `verifyAttachment(trusted, artifact)` expects the verifier to provide the current scope and epoch, the application's expected selection commitment, the authorized issuer public key, and the verification key for this circuit. Malformed encodings throw, and failed authentication and invalid proofs return false. An integrating application must reject both outcomes. The separate commitments let the application pin the ordered selection while the issuer pins its attachment labels.

## Joint proof

The first four public fields have the meanings above. A fifth, `routeCommitment`, must match the selector's expected route. The joint issuer signs all five fields under the separate domain `zk-scion/selection-and-transit/v1/issuer` followed by one zero byte. Configure the verifier with the joint circuit's verification key.

```text
leg[j] = Poseidon₁₃(3, src[j], dst[j], length[j], pathId[j], paddedAS[j][0], …, paddedAS[j][7])
routeCommitment = Poseidon₅(4, selection, routeBlind, leg[0], leg[1])
```

Each endpoint slot indexes the ordered selection at positions 0–9. The same attachment array used in the diversity check also supplies the required source and destination ASes. The path gadget checks the active lengths, zero padding, AS ranges, direction, simple paths, distinct directed pairs and the intersection cap. Each path handle is a nonzero 248-bit value. The demo hashes a synthetic descriptor label into this field. An integrating application needs a canonical descriptor derived from the actual segment and interface choices, and an issuer that checks its correspondence to the AS sequence.

The joint demo produces one proof for the expected pair of routes and two for alternatives. One alternative changes a transit AS while preserving the overlap count. The other changes an interface-level descriptor label while preserving the entire AS sequence. Both alternatives verify against their own commitments. Both are rejected against the original expected route. A third candidate with two shared interior ASes fails the circuit even when all its commitments are recomputed.

| Compiled with Circom 2.2.3 and `--O2` | R1CS constraints | Public fields |
|---|---:|---:|
| Attachment | 1,813 | 4 |
| Attachment and transit overlap | 5,401 | 5 |
| Four pairwise-disjoint provider envelopes | 1,533 | 5 |
| Four provider envelopes with private depth-four Merkle openings | 6,537 | 5 |

These are circuit sizes for normalized synthetic records. Native certificate checks, SCION path reconstruction, production enrollment, and real site or infrastructure evidence would change the cost and trust model.

## Evidence and privacy boundary

The verifier learns the public inputs and the threshold outcome. The prover and demo issuer see the underlying rows. Equal public commitments link presentations by design. If the verifier takes its expected selection or issuer key from the prover, a substituted group or issuer can satisfy a different claim.

The Ed25519 endorsement models the interface to a future collector. Connecting it to SCION requires authenticating control-plane evidence and verifying application-key attachment credentials as described in the project design. Service location, provider ownership, and traffic traversal require their own evidence. The numerical AS circuit cannot establish those facts. The attachment demo also does not authenticate a larger eligible directory or test whether a sampler selected its peers fairly.

## Four mutually diverse members

The [provider circuit](providers.circom) proves that exactly four privately chosen positions among ten distinct enrolled identifiers have pairwise-disjoint provider upper bounds. Its finite namespace supports 1–16 provider IDs. In this profile the overlap cap is zero. A positive proof certifies the same four members for all true dependency sets contained in the authorized upper bounds. A missing proof gives an auditor no conclusion about whether disjoint sets exist.

The [input adapter](provider-input.cjs) accepts the schema in [the synthetic example](provider-example.json). The snapshot has five fields:

| Field | Meaning |
| --- | --- |
| `scope`, `epoch` | Canonical application label and an unsigned 64-bit epoch rendered as a decimal string. |
| `context` | A lower-case 64-character hex digest of the independently authorized context for the selection. The issuing integration must bind the relevant path choices, evidence types, trusted time and authority configuration. Digests over low-entropy metadata may require secret blinding for confidentiality. |
| `providers` | Ordered array of 1–16 distinct canonical provider labels defining the scope of the policy. An honest normalizer must map aliases that describe the same modeled fault domain to the same bit. |
| `rows` | Exactly ten ordered records with distinct `node` identifiers and an `upper` field. An array is a certified upper bound on all relevant dependencies in the specified universe. An empty array means the issuer asserts the empty set. Explicit `null` represents complete uncertainty over that universe and sets every in-scope bit. Unknown names, repeated names and missing fields are rejected. |

Each row's private mask is converted to 16 constrained bits. Ten private boolean flags must sum to four. For each provider bit the circuit constrains its total occurrences among flagged rows to zero or one. This enforces all six pairwise intersections at once. The verifier pins five fields in this order:

```text
scope     = fieldId("scope", scopeLabel)
epoch     = verifier-approved uint64
selection = Poseidon14(1, scope, epoch, selectionBlind, node[0..9])
context   = fieldId("provider-context", JSON.stringify([contextHex, orderedProviderNames]))
evidence  = Poseidon14(5, selection, context, evidenceBlind, upper[0..9])
public signals in order = [scope, epoch, selection, evidence, context]
```

`fieldId` comes from [the shared runtime](demo-runtime.cjs). String labels are valid UTF-8 in NFC form with leading and trailing whitespace excluded. The domain-separated Ed25519 authorization covers the bytes `zk-scion/provider-diversity/v1/issuer`, a zero byte, then all five fields as unsigned 32-byte big-endian numbers. The verifier independently fixes the public fields, authorized normalizer key and circuit verification key.

From this directory, `npm run test:providers` compares private subset selection with explicit six-pair tests in all 1,024 ten-host model assignments and checks parser and commitment boundaries. `npm run demo:providers -- --runs 5` generates real proofs and tests substitutions. The default uses an ephemeral demo normalizer and locally generated circuit keys. `--snapshot /path/rows.json` takes externally supplied normalized records.

For a separated test, provision an Ed25519 normalizer key and independently prepare the circuit parameters. The following commands use new output directories under a private work directory:

```sh
work=$(mktemp -d)
openssl genpkey -algorithm Ed25519 -out "$work/normalizer.pem"
node setup-providers.cjs "$work/keys"
node authorize-providers.cjs provider-example.json "$work/normalizer.pem" "$work/issuer"
npm run demo:providers -- --snapshot provider-example.json \
    --authorization "$work/issuer/authorization.json" --setup "$work/keys" \
    --runs 5 --out "$work/presentation"
node verify-providers.cjs "$work/issuer/pins.json" "$work/presentation/proof.json" "$work/keys/vkey.json"
```

The normalizer first authenticates the source records and the selector's approved decisions, then runs the authorizer. The example JSON is synthetic. `authorize-providers.cjs` signs the normalized snapshot supplied by its caller; semantic authentication of raw SCION bytes and infrastructure assertions belongs to that caller. The authorizer emits the verifier's public `pins.json` separately from the prover's private `authorization.json`, which contains both commitment blindings. Supply the verifier's pins and verification key through independent trusted channels. The prover obtains the authorized snapshot, openings, endorsement and proving key. It checks the public authorization against its own recalculation before generating a proof, without needing the signing key. The default one-process demo's combined `trust.json` models configuration for local experimentation. Accepting such a file from an untrusted prover would let that party choose the statement and keys.

The demo's JSON reports wall-clock witness generation, Groth16 proving and verifier-call latency for each repetition. The prover launches a new snarkjs CLI per repetition; times include process startup and artifact I/O. The verifier runs in one Node process so its first call includes cryptographic initialization. The setup command reports compilation and local key generation once. A run with precomputed keys reports key loading separately. The JSON proof byte count excludes public inputs and the issuer signature and varies slightly with coordinate encoding. These are measurements over normalized evidence. Native evidence collection, validation and TEE overhead require separate measurements.

## Private Merkle openings for the same four-member policy

The [Merkle circuit](providers-merkle.circom) accepts the same ten-slot roster, provider namespace, evaluation epoch, and normalized upper sets. A separately authorized issuer authenticates one current root covering ten normalized records. The application uses a custom, perfect 16-leaf Poseidon tree. A row at occupied position `i` binds the scope and epoch through the roster commitment, the service key at that slot, and the authorized route/evidence context. The row salts are independently generated, uniformly random 31-byte values. The six padding leaves have a separate domain tag.

```text
occupied leaf = Poseidon7(6, selection, context, i, node[i], upperMask[i], salt[i])
padding leaf  = Poseidon4(8, selection, context, i)
internal node = Poseidon3(7, left, right)
public fields = [scope, epoch, selection, root, context]
signature     = Ed25519 over "zk-scion/provider-merkle-16/v1/issuer", a zero byte,
                and the five canonical fields in the above order
```

Inside the proof, four private, strictly increasing indices must lie in 0–9. Each selects the corresponding service from the committed roster; its four index bits determine left/right order in its authentication path. The circuit checks four independently salted leaf openings to the same pinned root, range-checks each 16-bit mask, then checks pairwise disjointness. It requires the roster opening, four masks, four salts and sixteen sibling fields. A prover can present a positive certificate using just the relevant openings; identifying a suitable four can require broader private information off-circuit. Our harness supplies the original normalized snapshot to the selection algorithm and loads only the chosen opening files. Directory queries for those files may disclose the selection to the directory if distributed over a network.

The trusted normalizer verifies original cross-ISD credentials and the gateway fixture's signed SHA-256 inventory before reissuing these normalized records. The circuit authenticates the Poseidon root. Establishing agreement with the original SHA-256 inventory still depends on the normalizer. The tree format is application-specific, and PLANTS encoding, SCT auditing, consistency between log views, and a cryptographic bridge between the two representations are outside this profile.

### Reproduce the matched gateway comparison

Build the [native verifier](../native/README.md) and install the Circom dependencies above. From the repository root run:

```sh
python3 circuits/compare_merkle.py --native /path/to/scion-evidence --runs 10 --output /tmp/scion-matched-public
```

The script verifies the historical [native fixture](../native/fixture/trust.json), passes its output to the [application evidence verifier](../integration/evidence.py) with the gateway inventory, and uses the same normalized rows, signer, public context, and blinded roster commitment for both proofs. A separate issuance process verifies the first arm's signed statement and openings before signing the second root with the same issuer key. The script deletes the signing key before either prover starts, pins both public statements and verification keys before each run, and checks the resulting receipts in fresh Node processes. Independent local Groth16 parameter generation takes place once per profile. Optional `--dense-keys` and `--merkle-keys` accept prebuilt key directories. A common external `PTAU` must support power 13 or higher for the Merkle circuit.

The [recorded comparison](recorded-merkle/summary.json) contains ten proof-generation and verification samples per profile on the identical roster. With Circom 2.2.3, snarkjs 0.7.5, Node 22.10.0 and an Intel Core i7-13700H, the measured results were:

| Profile | Constraints | Median witness | Median proving (range) | Median verification (first call) |
| --- | ---: | ---: | ---: | ---: |
| All ten upper masks in a single Poseidon commitment | 1,533 | 65.0 ms | 525.0 ms (507.9–593.9) | 22.4 ms (262.0) |
| Four private membership paths to the issuer's Poseidon root | 6,537 | 86.2 ms | 794.3 ms (756.4–860.7) | 14.7 ms (239.4) |

Both profiles use the same five-scalar public input width and Groth16 verifier algorithm. The timings cover one host, one roster and one implementation. Each arm includes its public issuer statement, key and final receipt. The retained artifacts contain public verification data; all masks, leaf salts, selection blindings, private indices and branch siblings stay out of the receipts. The synthetic source fixture used for reproducibility is independently available. From the repository root verify these archived outputs with:

```sh
node circuits/verify-providers.cjs circuits/recorded-merkle/dense/pins.json \
    circuits/recorded-merkle/dense/proof.json circuits/recorded-merkle/dense/vkey.json
node circuits/merkle-providers.cjs verify circuits/recorded-merkle/merkle/pins.json \
    circuits/recorded-merkle/merkle/proof.json circuits/recorded-merkle/merkle/vkey.json
```

The Merkle harness checks that modifying a selected salt, sibling, slot, provider mask, context or root invalidates the witness. It also constructs internally consistent trees whose rows share a provider or refer to the wrong roster service. Their valid hash paths still fail the combined policy and roster checks. The private openings use sixteen uncompressed sibling fields; branch sharing and larger directory sizes would change the comparison. This fixed-size experiment measures the cost of authenticating four rows of a ten-member roster.
