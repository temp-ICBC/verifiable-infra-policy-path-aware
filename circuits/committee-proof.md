# Verifying committee policies over authenticated evidence

## Direct enrollment (v6)

The [direct circuit](committee-direct.circom) checks ten private AS sets under the root of a public log. Each validator signs a salted commitment to its enrollment record and a Poseidon leaf for its AS set in the same [registration message](../committee/registration.py). The validator sends the record and salt through the encrypted channel. The software TEE stub checks the SCION evidence and recomputes both commitments outside the circuit.

The auditor verifies the signatures and reconstructs the tree from the leaves ordered by validator key. It derives a tenth public input from the winners' positions in that log. With zero-based indices, `positions = sum(slot[i] * 1024**i for i in range(10))`. The first winner occupies the least significant ten bits. The [opening constraints](committee-opening.circom) reconstruct each slot from five base-four branch selectors. A valid leaf in another signer's slot cannot substitute for the winner's leaf.

The Groth16 proof covers the committed AS masks. The signed log exposes participation, and the proof leaves the mapping from raw evidence to masks, key delegation and log completeness to the enrollment protocol. The stub provides no hardware isolation. See the [direct demo](../committee/README.md#direct-enrollment-v6) for the archived audit, native verifier and fresh key setup.

## Application-signed directory (v4 comparison)

1. Before the designated beacon, the application authenticates its checkpoint and enrollment and verifies the SCION catalog. TRC-rooted certificates authenticate the AS keys used to sign control-plane records. The link from a validator key to an authorized path is an application assumption. The [directory descriptor](../committee/endorsements.py) binds the snapshot, SHA-256 roots, policy, catalog, validity interval and beacon round.
2. The application derives a nonempty 16-bit mask for each eligible key using the same ordered AS numbers, including endpoints, for all paths. For independent route changes it uses the union of each member's permitted AS sets. It builds a [Poseidon tree](committee-directory.cjs) and signs the profile, descriptor digest, route label and root with Ed25519. The application publishes the commitment independently of the selector.
3. The selector supplies private membership paths for all ten validators. The same identifier and mask enter both the leaf and policy checks.
4. The [receipt verifier](../committee/service.py) authenticates the descriptor and root against independent pins, checks the service signature, checkpoint, validity interval and policy, and supplies the expected root to [Groth16 verification](committee-proof.cjs).

The tree has five levels of four children, with capacity for 1,024 records. Let `d` encode the directory digest, `n` the validator identifier and `H` Poseidon over the BN254 scalar field. The application enforces unique keys and samples a fresh 31-byte salt for each occupied leaf.

```text
occupied leaf = H(32, d, n, mask, salt)
padding leaf  = H(34, d, 0, 0, 0)
parent        = H(child[0], child[1], child[2], child[3])
```

At each level, four private Boolean selectors sum to one. The selected child must equal the previous hash. The final hash must equal the public root.

## Policy and public inputs for v4 and v6

The [policy constraints](committee-gates.circom) enforce ten distinct nonzero identifiers and positive 64-bit weights. Each AS may carry up to `capBps` basis points of the total policy weight. To limit an AS to L members the application sets every coefficient to one and encodes the limit as `10000 * L / N`, exact for N = 10. A voting limit uses the checkpoint weights and the prescribed basis points. Setting L = N disables the additional sharing constraint. Exactly four private selection bits must be set, and no AS may occur in two selected masks. Each condition holds throughout the authorized route configurations when tested on the unions.

| Position | Signal | Source |
|---|---|---|
| 1 | `scope` | Expected application scope |
| 2 | `epoch` | Target epoch from the checkpoint |
| 3 | `selection` | Recomputed commitment to the ordered validators, scope and epoch |
| 4 | `context` | Digest of the pinned anchor, beacon and announced result |
| 5 | `stakes` | Recomputed commitment to unit or checkpoint weights |
| 6 | `capBps` | Application limit expressed in basis points |
| 7 | `evidence` | Blinded commitment to the elected AS masks |
| 8 | `directory` | Field encoding of the public configuration digest (v6) or application descriptor digest (v4) |
| 9 | `routeRoot` | Independently pinned log root (v6) or application-signed root (v4) |
| 10 | `positions` | Canonical decimal string encoding the ten winners' slots (v6 only) |

The selection commitment uses tag 1. Each vector commitment binds its tag
(21 for weights, 5 for AS masks), the selection commitment,
context, blinding value and ten entries in committee order. The
`committee-groth16/v6` and `committee-groth16/v4` payloads contain the proof, AS commitment,
and blindings for the public keys and weights. The proof reveals no AS masks,
leaf salts, AS blindings or subset indices. In v6 the log makes the membership paths public.

## Trust assumptions for the v4 comparison

- **Public inputs.** The auditor independently obtains the application key, signed root, chain checkpoint, policy and circuit verification key. The setup and test keys serve only the laboratory experiment.
- **Evidence quality.** The application must correctly derive the masks, use consistent AS labels and include every authorized choice. The circuit checks membership under the root. The application verifies AS certificates, signed path segments and correspondence to the SHA-256 directory outside the circuit.
- **Privacy.** The service sees all submitted records and openings. The proof
  hides private inputs from the auditor. Repeated outcomes and auxiliary data
  may still reveal associations. The published laboratory fixtures support
  independent reconstruction. The software stub provides no hardware isolation.
- **Selection.** Membership establishes that every selected key appears in
  the committed directory. The proof does not establish that all eligible
  candidates were included, that earlier draws failed, or that a fallback was
  justified. It does not establish which paths carried live traffic.

## Reproducing the v4 and v5 comparison

From the repository root, install the [circuit dependencies](README.md) and
make Circom 2.2.3 available via `PATH` or `CIRCOM`. For faster setup, point
`PTAU` to a phase-2-prepared BN254 Powers of Tau file of power 15 or greater.
Each setup command creates a new key directory.

```sh
work=$(mktemp -d)
node circuits/committee-policy.test.cjs
node circuits/committee-proof.cjs setup "$work/keys"
node circuits/committee-proof.cjs setup-unbound "$work/unbound"
node circuits/committee-proof.test.cjs "$work/keys" "$work/unbound"
python3 -B -m committee.demo --chain ethereum --keys "$work/keys" --require-diversity
```

The [v4 witness tests](committee-policy.test.cjs) exercise the compiled
circuit, including changes to masks that preserve the policy and recomputed
commitments but conflict with the original root. The [bridge tests](committee-proof.test.cjs)
also check the public inputs, receipt format and rejection of older formats.

For the v4 bridge, both JSON inputs carry a nonempty `scope`, unsigned 64-bit
decimal string `epoch`, 32-byte lowercase hex strings `context` and `directory`,
a canonical decimal string `capBps` in the range 0 to 10000, ten distinct `keys`, ten positive unsigned 64-bit decimal strings `weights`
and a canonical decimal field string `routeRoot`. The prover also receives ten positive 16-bit integers `upper` and ten `openings` in the same order. Each opening contains `salt`, `branch[5][4]` and `pick[5][4]` from leaf to root.

```sh
node circuits/committee-proof.cjs prove "$work/keys" INPUT.json OUTPUT.json
node circuits/committee-proof.cjs verify "$work/keys" PUBLIC.json OUTPUT.json
```

The v4 verifier needs only `committee-policy.vkey.json` from the key
directory. Its caller authenticates the public inputs, including the application signature. Use the [committee replay](../committee/README.md) to check the complete presentation.

## Explicit benchmarks

Circom 2.2.3 with `--O2` produced the following counts. Membership adds 18,430 constraints.

| Mode | Circuit | Constraints | Public inputs |
|---|---|---:|---:|
| Direct enrollment (v6) | [Signed log positions](committee-direct.circom) | 22,658 | 10 |
| Application-signed (v4) | [Committee policy](committee-policy.circom) | 22,658 | 9 |
| Unbound benchmark (v5) | [Selector-supplied masks](committee-unbound.circom) | 4,228 | 7 |

The unbound mode omits `directory`, `routeRoot` and `openings`. The public audit accepts v6 with `--direct` and v4 by default. The separate timing study uses the v4 and v5 keys generated above.

```sh
python3 -B -m committee.evaluate --keys "$work/keys" --unbound-keys "$work/unbound" --repeats 9
```
