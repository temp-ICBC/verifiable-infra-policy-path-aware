# SCION application committee demo

The [chain adapters](chains/README.md) supply synthetic Ethereum, Solana and Sui checkpoints for an auxiliary committee. All examples run offline. Use Python 3.10+ with `cryptography` (tested with 41.0.7), Node 22 and npm. Run the commands from the repository or extracted artifact root.

## First qualifying draw

Follow the [election protocol](first.md) for proof replay, fresh setup and experiments. The election proof covers all eight candidate draws. The v6 baseline below separately checks compliance at one public draw.

## Direct enrollment (v6)

Validators send encrypted SCION evidence to a software model of a trusted execution environment (TEE) and signed commitments to a separate [public log](registration.py). The auditor checks the signatures, reconstructs the root and matches each winner to its log position. The [proof](../circuits/committee-proof.md) checks the per-AS limit and the existence of a private group of four with disjoint AS sets.

```sh
npm --prefix circuits install
python3 -B -m committee.audit --direct --chain ethereum --at 1796051909 \
    --keys committee/recorded/direct/keys --pins committee/recorded/direct/ethereum/pins.json \
    --receipt committee/recorded/direct/ethereum/receipt.json
```

For Solana or Sui, change both the chain name and transcript directory. The auditor needs the verification key, checkpoint, log and other public configuration from an independent source. The [protocol description](direct.md) covers the trust assumptions, the earlier direct enrollment measurements and the substitution tests. The log reveals participating keys. The lab models signing-key delegation and attestation, with no hardware isolation. The proof covers policy compliance on committed AS sets. It cannot certify route completeness, validator location or draw fairness.

### Generate a fresh direct proof

Build the [native verifier](../native/README.md) at `/tmp/scion-evidence` and install Circom 2.2.3. Use new directories for keys and results. An optional `PTAU` environment variable can point to a prepared BN254 Powers of Tau file of power 15 or higher.

```sh
node circuits/committee-direct.test.cjs
node circuits/committee-proof.cjs setup-direct /tmp/direct-keys
python3 -B -m committee.direct_demo --chain ethereum --native /tmp/scion-evidence \
    --keys /tmp/direct-keys --out /tmp/direct-run
```

Use `--eligible` to vary enrollment, `--backup` to authorize both routes per key and the [policy options](#choosing-a-policy) to vary the per-AS rule. Only qualifying draws carry a policy proof. The stub passes decrypted evidence and witnesses to its helpers through pipes. It saves only public pins and a receipt. Use the same policy and the newly generated keys when auditing a fresh receipt.

## Application-signed comparison (v4)

The earlier `committee.demo` workflow uses a signed enrollment batch and an application-signed AS directory. Its Python-only mode runs the software stub and simulated packet exchanges without generating a proof.

```sh
python3 -B -m committee.demo --chain ethereum
python3 -B -m committee.demo --chain solana --shared
python3 -B -m committee.demo --chain sui --eligible 9
```

The three outcomes are a passing committee, a weighted fallback and an insufficient enrollment result. The public output identifies its assurance level by the number of verified proofs. Use the following commands to verify the committee proofs for all policy settings, the path-only failover proof and the joint exposure and disjointness proof, run the Python tests and recompute all 9,000 selection outcomes and the route-switch counts.

```sh
npm --prefix circuits install
sh committee/check.sh
python3 -B experiments/committee_draws.py
```

The archive contains the verification keys and public receipts. These are reproducibility fixtures. A deployed verifier would obtain its trusted keys, checkpoint, challenge, expected roots and beacon independently of the presenter. Published fixture salts, test beacon values and the test registrar seed let a reviewer reconstruct all individuals' records. Never use these credentials or the software signing key for enrollment outside this experiment.

### Public verification of v4 receipts

Use this verifier for a strict policy decision. It accepts only the authenticated v4 proof. Its inputs are a checkpoint, independent configuration, audit time, verification key and the signed receipt. It does not reconstruct the election or read private paths or Merkle openings.

```sh
python3 -B -m committee.audit --chain ethereum --at 1796051909 \
    --keys committee/recorded/keys --pins committee/recorded/ethereum/pins.json \
    --receipt committee/recorded/ethereum/receipt.json
```

The three `--chain` choices reconstruct public synthetic checkpoints. For an independently authenticated export use `--snapshot FILE`. The time above is the first second of the historical 300-second window. A live application must use its own trusted clock and reject stale configurations. Treat the receipt as untrusted. Obtain `pins.json` through an independent application channel. It contains the application key, pre-beacon anchor with the signed AS root, and subsequently published beacon value. The proof cannot establish the timing of publication.

## Choosing a policy

The application chooses the rule before the draw. Use the same option for issuance and verification. Pair `committee.direct_demo` with `committee.audit --direct` for v6 and `committee.demo` with `committee.audit` for v4. The policy digest binds both the unit and the bound. The receipt cannot supply either. Fallback sampling still uses the checkpoint weights.

| Option | Per-AS rule in addition to the disjoint group | Synthetic Ethereum v4 example |
|---|---|---|
| `--max-members-per-as L` | At most L distinct members can use each AS, with L an integer from 0 to 10 | `recorded/member-limit` uses L = 3 |
| `--max-vote-bps B` | At most B basis points of the total voting weight can use each AS | `recorded/vote-limit` uses B = 5000 |
| `--disjoint-only` | No additional constraint, equivalent to L = 10 | `recorded/disjoint` |

With no option, the demo replays the original benchmark policy of 4,000 basis points. The compiled circuit fixes N = 10, k = 4 and a 16-AS catalog. The policy parameters may change without replacing the verification key. The following example audits the recorded count policy.

```sh
python3 -B -m committee.audit --chain ethereum --at 1796051909 \
    --keys committee/recorded/keys --max-members-per-as 3 \
    --pins committee/recorded/member-limit/pins.json \
    --receipt committee/recorded/member-limit/receipt.json
python3 -B -m experiments.as_policy_family
```

The [exhaustive experiment](../experiments/as_policy_family.py) compares policies on the same 1,024 sets of route permissions. Table I includes AS exclusion and separation of two named services, which were tested by enumeration. These additional predicates require circuit changes for a zero-knowledge proof.

## Fresh application-signed proofs (v4)

Use the [native verifier build instructions](../native/README.md) to create the SCION executable. Install Circom 2.2.3 and the dependencies above. The setup command creates a new local ceremony and must use a new directory. A prepared phase-2 BN254 Powers of Tau file of power 15 or higher can be supplied in PTAU. New receipts reference the new verification keys.

```sh
work=$(mktemp -d)
node circuits/committee-policy.test.cjs
node circuits/committee-proof.cjs setup "$work/keys"
node circuits/committee-proof.test.cjs "$work/keys"
for chain in ethereum solana sui; do
    python3 -B -m committee.demo --chain "$chain" --keys "$work/keys" \
        --native /tmp/scion-evidence --require-diversity --out "$work/$chain"
    python3 -B -m committee.demo --chain "$chain" --keys "$work/keys" \
        --verify "$work/$chain" --require-diversity
done
python3 -B -m committee.combined --keys "$work/keys" --out "$work/combined"
python3 -B -m committee.combined --keys "$work/keys" --verify "$work/combined"
```

With no native executable the harness checks the archived Go report against a fixed SHA-256 digest. With the executable it replays the original signed segment bundle and requires equality with that report. The timing study starts from the in-memory projection and verified report. The frozen audit interval is the 300 seconds starting at Unix time 1796051909. A synthetic checkpoint at epoch 42 supplies the validator set for application epoch 43. The dates do not represent any live chain epoch.

## Matched timing comparison

The application-signed timing study compares signed decisions, proofs over service-chosen masks (v5 benchmark), and proofs that also authenticate every member's records (v4). The harness rotates the execution order over nine repetitions for each adapter and requires the same ordered committee in every mode. Start from the v4 keys generated above.

```sh
node circuits/committee-proof.cjs setup-unbound "$work/unbound"
python3 -B -m committee.evaluate --keys "$work/keys" --unbound-keys "$work/unbound" --repeats 9 > "$work/evaluation.json"
```

The timings include the software selector and fresh Node processes for proof generation and verification. Authenticated issuance includes the application's work before selection. The measurements record each run's total, application preparation and remaining service time. Medians of the parts need not sum to the median total. Setup, collection of external evidence and hardware attestation are excluded.

## Evidence substitution controls

The [controls](controls.py) use ten synthetic keys and keep the service signature valid. One assignment exposes 159/311 of the votes to one AS despite a disjoint quartet. A second assignment exposes at most 124/311 but has no disjoint quartet. The selector claims a qualifying committee using a different assignment. Each v4 control has a genuine Groth16 proof verified first against the alternative root. The test then changes only that public root to the independently pinned one and requires a cryptographic rejection. The service signature and the unbound proof each accept the false decisions. The [direct enrollment controls](direct_controls.py) repeat the test with signed log entries.

```sh
python3 -B -m committee.controls --keys committee/recorded/keys \
    --unbound-keys committee/recorded/unbound/keys --verify committee/recorded/controls
python3 -B -m committee.controls --keys "$work/keys" \
    --unbound-keys "$work/unbound" --out "$work/controls"
```

## Joint AS exposure and path disjointness

The [combined experiment](combined.py) uses unit weights for ten keys. It authenticates their primary and backup choices on the same laboratory SCION network. Services 1, 5, 6 and 7 may switch independently. The same four members have disjoint paths in all 16 states, and no AS supports more than four members. Adding service 8 violates only the cap. Replacing service 7 with service 2 violates only disjointness.

```sh
python3 -B -m committee.combined --keys committee/recorded/keys --verify committee/recorded/combined
```

The circuit uses the AS unions for both tests. The harness independently enumerates every allowed state. Across all 1,024 permission sets the maximum for each AS agreed with the union calculation. In total 386 sets met the cap, 320 maintained a fixed quartet, and 225 met both conditions. This experiment fixes the signed source lists and switch permissions. It omits the election and beacon.

## Failover with a fixed group of four

The [failover experiment](failover.py) uses a separate set of ten service keys. The application verifies the signed primary and backup choices for each endpoint pair. We model independent permissions to switch between those choices. Each mask bit authorizes one service to use its backup. This permission rule is a laboratory assumption. No SSFN records are involved.

Of 1,024 possible sets of permissions, 451 pass when all authorized services switch, 371 pass in every permitted state if the four members may change, and 320 retain a single qualifying group in every state. The checker enumerates all 59,049 combinations of permissions and realized switches. For each permission set it compares the intersection of valid quartets over its states with the valid quartets obtained from the union of each service's permitted AS sets. The circuit checks disjointness of the unions. The application computes the unions and binds both signed list digests and the permissions to a dedicated context.

The standalone disjointness-only example permits services 1 and 5 through 10 to switch independently (bit mask 1009 in decimal, service 1 in bit zero). One Groth16 proof covers the same hidden four in all 128 configurations. With the dependencies installed, replay it from the project root.

```sh
python3 -B -m committee.failover --verify committee/recorded/failover
```

As in the [provider experiment](../integration/README.md), the auditor must obtain the pins in trust.json independently. The bundled copy supplies the expected lab values. To regenerate a proof with a fresh local setup after installing Circom and building the native verifier, use a temporary directory for the private snapshot.

```sh
work=$(mktemp -d)
python3 -B -m committee.failover --native /tmp/scion-evidence --out "$work/routes.json"
node circuits/providers-demo.cjs --snapshot "$work/routes.json" --out "$work/receipt"
python3 -B -m committee.failover --verify "$work/receipt"
```

Adding service 2 gives mask 1011. Passing `--allowed 1011` to the verification command must reject the earlier statement. Using that mask during snapshot creation leaves no fixed quartet to prove. The experiment neither certifies authorization by an outside network operator nor monitors gateway use.

## The application-signed service boundary (v4)

1. A chain module returns the chain, network, checkpoint, epoch, weight unit and canonical list of positive-weight keys. Supply an alternative projection via `--snapshot FILE` in place of `--chain NAME`. The demo still assigns network attachments synthetically. The projection's completeness and finality require external authentication.
2. The application signs an ordered enrollment batch with one record per identity including explicit absences. For each of 100 enrolled identities it binds an attachment, selected path identifier, and validity interval. This assignment is synthetic. In particular, key possession for real validator keys is outside this demo. The [earlier enrollment experiment](../integration/README.md) checks signatures by separate laboratory service keys.
3. Before the beacon, [application preparation](endorsements.py) verifies the signed batch and derives eligible rows against the pinned path catalog. The application signs a Poseidon root over the derived AS masks together with a descriptor binding the SHA-256 roots, catalog, interval, snapshot, policy and beacon round. It generates the publication key outside the selection service and supplies private openings separately. Trusting SCION's AS certificates does not establish a blockchain key's enrollment. The demo assumes the binding is accurate and simulates independent publication locally.
4. The service returns a session anchor before accepting the designated beacon. It samples up to eight committees without replacement within each attempt. A full pass requires four mutually disjoint endpoint-inclusive AS paths and the chosen per-AS bound. With no pass, the service samples without replacement in proportion to remaining vote weight. It labels this fallback and issues no diversity proof. Fewer than ten eligible keys yield no committee. Invalid evidence, a failed exchange or a proving error aborts the run.
5. The [EPIC L3 simulator](epic.md) exchanges a synthetic application packet and confirmation for each seat. The digest of the ten exchange summaries, elected keys and tier enter the proof context alongside the frozen inputs, nonce, service key and beacon. The [proof bridge](../circuits/committee-proof.md) uses the same ordered keys and context for both checks. The auditor reconstructs the policy weight commitment from unit weights or checkpoint weights. An ephemeral Ed25519 key signs the complete result.
6. For v4, `service.verify_lab` checks the pinned context, receipt signature, application signature, active validator keys and proof. It derives the public root input from the pinned certificate. The demo additionally reconstructs the disclosed laboratory records and reruns the sampler in `demo.replay_selection`. This extra replay requires the private rows. Use both `--keys` and `--require-diversity` to demand a certified outcome. The latter flag alone checks the outcome tier.

## Interpreting the v4 experiments

The software stub offers neither memory isolation nor hardware attestation. It has a one-shot interface, but an operator could start another process. A production integration would need independent registration and beacon commitments, authenticated evidence delivery, an attested signing and channel key, and a policy for equivocation or silence. With an authenticated verification key and an independently fixed application root, policy integrity does not require the service to behave honestly. A compromised service can still leak its private inputs. The proof assumes unique, complete and accurate enrollment records for each key. The application establishes the correspondence to the SHA-256 directory and verifies native SCION evidence outside the circuit. The proof does not check fairness, actual forwarding or the fallback trigger.

The [recorded evaluation](recorded/evaluation.json) separates primary, balanced and shared-transit assignments. Each baseline block of 100 assigns 22 identities to each route of the unique disjoint quartet and two to each remaining route. Balanced occupancy gives each route ten candidates. The shared control routes every service via the same transit AS. The seed includes the complete frozen context, so changing the snapshot changes the draw. The three input profiles are synthetic test cases. The [analytical lottery](../experiments/committee_draws.py) studies a separate equal-weight, single-label policy.
