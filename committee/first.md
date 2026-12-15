# A proof of the first qualifying committee

This is the election protocol evaluated in *Hidden in Plain Sight*. The application requires an independently finalized log and public randomness. It either appoints the first qualifying committee among eight draws or accepts proof that the budget was exhausted. A timeout neither proves exhaustion nor permits a fallback. The [compliance baseline](direct.md) checks one announced draw separately.

## Check the archived proofs

Use Python 3.10 or later, cryptography and Node 22. Commands below run from the project or extracted artifact root.

~~~sh
npm --prefix circuits install
python3 -B -m committee.first --verify committee/recorded/first/choice
python3 -B -m committee.first --verify committee/recorded/first/empty
python3 -B -m committee.first --verify committee/recorded/first/backup
python3 -B -m committee.first --verify committee/recorded/first/intersection --intersection
python3 -B -m committee.first --verify committee/recorded/first/voting --vote-bps 4000
python3 -B -m unittest -v committee.test_first committee.test_direct_public
python3 -B -m committee.direct_boundaries --keys committee/recorded/direct/keys --verify committee/recorded/direct/boundaries
~~~

The choice transcript has two qualifying draws, at indices 3 and 4. The test reconstructs both using the public laboratory assignment, then checks that only 3 is accepted. Index zero means no qualifying draw. The backup and intersection examples use both routes per key and fresh independent enrollment sessions. The voting example uses the Sui projection. The other first-draw records use the Ethereum projection with a three-member cap. All require a disjoint group of four. Contents of the archive are test data. In deployment the beacon and finalized log must be supplied by the application, never by an untrusted prover or the same archive as the receipt.

## Reproduce from signed test records

Build the [SCION verifier](../native/README.md) and install [circuit dependencies](../circuits/committee-proof.md). Use Circom 2.2.3, snarkjs 0.7.5 and a prepared phase-one parameter file of power 16 or higher. Set CIRCOM to the compiler, PTAU to this file and SCION_EVIDENCE to the native executable. Without PTAU the setup helper generates laboratory parameters locally. Never use these local setups or the simulated attestation for a live election.

~~~sh
work=$(mktemp -d)
node circuits/first-draw.cjs setup "$work/keys"
python3 -B -m committee.first --native "$SCION_EVIDENCE" --keys "$work/keys" --out "$work/result"
python3 -B -m committee.first --verify "$work/result"
python3 -B -m committee.first --native "$SCION_EVIDENCE" --keys "$work/keys" --backup --intersection --out "$work/common"
python3 -B -m committee.first --verify "$work/common" --intersection
python3 -B -m committee.first_eval --native "$SCION_EVIDENCE" --keys "$work/keys" --out "$work/trials"
python3 -B -m committee.first --native "$SCION_EVIDENCE" --keys "$work/keys" --repeats 32 --out "$work/repeated"
python3 -B -m committee.first_warm committee/recorded/first/choice
python3 -B circuits/first-counts.py
~~~

A fresh log changes the draw seed. The benchmark commits 100 of 1,000 active identities. One key has one primary route by default. The --backup option declares both primary and backup, and --intersection changes the signed projection from the union to the intersection. By default weights are one and L is three. Use --vote-bps with a voting cap for generation and verification. Keys and policy are fixed in the log configuration. The verifier derives the first qualifying index from a public output of the circuit and checks the corresponding ordered keys. It accepts an empty list only upon proof of exhaustion. Fewer than ten participants cannot initiate this protocol.

## What verification establishes

1. An independent [application ledger](finality.py) fixes the configuration digest, ordered signed-log digest, Merkle root and count in a write-once slot for chain, network and target epoch before the designated beacon. The ledger models finality locally. Authentic finality, current round, key mapping and checkpoint completeness are external inputs. The [Solana control](delegation.py) uses a separate domain to sign enrollment delegation with each synthetic node key.
2. Clients publish signed rows and encrypt native records and salts for a [software workload](direct.py). The workload checks that the records produce the signed masks. The [boundary experiments](direct_boundaries.py) demonstrate that omitting a route can pass, and that corrupt conversion can accept an inconsistent declaration by a colluding signer. The stub protects no plaintext from its host. No data-plane enforcement, censorship resistance or guaranteed publication is assumed.
3. [Public replay](direct.py) fixes 80 ordered seats. For each, the verifier selects the signed leaf by validator key, supplies that key's field encoding and the application coefficient, and checks distinct membership per draw. The [circuit](../circuits/first-draw.circom) opens those public leaves with secret masks and salts. There are 242 public inputs and one output. Each seat contributes three inputs. The two remaining inputs are the directory identifier and cap. The log root is checked outside the circuit. Direct signed-row lookup avoids separate in-circuit Merkle paths.
4. For each quartet the circuit sums shared AS counts over six pairs. The product of all 210 sums vanishes exactly when at least one group works. This checks both positive and negative verdicts. The circuit uses a backward recurrence on all eight private decision bits. Only the earliest success or zero is exposed. With knowledge soundness, honest setup and binding commitments, the proof guarantees this result on the signed masks. It cannot certify route completeness, permissions or actual use.
5. The log exposes participation, and the checkpoint exposes weights. Decoding the published index reveals a prefix of failed draws. [The menu study](menu_study.py) measures inference from winning keys alone on a fixed synthetic population. Reusing the public fixture assignments for a live deployment would reveal the private classes.

## Timing and analysis

The current evaluation uses the [matched checkpoint workloads](checkpoint_bench.md) and [fresh sessions](quiet_bench.md). See the [compact audit](compact.md) for admission before finalization and row proofs. The [selection study](selection_study.md) compares likelihood and frequency scores at different draw budgets. The separate [operator calculation](operator_study.py) can be checked with the following command.

~~~sh
python3 -B -m committee.operator_study --verify
~~~

### Historical timing controls


[Cold sessions](recorded/first/sessions.json) contain 30 measurements, each with a fresh log and benchmark key reuse. In 17 sessions at least one draw qualified. Cold witness and proving time runs from the call to snarkjs fullProve through evaluation of the returned public signals. Cold audit includes process launches, log checks, draw replay and verification. The election runs used logical CPUs 12 through 19 on a shared i7-13700H Linux host. Concurrent setup jobs increased contention. [Warm trials](recorded/first/repeated/times.json) use a separate fixed exhaustion instance on CPUs 0 through 11 after the scaling jobs finished. Entries are [verification ms, witness and proving ms]. Omit two warm-ups and retain the next 30. The standalone [verification samples](recorded/first/warm.json) use a fixed successful receipt and prepared inputs, also after two warm-ups. Percentiles use linear interpolation at (sample count minus one) times the quantile. The verification timings exclude public input construction unless the measurement is a full audit. Measurements are descriptive, with no speed ranking across different sessions.

The compiled [draw-budget sweep](recorded/first/constraints.json) varies the number of draws, leaving every decision gate unchanged. The separate [compliance scale study](../circuits/scale.md) varies seats, group size, mask width and directory depth. The [staged measurements](benchmark_stages.md) document enrollment, cache and one-draw timings.

~~~sh
python3 -B -m committee.menu_study --verify
python3 -B -m committee.ris_study INPUT_DIRECTORY --verify
~~~

The first command reproduces the primary-only sampling profiles, the inference control, the exact seat counts and the second SCION topology study. The graph uses the unique edge triples from the pinned SCION reference topology. Interface suffixes and parallel adjacencies are removed. A route may ascend provider links, take a core segment or one peer edge and descend to a customer, without repeated vertices. It is an offline graph experiment. The second command requires [historical RIS observations](recorded/ris/README.md). Only aggregates and a digest are included. Neither experiment measures an individual validator's traffic.
