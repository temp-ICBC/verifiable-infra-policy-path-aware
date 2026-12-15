# verifiable-infra-policy-path-aware

Circuits, experiments and recorded measurements for *Hidden in Plain Sight:
Verifiable Infrastructure Policies in Blockchain Committees*.

The prototype checks how many committee members can share an autonomous
system (AS) and whether a subset has pairwise disjoint AS sets. Validators
commit to their declared network dependencies before the election. An
auditor can verify a named committee or check that the selector returned
the first qualifying draw in a public sequence. If all draws fail, the
selector can prove exhaustion. The proof keeps individual AS sets and
the qualifying subset private.

## Dependencies and pinned versions

| Component | Version used for the experiments | Purpose |
|---|---|---|
| Python and cryptography | 3.12.3 and 41.0.7 | Protocol, signatures and experiments |
| Node.js | 22.10.0 | Proof and witness helpers |
| snarkjs, circomlib, circomlibjs | 0.7.5, 2.0.5, 0.1.7 | [Locked JavaScript dependencies](circuits/package-lock.json) |
| Circom | 2.2.3 with `--O2` | Fresh circuit compilation |
| Go and SCION | 1.26.4 and [2c6b19766449](https://github.com/scionproto/scion/tree/2c6b1976644970af8ab003d54c288c08595cddc3) | Native verification of the signed SCION fixtures |
| Powers of Tau | BN254, power 16 or 17 | Fresh setup for eight or twelve draws, respectively |

To verify the signed path segments independently, follow the
[native build instructions](native/README.md). Set `SCION_EVIDENCE` to
the absolute path of the resulting executable before running the full
suite to enable the four native tests. For new proofs, follow the
[election setup](committee/first.md) and [twelve-draw procedure](committee/checkpoint_bench.md).
The twelve-draw harness builds its variant in a temporary directory.
Keep the original verification keys with their recorded transcripts.

## Quick start

Run from the repository root on Linux with Python 3.11 or later, the
Python `venv` module, Node.js 22 and npm.

```sh
bash bench-kit/setup.sh
bash bench-kit/run-benchmarks.sh demo
```

Setup installs Python dependencies in `.venv/` and JavaScript dependencies
in `circuits/node_modules/`. The demo verifies archived Groth16 proofs
offline. It needs no SCION connection, blockchain node or proving key.

| Demo | Expected result |
|---|---|
| Named committee | 10 signed rows and 28 sibling hashes, 6,673 bytes |
| Compact election audit | 62 signed rows and 32 sibling hashes, 35,050 bytes |
| Two qualifying draws | The verifier accepts ten seats from draw 3. Both draws 3 and 4 qualify. |
| Exhaustion | The verifier confirms zero qualifying draws. |

The [election tests](committee/test_first.py) also check that the verifier
rejects draw 4 and a false claim of exhaustion for the same election.

## Running the benchmarks

```sh
# Inspect the recorded results using only the Python standard library.
python3 bench-kit/summary.py

# Audit 24 checkpoint transcripts and replay 10,000 beacons per draw budget.
bash bench-kit/run-benchmarks.sh checkpoints

# Run the complete local suite, including both checkpoint replays.
bash bench-kit/run-benchmarks.sh all
```

The replay recomputes appointment probabilities and timing summaries,
verifies the proofs and measures warm verification again. The proving times
below come from the original runs. [Fresh measurements](committee/checkpoint_bench.md)
require the native verifier, a circuit compiler and setup parameters.

| Draw budget | Exact appointment probability | Beacon replay | Median proving time | Median warm proof verification |
|---|---:|---:|---:|---:|
| 8 | 88.31% | 8,828 / 10,000 | 3.14 s | 14.9 ms |
| 12 | 96.00% | 9,578 / 10,000 | 5.23 s | 15.6 ms |

The checkpoint workload assigns 100 validators equally to four disjoint
routes. Ten seats are drawn with a limit of three members per AS. Proving
includes witness generation. Warm verification uses a preloaded key and
prepared inputs. The timing trials cover immediate success, late success
and exhaustion in equal numbers. The beacon replays estimate availability
separately.

## Repository map

| Directory | Contents |
|---|---|
| [bench-kit/](bench-kit/) | Setup, replay commands and a summary of archived measurements |
| [committee/](committee/) | Enrollment, signed commitments, Merkle openings, selection and public verification |
| [committee/recorded/](committee/recorded/) | Public test transcripts, verification keys, timing samples and analysis results |
| [circuits/](circuits/) | Circom sources, Groth16 helpers, circuit tests and scaling experiments |
| [native/](native/) | Go verifier for SCION trust roots, AS certificates and signed path segments |
| [experiments/](experiments/) | Exhaustive checks of route choices and policy predicates |
| [integration/](integration/) | Earlier end-to-end experiments on authenticated network evidence |
| [policy/](policy/) | Reference policy checker and boundary tests |

## Reproducing the paper's results

For individual commands, activate the environment with `source .venv/bin/activate`.
The table links each result to its inputs or instructions.

| Paper result | Command or data |
|---|---|
| Fig. 1, enrollment and audit | [Signed rows and compact audit](committee/compact.md) · `python3 -m committee.compact_demo` |
| Fig. 2, committee compliance circuit | [Merkle openings](circuits/committee-opening.circom) · [Policy constraints](circuits/committee-gates.circom) · [Public inputs](circuits/committee-proof.md) |
| First qualifying draw and exhaustion | [Election circuit](circuits/first-draw.circom) · [Verifier](committee/first.md) · `python3 -m unittest committee.test_first` |
| Table I, route permissions | `python3 -m experiments.as_policy_family` and `python3 -m unittest committee.test_failover` |
| Table II, reference topology | `python3 -m committee.menu_study --verify` · [Graph and source revision](committee/recorded/scion-default.json) |
| Table II and Fig. 3, historical routing data | [RIPE RIS aggregate results](committee/recorded/ris/results.json) · [Input format and sampling procedure](committee/recorded/ris/README.md) |
| Table III, operator influence | `python3 -m committee.operator_study --verify` |
| Table IV, checkpoint costs | `bash bench-kit/run-benchmarks.sh checkpoints` · [Eight draws](committee/recorded/checkpoint/) · [Twelve draws](committee/recorded/checkpoint12/) |
| Table V, compliance circuit scaling | `python3 circuits/scale.py --only check` and `node circuits/scale.cjs check circuits/recorded-scale/*.json` · [Methods](circuits/scale.md) |
| Positive witness and exact decision | `python3 circuits/decision-timing.py --verify` · [Matched proof timings](circuits/decision-timing.md) |
| Inference on synthetic route classes | `python3 -m committee.selection_study --verify` · [Selection study](committee/selection_study.md) |

The RIPE Routing Information Service (RIS) experiment uses historical BGP
observations as hypothetical route choices. The public outcomes of repeated
elections can reveal information about those choices. With a budget of
eight draws, the observer ranked validators by exposure to AS1299 with a
median ROC AUC of 0.863 over ten sequences of 1,000 elections. The summary
script reads this aggregate. Recomputing it requires the original historical
responses, which are excluded from this repository.

```sh
python3 -m committee.ris_study /path/to/ris-input --verify
```

## Scope of verification

The chain adapters use synthetic Ethereum, Solana and Sui checkpoints.
The [key delegation experiment](committee/delegation.py) uses synthetic
Solana keys. The enrollment service models a trusted execution environment
in software. It checks signed SCION records outside the circuit. The proof
checks the policy on the committed AS sets. Route completeness, actual
forwarding and hardware isolation remain outside the experiment.

The public fixtures expose laboratory assignments for independent checks.
A deployment would require independently authenticated checkpoints, logs,
beacons and verification keys. The local proof setups are for research use.
