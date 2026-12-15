# First-draw election timings on fresh inputs

The [public batch](recorded/quiet/public.json) contains the laboratory verification key and 30 Groth16 proofs with 243 public signals each. The [observations](recorded/quiet/sessions.json) are in session order. [Summaries](recorded/quiet/summary.json) give the sample median and 10th and 90th percentiles, using linear interpolation at zero-based index `p × (n − 1)` for quantile `p` and sample count `n`. The summaries separate successful elections from exhausted searches. A positive `first` is the winning draw, numbered from one. Zero denotes exhaustion.

## Check the archive

Install the prerequisites in [the election guide](first.md). Run the following from the project root.

~~~sh
python3 -B -m committee.quiet_bench committee/recorded/quiet
~~~

The checker verifies every proof, checks distinct directory identifiers and matching public outcomes, and recomputes the original timing summaries. It prints a new warm verification median separately. The public signals suffice for proof verification. Repeating the full application audit requires the enrollment log and checkpoint. The [standalone transcripts](recorded/first) support this separate check.

## Collect a fresh sample

Use the native verifier and prepared election keys described in [the election guide](first.md). Run setup before the timing experiment and let it finish. Choose a CPU set available to both processes. For the reported sample, both commands used logical CPUs 0 through 11 on a shared Linux Intel Core i7-13700H with Python 3.12.3, Node 22.10.0 and snarkjs 0.7.5. CPU affinity restricts placement and leaves residual system load possible.

~~~sh
sample=$(mktemp -d)
taskset -c 0-11 python3 -B -m committee.first_eval \
  --native "$SCION_EVIDENCE" --keys "$work/keys" --sessions 30 --out "$sample/runs"
taskset -c 0-11 python3 -B -m committee.quiet_bench "$sample/archive" \
  --collect "$sample/runs"
~~~

Each session enrolls 100 of 1,000 synthetic Ethereum-style keys. Four primary routes each serve 22 keys and six routes each serve two. The policy limits exposure to three seats per AS and requires four members with pairwise disjoint masks. Each key declares one route. The search draws up to eight committees of ten seats each. Every session has fresh signers, commitments and a new draw sequence. All sessions reuse one proving key. The voting and shared-backup controls run separately and are excluded from these observations. Random sampling changes the outcomes and times on repetition.

The recorded batch used the full-log verifier and predates the change to separately derived enrollment salts. Salt generation occurs before the timed intervals. The circuit, verification key and public input format are unchanged. All 30 full logs passed a second audit with the updated implementation. The compact audit path is a separate experiment.

## Timing intervals

* `proveMs` measures a fresh Node process from the call to `groth16.fullProve` through the public-signal equality check. This includes witness generation and proving key reads. Process startup, input preparation, setup and self-verification are outside the interval. Cold means the process is new and the OS file cache may already be populated.
* `verifyMs` measures the prover's immediate self-check in that process.
* `auditMs` measures a separate call to the application verifier, including subprocess launches, configuration and finalized-log checks, all 100 enrollment signatures, root reconstruction, draw replay, output validation and proof verification. Enrollment, beacon delivery and network transfer are outside the interval.
* `warmMs` measures proof encoding checks and Groth16 verification of each session once in a shared Node process. Two preliminary checks use the first exhausted and first successful proofs. Their times are discarded. Loading the key, reconstructing public inputs and checking the enrollment log are outside the interval.
* `receiptBytes` counts the serialized application receipt, including the first index, announced keys and proof. Exhaustion has an empty list of keys.
