# Ten-seat checkpoint election

This [public batch](recorded/checkpoint/) uses the first four primary routes in the signed laboratory fixture. The native verifier authenticates each record. The experiment checks disjointness of all four AS sets, including endpoints, before enrollment. The four paths occupy twelve labels in the thirteen-label dictionary. The circuit has sixteen positions. Every tenth key in the 1,000-key synthetic Ethereum checkpoint enrolls. Assigning keys cyclically gives 25 per route. Draws are uniform over keys, and every vote counts once. An AS may occur at most three times among ten seats. Because three routes can serve at most nine seats, every qualifying committee also contains a disjoint quartet.

## Reproduce the checks

Install the dependencies in the [election guide](first.md). Run from the project root.

~~~sh
python3 -B -m committee.checkpoint_bench_report committee/recorded/checkpoint
~~~

The checker audits each complete signed log and announced result. It independently computes the first qualifying index from the laboratory assignment and compares the recorded summaries with the raw observations. The command also repeats warm verification and replays the separate beacon experiment. A real verifier would need authenticated checkpoints, keys and randomness from an independent source. All archived transcripts are laboratory public inputs and proofs.

To repeat generation, build the native verifier and prepare the election keys as in the election guide. After setup finishes, run the following.

~~~sh
sample=$(mktemp -d)
taskset -c 0-11 python3 -B -m committee.checkpoint_bench --blocks 5 \
  --native "$SCION_EVIDENCE" --keys "$work/keys" --out "$sample/runs"
taskset -c 0-11 python3 -B -m committee.checkpoint_bench_report "$sample/runs" --collect
~~~

## Appointment probability

There are four permutations of the seat pattern (3,3,3,1) and six of (3,3,2,2). Hypergeometric counting gives 4,073,300,000,000 qualifying committees among 17,310,309,456,440 possible subsets. Independent uniform draws therefore produce an appointment by eight with probability 0.8830822691. The [simulation](recorded/checkpoint/beacons.json) supplies an independent check. It fixes the first signed log and draws 10,000 fresh hypothetical beacon values for the same beacon round, using domain-separated SHA-256 with a fresh seed and a counter. The reported histogram includes exhaustion at index zero. The first enrolled key is the preferred key in a comparison of earliest versus discretionary selection. Divide its counts by the number of appointed committees for conditional probabilities. Each replay uses the ordinary public sampler and an independent count-based test of eligibility. Replays produce no new proofs.

The simulation produced 8,828 appointments in 10,000 trials. The 95% Wilson score interval for the appointment fraction is 87.63%–88.90%, conditional on the fixed log. The first qualifying draw included the preferred key in 845 appointments (9.57%). Allowing the selector to choose any qualifying draw increased this count to 1,698 (19.23%).

## Timings

The [timing sample](recorded/checkpoint/summary.json) deliberately includes five first-draw successes, five late successes on draws five through eight, and five exhaustions. Each session starts with fresh keys, enrollment, salts and finalization. After closure a test harness samples independent 256-bit values until it obtains a vector in the target stratum. Only that vector enters issuance and audit. The harness rotates the three strata across blocks. This sampling procedure estimates costs conditional on outcomes and must never be used by a deployed selector. Appointment probabilities come from the separate experiment above.

Each session runs in a fresh Python process on a shared Linux Intel Core i7-13700H, with CPU affinity 0–11, Python 3.12.3, Node 22.10.0 and snarkjs 0.7.5. The prebuilt proving key occupies 55,646,180 bytes. One proof has 242 public inputs and one output. Each summary combines measurements per session and interpolates percentiles linearly at index `p × (n − 1)` in sorted order. Each stratum contains only five trials, so the upper percentiles are descriptive.

* `preMs` covers the preparation of 100 encrypted submissions, enrollment checks, local finalization and reading the pinned state. As in the full-log implementation, the gateway caches repeated signed bundles within a session. The fixture provides four distinct bundles.
* `issueMs` includes constructing public inputs, choosing the earliest draw, starting Node, generating the witness and proof, the prover's self-check and returning the receipt. Its `proveMs` component runs from snarkjs fullProve through comparison of the public signals.
* `auditMs` covers a full independent application verification, including signature and root checks on all 100 rows, reconstructing the eight draws, verifying the receipt and proof, and process startup.
* `postMs` measures wall time from supplying the selected beacon through completion of the audit. `totalMs` spans preparation through audit, excluding the laboratory search for a suitable timing vector. Neither interval includes fixture indexing, setup, network transmission, real finality delay, hardware attestation, voting or checkpoint publication.
* `peakChildKiB` is the Linux maximum resident set size of the largest child process of the session, including its threads. It excludes the parent and does not sum concurrent processes.
* [Warm verification](recorded/checkpoint/warm.json) checks the fifteen distinct proofs sequentially in one Node process after one exhausted and one successful warm-up. Input reconstruction and log checks are outside this separate measurement.

## Twelve draws at the same policy and population

The [twelve-draw harness](checkpoint12.py) uses a temporary copy with a changed
circuit, public input count, draw budget, policy digest and verifier. It uses
a separate verification key and new signed logs. The matched timing strata
have three trials each for first success, late success on draws 9 through 12,
and exhaustion. The late successes happened on draw 9 in all three trials.
The original eight-draw program remains unchanged.

~~~sh
python3 -B -m committee.checkpoint12 --verify committee/recorded/checkpoint12
~~~

To regenerate the experiment use a prepared power-17 parameter file, set
the environment variables in the [election guide](first.md) and run

~~~sh
work=$(mktemp -d)
taskset -c 0-11 python3 -B -m committee.checkpoint12 \
  --native "$SCION_EVIDENCE" --collect "$work/checkpoint12"
~~~

The [build](recorded/checkpoint12/build.json) has 69,287 constraints and
362 inputs plus the output index. At identical per-draw probability, 11
attempts give 94.77% and 12 give 96.00%. The latter is the smallest fixed
budget reaching the illustrative 95% target. Separate hypothetical beacon
replays produced 9,578 appointments in 10,000 trials. The 95% Wilson interval
is 95.37% to 96.16%. The first key appeared in 988 of these appointments and
could have appeared in 2,461 with selector choice. The timed sessions were
deliberately stratified on a shared host. Comparing durations across budgets
does not isolate a causal effect of the additional four attempts.
