# Matched single-draw proof timings

The [positive and exact decision circuits](positive-counts.md) use ten seats,
16 labels and the same public-row format. The passing instance has identical
synthetic keys, weights, commitments, masks and salts for both variants. The
positive witness includes flags selecting the first four members. The exact
decision also runs on two separate failures. One exceeds the exposure cap
and admits a quartet. The other respects the cap and has no disjoint quartet.
The two failure proofs return zero. These inputs are controlled examples.

## Procedure

Circom 2.2.3 compiles each circuit with `--O2`. Each Groth16 setup uses a
prepared power-16 file and a fresh local phase-two contribution. Both setups
finish before timing begins. One persistent Node process per variant runs
on the same eight logical CPUs, 12 through 19. Only one of the two processes
performs work at a time during measured rounds. Jobs on other CPU cores can
still affect these results.

Each input receives two warmups and ten measured trials. The four cases
rotate by one place every two rounds. Within each pair of rounds the second
reverses the order of the first, balancing which passing case comes first.
Keys and inputs are reused, with fresh proof randomness for every trial.
A trial measures snarkjs `fullProve` including witness calculation, then
`verify` with a loaded verification key and independently reconstructed
public signals. Data preparation, setup, process startup, signature checking,
enrollment and log auditing are outside both intervals. The recorded peak RSS
is the Linux process high-water mark including worker threads for each
variant. The exact worker covers all three cases.

The [record](../committee/recorded/decision/timing.json) contains individual
observations, medians and empirical 90th percentiles using linear interpolation
at rank 0.9 times the number of intervals between ordered samples.
Proof size counts compact JSON bytes. Each case includes the first measured
proof. Verification recomputes all public signals and summary statistics,
checks each archived proof and tests rejection after flipping its output.
Small samples on shared hardware support a descriptive comparison only.

## Reproduction

Install the Node dependencies declared in `circuits/package.json`. To verify
the archived samples from the project root, run

```sh
python3 -B circuits/decision-timing.py --verify
```

To collect new measurements, use an available CPU set and supply the
prepared parameter file. Set `CIRCOM` to an absolute executable path if needed.
The command creates temporary proving keys for testing. New keys, proofs
and times will differ.

```sh
export PTAU=/absolute/path/to/pot16.ptau
taskset -c 12-19 python3 -B circuits/decision-timing.py --output /tmp/decision-trials.json
```
