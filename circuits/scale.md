# Scaling the compliance proof

This experiment isolates one committee's signed-log openings, AS exposure cap and private disjoint group. It has no draw history or negative certificates. This is a separate benchmark circuit. The direct application has its own proving key and verifier.

## Methods

`scale.circom` reproduces the one-draw relation in `committee-direct.circom` for ten members, four private selections, sixteen AS labels and five quaternary levels. It retains all three vector commitments and matches that circuit's 22,658 optimized constraints. Compilation uses Circom 2.2.3 with `--O2` and the default BN254 scalar field. Row names in `recorded-scale` are ordered `N-k-M-D` for seats, private subset size, AS labels and directory depth.

- For larger committees, each vector hash consumes blocks of ten rows. The first block has the original inputs. Subsequent blocks bind the tag, prior digest, block number, fixed committee size and ten rows, with zero padding in the final block. Distinct nonzero identifiers are checked pairwise.
- A mask occupies one field through 128 labels. Wider masks use 128-bit limbs and a Poseidon compression of those limbs as the mask input to the leaf and vector digest. Every bit is range checked, including unused zeroes. The sum of limbs is tested for nonemptiness. Its maximum is below 2^131.
- Exposure comparisons use `78 + ceil(log2 N)` bits since `10000 N (2^64 - 1)` is below the corresponding limit. Position words occupy at most 252 bits. Each position requires 2D bits. At depth five up to 25 positions fit per word.
- A depth-D tree has capacity `4^D`. Only its first N slots contain synthetic members. Identical padding subtrees are hashed once per height. At depth ten we measure ten openings in the depth sweep and 100 openings in the combined stress case, each in a tree of capacity 1,048,576. It excludes the cost of registering or checking that many keys.
- The synthetic witness assigns one AS per member, cycling backwards from label M-1 to exercise the highest limb. The first k seats are disjoint. Every member has unit weight and the cap is 3,000 basis points. The policy circuit processes all M bits per row even for these sparse inputs. The inputs and test salts are public and deterministic.

The field `matrixEntries` counts the serialized terms for the A, B and C linear combinations in the R1CS file. Two circuits with a similar number of constraints can differ in density. At N=25 and M=16 the three matrices contain 1,305,370 terms. At N=10 and M=256 they contain 687,400.

For each cell we compile the R1CS, validate a witness against it and check the expected public signal order. The WASM witness generator must also reject a changed position and a cleared first mask. Width and seat sweeps include cells exceeding the local power-17 parameter file. These cells, intermediate depths 7 and 9, and the two additional group-size checks report constraints only.

Timed cells use snarkjs 0.7.5, Node 22.10.0, a prepared BN254 power-17 file, and one local phase-two contribution per circuit. This laboratory setup is unsuitable for a deployed proof system. A fresh process per cell performs two warm-ups followed by 15 measured proofs of a fixed witness with fresh proof randomness. Proving includes snarkjs reading the proving key and witness from local files. Verification takes a previously loaded verification key and the independently calculated public inputs. Witness construction, compilation, setup, log verification, network I/O and process launch are outside these intervals. Every verification must succeed. Peak RSS is the Linux high-water mark of the combined proving and verifying process, including its worker threads and warm-ups. Proof size counts only compact JSON proof bytes. The process records one proof with its public inputs and laboratory verification key per timed case for independent replay.

The machine was a shared Linux host with an Intel Core i7-13700H. CPU affinity was restricted to logical CPUs 0–11 for timed trials. Preparation for other cells could run on CPUs 12–19. The arrays give all 15 observations. The three-element summaries give the lower quartile, median and upper quartile using linear interpolation between adjacent order statistics.

## Reproduction

Run from the artifact root with dependencies installed under `circuits` from its package.json. Set `CIRCOM` to an absolute Circom executable path if it is not on PATH. The script discovers snarkjs under `circuits/node_modules` or uses `SNARKJS`. No power-of-tau file is required to inspect the records.

```sh
python3 -B circuits/scale.py --only check
node circuits/scale.cjs check circuits/recorded-scale/*.json
```

The Python command checks each row and recomputes quartiles. The Node command verifies the archived proof in each timed row, then changes one public position and requires rejection. This checks internal consistency of laboratory samples, without establishing provenance of a setup.

To recompile all cells and check witnesses without producing proofs, use

```sh
python3 -B circuits/scale.py --out /tmp/scale-counts --power 0
```

For the full run, supply an independently obtained prepared power-17 file. Its SHA-256 digest in the recorded run was `7694cf48142b7a5d23de803a3932d30f3e77f8abec72e337f7bde8dd639c78fc`. Setup and proof values depend on fresh randomness. Times and peak memory also vary with the hardware and operating environment.

```sh
export PTAU=/absolute/path/to/prepared-pot17.ptau
taskset --cpu-list 0-11 python3 -B circuits/scale.py --out /tmp/scale-replay
```

Adjust or remove taskset on a different host. To choose a subset, repeat `--case N k M D`. Timings use k=4 and depths 5 and 10. Run with `--all-timings` to include additional cases that fit the setup. The `--work` option retains generated files. With the same `--work` directory and parameters, the `--only build`, `--only prepare` and `--only time` stages can be run individually in that order. Use a new work directory for each study.
