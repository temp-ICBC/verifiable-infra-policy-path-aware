# RIS-derived compliance witnesses

This check connects the offline [RIPE RIS analysis](README.md) to the
[scaled compliance circuit](../../../circuits/scale.md). It exercises a
single committee at a time. It does not evaluate the first-draw election
circuit, verify signatures, generate a proof, or infer route availability.

From the artifact root, install the dependencies in `circuits/package.json`
and make Circom 2.2.3 available on PATH or set `CIRCOM` to its absolute path.
Use the private historical input directory described in the RIS analysis.

```sh
python3 -B circuits/ris-witness.py INPUT_DIRECTORY --verify
```

The Python driver checks the observation metadata against `results.json`,
including the digest of all ordered menus. For each of 739 ordered endpoint
pairs, it forms the union of all ASes across the retained sequences, including
endpoints. The 172 distinct ASNs across all retained menus are indexed in
ascending numeric order from 0 to 171. The index is the bit position starting
at the least significant bit. Positions 172 through 255 remain zero. The
driver independently checks the packed rows against the union of the original
AS sets. Only aggregate diagnostics enter [witness.json](witness.json).

Node constructs a 1,024-slot quaternary Poseidon tree of depth 5. All 739
rows occupy their original positions in the sorted population. The other
slots use the circuit fixture's padding hash. The two 128-bit limbs of each
row, low limb first, feed the Poseidon compression used by both the evidence
digest and the directory leaf. Keys, salts and blinding values are synthetic
and deterministic. Weights are one. With ten seats, 3,000 basis points
permits at most three members per AS. A private set of four members must
also have pairwise disjoint masks.

The driver replays the seeded draws used in the offline analysis and takes
the first example of each of two outcomes. It finds a qualifying quartet by
enumerating four-subsets directly on AS sets. Both samples exercise both
limbs and open against the same directory. The choice of examples tests
agreement with the reference implementation and does not estimate accuracy.

| Input | Check |
| --- | --- |
| First qualifying draw, peak load 3 | Witness satisfies the R1CS at cap 3. |
| First over-cap draw with a quartet, peak load 4 | WASM rejects witness generation at cap 3. Changing only the cap to 4 yields a witness satisfying the R1CS. |
| One upper-limb membership removed from the qualifying draw | The new evidence digest with the old opening fails. Rebuilding the tree and all openings succeeds. Restoring only the old root fails. |

The mutation preserves the cap and disjointness because it deletes one AS
and leaves the affected row nonempty. The final control therefore isolates
the directory binding. Negative results are Circom witness-generator
assertions. For each accepted input the driver compares all ten public wires
against the expected values and runs the snarkjs R1CS checker against all
52,178 constraints. No proving key is required. Compilation uses a temporary
directory. Masks travel through a local pipe and generated witnesses remain
in memory.
