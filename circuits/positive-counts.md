# Public-row circuit comparison

Run from the artifact root with Circom 2.2.3 and the dependencies declared
in `circuits/package.json`. Set `CIRCOM` to an absolute executable path if
the compiler is outside PATH.

```sh
python3 -B circuits/positive-counts.py --verify
```

The driver generates temporary variants of [first-draw.circom](first-draw.circom)
and compiles with `--O2 --r1cs --wasm`. Each uses ten seats and the same
Poseidon row commitments, exposure tests, and public inputs per draw.
A verifier must authenticate the rows, enforce distinct keys within each draw
and check ranges for the positive 64-bit weights and cap before verifying
the circuit. These checks are external. The synthetic rows use unit weights,
a cap of 3,000 basis points, and deterministic salts. No signatures, setup,
proving, timing or application-level enrollment enter this comparison.

| Relation | 16 labels | 172 labels | Public inputs |
| --- | ---: | ---: | ---: |
| Positive certificate | 5,028 | 22,812 | 32 |
| Exact decision | 5,773 | 28,861 | 32 |
| Eight-draw election | 46,191 | 230,895 | 242 |

The two label columns count compiled constraints. Each circuit has one
additional public output. In temporary variants the mask bound increases to
248 bits, below the BN254 scalar field capacity. The 172-label cases use
synthetic data and set bit 171. The application circuit remains unchanged.

For the positive certificate, a prover supplies ten private Boolean flags
summing to four. Each AS must occur at most once among the flagged rows and
the committee must satisfy the cap. The output is constrained to one.
The exact decision checks all 210 possible quartets and returns zero or one.
The election combines eight exact decisions to identify first success or
exhaustion. The cost difference between the first two rows isolates the
extra constraints for an exact decision using the same public-row format.

At both widths the [witness checks](positive-counts.cjs) reuse the same
ordered inputs across variants. They check a passing committee and two
failures. The first failure has four disjoint rows but exceeds the exposure
cap. The second meets the cap, with ten members split into three groups of
size four, three and three. The first group consists of the four three-element
subsets of a four-label set. Each remaining group uses a distinct common
label. Rows within each group always intersect, ruling out a quartet.

The positive witness generator rejects both failures, three flags, a choice
of four overlapping rows and a substituted mask with its original leaf.
The exact decision returns zero for both failures and rejects the substituted
opening. Eight-draw tests return indices one, eight and zero. For all
successful witness generations the script checks the output, public inputs
and every R1CS constraint. These synthetic sequences test the decision logic.
They provide no estimate of appointment probability.
