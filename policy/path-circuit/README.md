# Transit AS overlap gadget

`TransitOverlap()` accepts two distinct directed legs whose paths share at most one interior SCION AS number. A leg with two ASes has an empty interior. Each path can contain 2–8 ASes including its endpoints. Eight is a prototype cost bound. The plaintext checker accepts longer simple paths.

## Signals for a parent circuit

| Signal | Constraints and interpretation |
|---|---|
| `selectedAs[10]` | Positive 48-bit AS numbers in the exact order of the selected application keys. Values may repeat. |
| `src[2]`, `dst[2]` | Each pair indexes the corresponding keys in the selection at positions 0–9. The gadget looks up their AS numbers and compares them to the first and last active path elements. |
| `length[2]` | Each length equals the number of active path positions. |
| `path[2][8]` | Each path consists of distinct positive 48-bit AS numbers followed by zero padding. Each internal position in one leg contributes one match for an equal internal position in the other. Reversing an ordered pair produces a different leg. |

The parent must wire the selected ASes to the same authenticated enrollments used for its distinct selected keys, bind both directed slot pairs to the application selection, and derive the exact active path sequences from authenticated SCION evidence. This interface assumes a common canonical AS numbering policy. The gadget alone checks a predicate over supplied numbers. The test harness instantiates a private-input wrapper strictly to exercise the constraints.

## Reproduce the witness checks

The runner uses Python 3, Node.js, a Circom 2.2.3 executable, and a node_modules directory with circomlib 2.0.5 and snarkjs 0.7.5. From the repository root:

```sh
python3 -B policy/path-circuit/test_gadget.py \
  --circom /absolute/path/to/circom \
  --modules /absolute/path/to/node_modules
```

The options also read `CIRCOM` and `NODE_PATH`. The runner compiles an ephemeral BN254 wrapper with `--O2`, interprets `policy/example.json`, and compares 10 cases against the plaintext checker. Six further malformed inputs exercise padding, length, index, and AS-number constraints. It verifies each accepted witness against the R1CS with `snarkjs wtns check` and requires a constraint failure for each rejected witness. The compiler produced 1,692 nonlinear constraints for this wrapper. All generated files live in a temporary directory.
