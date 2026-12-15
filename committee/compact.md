# Independent audit of an announced committee

The [named committee verifier](compact.py) checks exactly the ten keys the
application specifies. It requires no beacon, selection receipt, or service
signing key to establish policy compliance. The application supplies the
finalized header, expected committee, time, policy, and verification key
independently. The local demo uses test files to stand in for these inputs.

Run the public checks from the project root after installing circuit dependencies.

~~~sh
python3 -B -m committee.compact_demo
python3 -B -m unittest committee.test_compact
~~~

For a fresh experiment, prepare the native verifier and committee-direct keys
as in the [direct demo](README.md). Use a new directory for the output.

~~~sh
work=$(mktemp -d)
node circuits/committee-proof.cjs setup-direct "$work/keys"
python3 -B -m committee.compact_demo --generate "$SCION_EVIDENCE" \
    --keys "$work/keys" --folder "$work/committee"
~~~

The application has 102 synthetic Solana node identities. Each delegates
to a distinct ephemeral enrollment key. One node submits nothing. Another
signs the mask for its primary path while submitting both paths. The
software workload checks the signed SCION bytes and excludes the inconsistent
pair. Repeating an accepted pair adds no new registration. The program
checks the precise set of 100 admitted keys before generating a real
committee-direct proof. The public example stores only the finalized
header, committee and audit bundle. The archive cannot reproduce the
private enrollment checks from those three public files alone. Generating
the example again exercises those checks with new keys.

## What is trusted

The application authenticates the checkpoint, delegations, policy, and
workload session. At cutoff the compact finalizer checks the complete
signed log and verifies the Poseidon root. In the same transition it fixes
a SHA-256 root over positions, signed entries, checkpoint weights and
enrollment public keys. It binds the count and context separately. A
mirror supplies the relevant rows with a single binary Merkle multiproof.
Siblings are ordered by depth starting at the leaves, then by position.
The verifier rejects missing, extra, repeated or altered rows. It verifies
all selected signatures, reconstructs the coefficients and checks the
Groth16 proof against the independently pinned header. Correct finalization
of the entire mapping remains an assumption for a verifier that reads only
some rows. A local write-once ledger models this transition.

The compact example reads 10 signed rows and 28 sibling digests. The same
command checks a separate eight-draw election. For this control, a local
application constructs the index from the archived full log and reuses the
existing mask root and draw seed. The verifier derives the row positions
without a list of the participants and checks only 62 distinct rows and
32 sibling digests for the 80 seats. Bundle sizes exclude public headers,
proofs, and assumed application inputs. The election timing experiments
measure the full-log verifier.

## Private openings

Every new client submission sends a fresh 32-byte secret encoded as lowercase
hexadecimal inside the encrypted record. HMAC-SHA-256 of the canonical
profile and a distinct label derives each salt. The record commitment takes
the full 32 bytes encoded as hexadecimal. The mask salt uses the first 31 bytes
of its own output as a big-endian field integer. Secrets renew with each
submission. Earlier public fixtures remain verifiable because the proof
authenticates the committed inputs without publicly opening either salt.

The full-log benchmark takes complete batches. It checks consistency after
a batch is closed and rejects any mismatch. The compact enrollment routine
filters invalid submissions before closure. Neither path establishes the
completeness or operational usability of a declared menu. The software TEE
stub provides no hardware isolation.
