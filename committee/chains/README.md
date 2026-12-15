# Offline chain adapters

Each adapter projects a pinned validator snapshot into the same inputs for an **application committee**. The host chain retains its own validator election, finality rules and randomness. Run the following from the repository root with Python 3.10 or later.

```sh
python3 -B -m unittest committee.test_chains -v
python3 -B - <<'PY'
from committee.chains import example, normalize
for chain in ("ethereum", "solana", "sui"):
    source = example(chain, 1000)
    snapshot = normalize(source)
    print(chain, snapshot["unit"], len(snapshot["members"]), snapshot["members"][0])
PY
```

## Input contract

Supply a dictionary with exactly five fields. Use `example(chain, 10)` to inspect a small, JSON-compatible fixture. Replace it with a trusted export for another run.

| Field | Meaning |
|---|---|
| `chain` | `ethereum`, `solana` or `sui` |
| `network` | Stable, case-sensitive network identifier chosen by the relying application, e.g. a genesis identifier. Limited to 128 ASCII characters matching `[a-zA-Z0-9][a-zA-Z0-9._:-]*`. |
| `checkpoint` | Finalized 32-byte state or block identifier encoded as `0x` followed by 64 lowercase hex digits. Convert native encodings to this representation during export. |
| `epoch` | Snapshot epoch as an unsigned 64-bit JSON integer. The application may target a later epoch. |
| `data` | Chain-specific projection below. Extract exactly the named fields and retain full integer precision. |

The caller authenticates the checkpoint, network, epoch, complete validator set and the correspondence of the projection to that checkpoint. Pin these together independently of the selection service. An untrusted caller can invent a convincing snapshot containing a genuine checkpoint digest. This parser has no RPC client, finality verification, membership proof verification or validator key possession checks. When consuming JSON, reject duplicate object keys before normalization.

## Chain-specific inputs

### Ethereum

`data` is an array of records from a single finalized beacon state. Each record contains `pubkey` (48 bytes as lowercase `0x` hex), `activation_epoch`, `exit_epoch` and `effective_balance` (canonical uint64 decimal strings). Check every key for uniqueness, including inactive entries. Retain positive effective balances with `activation_epoch <= epoch < exit_epoch`. The output unit is `effective_balance_gwei`. The active interval alone makes no assertion about slashing status, uptime or future participation.

See the [consensus active-validator predicate](https://ethereum.github.io/consensus-specs/specs/phase0/beacon-chain/#is_active_validator), [Validator fields](https://ethereum.github.io/consensus-specs/specs/phase0/beacon-chain/#validator) and [Beacon API encodings](https://github.com/ethereum/beacon-APIs/blob/master/types/primitive.yaml).

### Solana

`data` contains both `current` and `delinquent` arrays. Each record contains `nodePubkey` and `votePubkey` (Base58 for 32 bytes), `epochVoteAccount` (boolean) and `activatedStake` (uint64 JSON integer). The exporter must obtain a consistent bank view. A separate epoch query and vote-account response alone cannot authenticate that common view.

Count every vote account at most once across both arrays. Include accounts marked for the epoch with positive activated stake. Sum those balances by validator node identity. A node splitting stake over two vote accounts gets one candidate slot. The output unit is `activated_stake_lamports`. This policy includes delinquent nodes with qualifying stake and makes no liveness claim. It does not reconstruct the native leader schedule.

See [getVoteAccounts](https://solana.com/docs/rpc/http/getvoteaccounts), [vote-account fields and units](https://docs.rs/solana-rpc-client-api/latest/solana_rpc_client_api/response/struct.RpcVoteAccountInfo.html) and [Agave's epoch stake records](https://github.com/anza-xyz/agave/blob/master/runtime/src/epoch_stakes.rs).

### Sui

`data` projects the RPC v2 `ValidatorCommittee` using protobuf JSON field names. Include `epoch` as a canonical uint64 decimal string matching the outer epoch, and `members` as an array of `publicKey` (standard Base64 for 96 protocol-key bytes) and `weight` (canonical uint64 decimal string). Require unique keys and a total of 10,000 voting units before retaining the positive weights. The output unit is `committee_voting_power`. Summing the total is a consistency check. It cannot authenticate the roster. Select the committee governing the snapshot epoch when exporting an epoch boundary.

See [Sui's epoch definition](https://github.com/MystenLabs/sui-apis/blob/main/proto/sui/rpc/v2/epoch.proto), [committee schema](https://github.com/MystenLabs/sui-apis/blob/main/proto/sui/rpc/v2/signature.proto#L196-L211) and [voting power invariant](https://github.com/MystenLabs/sui/blob/main/crates/sui-types/src/committee.rs#L32-L60).

## Output and extensibility

`normalize(snapshot)` preserves `chain`, `network`, `checkpoint` and `epoch`. It replaces `data` with `unit` and a nonempty `members` array of `{"key": "...", "weight": 123}` records. Identity strings use the encodings above, ordered lexicographically by ASCII text for this application. The same key on two networks belongs to separate contexts. A member can share an operator or a SCION attachment with other keys. Network enrollment requires separate evidence.

For another chain, implement `UNIT`, `weights(data, epoch)` returning an identity-to-positive-integer mapping, and `fixture(count, epoch)`. Register the module in `_ADAPTERS`. Test epoch eligibility, repeated identity semantics, parameter bounds and permutation invariance. Changes to the identity or weight policy should receive a distinct profile identifier in the application context.

All bundled examples use deterministic, key-shaped, synthetic byte strings. They need not be valid curve points. The lab sizes, epochs and weights serve as controlled inputs and imply no measurement of any production chain.
