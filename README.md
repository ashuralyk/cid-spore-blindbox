# CID Spore Blindbox (Official Example v1)

This is an example for **independent Dapp developers**: how to use the CID framework to implement a "specified box opening" version without modifying the CID lock or the official keyless backend protocol behavior.

The repository depends on CID contracts **v0.1.4** (`b2d01e0`). It only provides a custom Process and its policy library. It will **not** replace `cid_process_example`, nor will it modify `deployment/` or the CID lock binary.

## Scope

Version 1 does:

- Operators **pre-mint** a batch of Spores as inventory.
- User Intention locks **pure CKB only** (no type, empty data), with payload specifying the beneficiary and the OutPoint of the specific box to open.
- In the same digest transaction, the custom Process transfers this Spore to the beneficiary, pays the funds to the treasury lock hardcoded in the policy, and rebuilds the Process state.

Version 1 does **not**:

- Random blind draw, nor does the backend decide which one to open at the time.
- Mint new Spores on-the-fly in digest.
- Lock Spores into CID lock. Spores have their own type and content data, which CID lock does not recognize as assets (spending would exit with code 29).
- Automatically refund the user's CKB when the box has already been spent by someone else.

Official tutorials cannot demonstrate operator-manipulable draws. Therefore, this is **specified box opening**: the user specifies the OutPoint, and the on-chain rules execute according to this OutPoint.

## What Users Lock In

The Intention lock is still the official CID lock, with args:

```text
process_type_hash[32] || molecule(CidEntry { version, user_lock, payload })
```

`process_type_hash` must equal the TYPE_ID script hash of this example Process **state cell** (i.e., this instance's identity). The payload is opaque to CID itself and is parsed by this example Process.

The payload's molecule layout (see `BlindboxPayload` in `crates/cid-spore-blindbox-policy`) is:

1. Beneficiary `Script` (the lock to which the Spore is transferred after opening)
2. Target box `OutPoint` (`tx_hash` + `index`)

The beneficiary should use a wallet lock capable of spending Spore. The Process rejects orders that use the CID lock as beneficiary, and also rejects the published testnet CID v0.1.4 binary's `data`, `data1`, and `data2` aliases. These addresses will be classified as reason 6 in filter, and assemble and on-chain verification will also reject them.

The official CID CLI currently can only write payloads with just "beneficiary Script" and **cannot construct** this example's payload. Dapps need to encode Intentions themselves; do not treat unmerged contract CLI changes as already available.

Asset restrictions:

- Only accepts pure CKB with no type and empty data. 600 CKB is filter's pre-check lower limit. The final transaction price must also satisfy the inventory rules described below.
- xUDT, cells with type, CKB with non-empty data will all be classified as unsupported by filter. These Intentions are rejected as unsupported assets and do **not** proceed to box availability checks or use the spent-box refund path. See the Failure section for how these assets may be handled via DigestIncompatible.

## How Process Locks Inventory and Collects Payment

Process state cell:

- lock = this example Process contract (code Type ID, `hash_type=type`)
- type = built-in TYPE_ID
- lock args consistent with official backend conventions: `cid_code_hash[32] || cid_hash_type[1] || instance_salt`

Inventory Spores use the same Process contract with lock args using the following layout. The state cell's `instance_salt` reserves the `inv` prefix for inventory.

```text
cid_code_hash[32] || cid_hash_type[1] || "inv" || state_type_hash[32] || minimum_price_le[8]
```

`state_type_hash` is the full TYPE_ID script hash of the state cell, which is the same as the Intention's `process_type_hash`. `minimum_price_le` is the minimum transaction price set by the operator for this box, using little-endian `u64` in shannons. On the Rust side, you can use `ProcessLockArgs::inventory(...).encode()` to generate the complete args.

Both on-chain and assemble require payment to be at least `max(600 CKB, minimum_price, inventory cell capacity)`. The entire capacity of the inventory is delivered with the Spore. If operators want positive net revenue, they should add the premium to the inventory capacity. The listing floor is fixed after being written into the inventory lock. The treasury receives the entire capacity of the Intention. Dapps should read out the target inventory's instance and minimum price before the buyer signs, calculate the payment based on actual capacity, and display the total amount.

Old inventory containing only `inv` lacks instance and price information. This version requires new Process code Type ID, state cell, and inventory locked in the new format. Old inventory continues to be processed by its original code deployment.

This way, the Process can spend inventory itself in digest, and users do not need to sign again. verify only allows inventory to be consumed as Burn, and the same transaction must have exactly one valid state Transfer (TYPE_ID continuous, 1→1 rebuild). Inventory capacity is not counted toward transaction fee.

Payment goes to the lock hardcoded by the policy function `treasury_lock()`. The default value in the repository is just a demonstration:

```text
code_hash = 0x71 repeated 32 bytes, hash_type = 1, args = "treasury"
```

Before formally collecting funds, **you must change it to your own treasury lock and recompile and deploy the Process**. The state cell only pays miner fees; payment is not merged into state capacity. The fee is calculated as `(molecule_len + 4) * FEE_RATE / 1000`, where `FEE_RATE = 1000`.

Spore transfer only changes the lock; type, data, and capacity remain unchanged. The maximum cell data for inventory is 128 KiB, including Molecule headers, content type, content, and optional Cluster ID. CI verifies this limit using real CID and Spore scripts.

### Topping Up the State Cell Fee Budget

When creating the state cell, you can encode `instance_salt` as `"topup" || funder_lock_hash[32] || instance_suffix`. Where `funder_lock_hash` is the full script hash of the operator's funding lock, and the suffix can be empty. When using the official `create-process`, you can write this segment of bytes in hexadecimal into the request's `process_lock_salt`, and state data can remain empty.

The top-up transaction spends the current state cell and a pure CKB input controlled by that lock, rebuilding the same state and increasing its capacity. You can add one pure CKB change output of the same funding lock, with the capacity difference paying miner fees. The operator authorizes the funding input according to their own lock rules and adds the required cell deps. After top-up, the daemon finds the new state OutPoint based on the original TYPE_ID. It is recommended to check whether the state balance is sufficient to pay the digest fee for this transaction before accepting new orders.

## filter / assemble / verify

The division of labor for the three SSRI entry points is as follows.

### `Process.batch`

Always returns `(1, 1)`. Version 1 only opens one box at a time.

### `Process.filter`

Only looks at the Intention cell already included in the request. Does **not** perform HostQuery, nor does it go on-chain to ask whether this OutPoint still exists.

| reason | meaning | what the backend will do |
| --- | --- | --- |
| 0 | Valid form, accepted | Enter assemble |
| 1 | Request itself is broken | Log, keep Intention, no refund |
| 4 | Unrelated to this Process, etc. | Can go through DigestIncompatible automatic refund |
| 5 | Below minimum deposit | Can go through automatic refund |
| 6 | Payload cannot be decoded / fields invalid | Can go through automatic refund |

**There is no reason 7, nor will "box already spent" be written as 4–7.** An Intention with correct form but whose target OutPoint no longer exists will still be given 0 by filter. This is a deliberate decision for version 1: not to add HostQuery to filter just to check for live boxes. Lock args exceeding 2048 bytes will be classified as reason 6 before decoding, to avoid a single oversized payload exhausting the entire filter bucket.

### `Process.assemble`

HostQuery is only used when assembling the transaction to fetch the target box.

On success, the transaction shape is:

- Inputs: Intention + Process state + that inventory Spore
- Outputs: rebuilt state (fee deducted) + payment (entire CKB of Intention, no type, empty data) to treasury + Spore (only lock changed to beneficiary). Version 1 verify requires exactly 3 outputs for the entire transaction, to avoid two digests sharing one payment.
- witness: Intention and state are empty; inventory input has the CoBuild `WitnessLayout::SighashAll` required by official Spore 0.2.2, containing `TransferSpore` (spore_id, from=inventory lock, to=beneficiary lock). Without this action, Spore type on both mainnet and testnet will reject the transaction.
- cell_deps copied from draft, and **assemble will add the Spore code cell** (choosing testnet or mainnet based on the box's code hash, `dep_type=code`). If draft already has the same outpoint with `dep_type=code`, it will not be inserted again. Testnet current code cell is `0xe71e3d378ab589685cafb9ea7da6bd42c9b0b770016d32b727a1e4118ac8d680` index 0 (redeployed 2026-11-25, code_hash unchanged), mainnet is `0x96b198fb5ddbd1eed57ed667068f1f1e55d07907b4c0dbd38675a69ea1b69824` index 0. Verify again before deployment with [VERSIONS.md](https://github.com/sporeprotocol/spore-contract/blob/master/docs/VERSIONS.md).

When target box query fails, it returns exit 42 (`BoxNotLive`); when draft input query fails, it returns exit 36 (`HostQueryFailed`). Exit 42 can also be triggered by RPC query failure; Dapps should independently query whether the inventory is still live. When payment is below the listing floor or inventory cell capacity in the inventory lock, it returns exit 33. All of the above assembly failures preserve the user's Intention, which can be authorized for `TimeoutBurn` after timeout.

If the beneficiary lock's args are longer than the inventory lock, the Spore output's occupied may exceed the original box capacity. assemble will fail because of this (`CapacityInsufficient` / 37), also without automatic refund. Operators should reserve enough capacity for boxes when pre-minting inventory, or limit beneficiary script length.

### On-chain `verify`

On-chain verification binds the inventory's state TYPE_ID, the OutPoint specified by the order, payment, and Spore output. When inventory leaves its original lock, it must simultaneously complete a valid digest for that instance. CKB does not execute inventory lock when creating inventory outputs, so operators should check data size, Spore version, transaction price, and inventory parameters before warehousing. The state TYPE_ID can only remain on the corresponding state lock. Output capacity must at least cover CKB occupied.

## How to Register with Self-Hosted Official Daemon

Do not assume the official public daemon will accept third-party registrations. Version 1 developers should **run their own** official backend (`ckb-cid-backend-server`, protocol behavior as of `main` / `c13d0de`), and register this Process into it. The backend is always keyless: it does not hold user or operator private keys, nor does it sign Intentions for you.

Recommended steps (deployment and on-chain broadcasting are not in the scope of this repository; you need to complete them yourself):

1. Deploy this example Process code cell according to CID v0.1.4 (new code Type ID, do not overwrite existing `cid_process_example`).
2. Create Process state cell, with lock pointing to that code Type ID, type set to TYPE_ID, args bound to CID deployment. If top-up is needed, configure the funder lock hash according to the above.
3. Transfer pre-minted Spores to inventory lock, encoding state TYPE_ID script hash and minimum price per box.
4. Start the official daemon. For testnet, refer to `examples/cid.testnet.toml` in its backend repository. Official example configurations usually only have xUDT, not Spore. assemble will add the Spore code cell itself when missing; writing another copy in static `[[cell_deps]]` is also fine; the same outpoint will not be inserted twice.
5. Register the state identity and code Type ID to the local registry (requires enabling `observe.api_bind`, usually loopback address):

```bash
curl -sS -X POST http://127.0.0.1:9101/v1/processes \
  -H 'Content-Type: application/json' \
  -d '{
    "identity_type_id_args": "0x<state cell TYPE_ID args, 32 bytes>",
    "identity_type_id": "0x<optional, full type-script hash>",
    "code_type_id_args": "0x<this example Process code cell TYPE_ID args, 32 bytes>",
    "code_type_id": "0x<optional, full type-script hash>"
  }'
```

6. Dapp encodes Intention itself and broadcasts on-chain. After the daemon scans it, it goes through filter → assemble → submit. Default confirmation depth is 24.

For Spore's code_hash, verify again before actual deployment with [official Deployed Info](https://docs.spore.pro). Testnet / mainnet constants in the policy library are just records at the time of writing.

## Failure, Refund, and Timeout

The only paths that can spend this Intention are still CID's three:

- **digest_ok**: Box still exists, Process pairing succeeds, Spore given to beneficiary, payment enters treasury.
- **DigestIncompatible** verified by CID lock according to transaction shape. Official daemon attempts to submit this type of automatic refund transaction when filter gives reason 4–7.
- **TimeoutBurn**: After 10800 blocks, authorized by the user themselves, to retrieve the original amount.

Therefore:

- When payload cannot be decoded or deposit is below the global 600 CKB floor, filter gives reason 6 or 5. Box-specific payment floor is checked by assemble and on-chain verification. **Reason 4–7 only determines whether the official daemon will attempt to submit DigestIncompatible refund transactions**; whether on-chain refund succeeds is still determined by CID lock's own rules. CID recognizes pure CKB and legal-quantity standard xUDT. Version 1 Process itself only accepts pure CKB, so reason 5/6 this path refunds CKB.
- Wrong asset form: filter gives reason 4, daemon may still attempt refund. If the mistakenly locked asset is legal-quantity standard xUDT, CID **can** refund it to user_lock. If it is Spore or non-empty data untyped cell, etc., assets CID does not recognize, neither refund nor TimeoutBurn can spend them, and such Intentions are essentially locked forever. Dapps should not write as "will automatically refund."
- When the box has already been consumed, filter still accepts Intentions with valid form (reason 0). Daemon will record assembly failure and try other candidates with limited budget, returning `RetryLater` when there is no submittable transaction. If on-chain confirmation that the box has been consumed and Intention is still live, Dapp can display "Box no longer available, waiting for timeout retrieval," and show the timeout height obtained by adding 10800 to the Intention's on-chain height. If query fails, pending state should be retained.

### Observation Path (Must Do)

For **the same already-spent OutPoint**, paying another valid Intention, the expectation is:

1. filter returns 0 (accepted);
2. assemble fails (box not there);
3. This CKB will **not** be automatically refunded;
4. User waits until timeout, then uses TimeoutBurn to retrieve.

Integration test `guest_assemble_fails_when_box_is_not_live_and_is_not_a_filter_refund` covers the first two steps locally. The last two steps can be observed with self-hosted daemon and test chain.

## Build and Test

Requires Rust stable, `riscv64imac-unknown-none-elf`, and clang available for cross-compilation (`scripts/find_clang` will search in order of 18...system clang).

```bash
make fmt
make clippy
cargo test            # Default: policy and protocol shape, does not need ELF
make build            # Build RISC-V ELF to build/release/
make test             # Build ELF, run host, SSRI, and CKB VM tests
```

Default `cargo test` will not link RISC-V contracts. Guest tests can also be manually specified:

```bash
# Execute in repository root; path must be absolute, or relative to the *tests package* location.
export CID_SPORE_BLINDBOX_PATH="$PWD/build/release/cid_spore_blindbox_process"
cargo test --locked -p cid-spore-blindbox-tests --features vm -- --include-ignored
```

This repository does not deploy contracts, does not broadcast transactions, and does not spend testnet in tests.

## Repository Structure

- `crates/cid-spore-blindbox-policy`: payload, inventory salt, treasury lock, filter classification (no HostQuery)
- `contracts/cid_spore_blindbox_process`: SSRI Process and on-chain verify
- `tests` contains host, SSRI, and CKB VM tests, as well as CID and Spore binaries matching public deployment data hashes
- `docs/PLAN.md` preserves initial version design background

## Version 1 Explicitly Does Not Do

Random box opening, minting in digest, automatically querying box existence and refunding, treating Spore as Intention asset, reusing or in-place replacing `cid_process_example`, changing CID lock / official backend protocol. If these are to be done, they require separate Process policies, not quietly changing this version.

Content-type with mutant parameters requires additional extension cell dep. Version 1 does not insert these deps; such boxes will be rejected by Spore type script. Normal content without mutant (e.g., `text/plain`) can be transferred. Cluster still does not participate in transfer.

CKB VM integration tests submit the raw transaction returned by `Process.assemble` to CKB script verifier, executing real CID v0.1.4, state and inventory Process lock, built-in TYPE_ID, and testnet Spore 0.2.2-beta.2. It verifies two deployment binary data hashes and tests 128 KiB inventory, payment, and state fees. This set of tests runs locally; mainnet Spore binary and real daemon joint debugging require separate verification.

- `tests/binaries/cid_testnet_v0.1.4` corresponds to CID v0.1.4 testnet deployment record. [CID deployment record](https://github.com/ashuralyk/ckb-common-intention-dispatcher/blob/b2d01e0a5a9760c8ee627633365aa98dd7a99859/deployment/testnet/ckb_common_intention_dispatcher.json)
- `tests/binaries/spore_testnet_0.2.2-beta.2` corresponds to Spore 0.2.2-beta.2 testnet deployment record. [Spore deployment record](https://github.com/sporeprotocol/spore-contract/blob/master/docs/VERSIONS.md)
