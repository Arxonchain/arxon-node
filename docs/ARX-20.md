# ARX-20 (issued-token selective privacy)

Read this before changing circuits, the native pool, or ERC-20.

Native ARX is **not** an ERC-20. Plain ERC-20 on Arxon is **always public**. Selective privacy for issued tokens is a separate standard: **ARX-20**.

Circuits stay single-asset. Notes still hash `H_NOTE(pk, amount, rho)` with **no token id**. Isolation is outside the circuit so existing VKs and native notes stay valid.

## Doors

| What | Tree | Nullifiers | Digest | EVM |
|---|---|---|---|---|
| Native ARX | `TreeId::Note` | `SpentNullifiers` | `arxon/bundle/v2` | `0x801` (`msg.sender` is the user; shield is `msg.value`) |
| One ARX-20 contract | `TreeId::Arx20(token)` | `SpentAssetNullifiers` keyed by token | `arxon/arx20-bundle/v1` \|\| SCALE(token) \|\| same preimage | `0x802` (`msg.sender` **must be the token**) |
| Plain ERC-20 | none | none | none | `transfer` only |

A note for `100` of junk looks like `100` ARX **inside the circuit**. It cannot be spent as ARX because:

1. It sits in `TreeId::Arx20(junk)`, not `TreeId::Note`.
2. The bundle digest binds the token; a native verifier rejects it.
3. `0x802` rejects any caller that is not that token contract.
4. Unshield of an ARX-20 mints that token, never native ARX.

## Where it lives

| Path | Role |
|---|---|
| `contracts/iarx20/IARX20.sol` | Token interface (same four-bit mask as native). |
| `contracts/iarx20/ARX20.sol` | Reference: burn then `0x802.shield`; `0x802.unshield` then mint. Never calls `0x801`. |
| `crates/zk-primitives` | `ARX20_BUNDLE_DOMAIN`, `arx20_bundle_digest`. Native `bundle_digest` unchanged. |
| `crates/zk` | **Unchanged.** Same six circuits. |
| `crates/zk-prover` | Optional `token` on shield/transfer/unshield JSON. Empty = native digest. |
| `template/pallets/note-tree` | `TreeId::Arx20(H160)` codec index 2. Not in genesis `ALL`. |
| `template/pallets/nullifier-registry` | Per-token spent set. |
| `template/pallets/privacy` | `PrivacyAsset::{Native, Arx20}`, calls 7–9. |
| `template/precompiles/zk/src/arx20.rs` | `0x802`. Views take `token`. State-changing calls take token from `msg.sender`. |
| `template/runtime/src/precompiles.rs` | `0x802` in the precompile set. |

Wallet listing and vault UX is in **arxon-mobile** branch `wallet-on-ota` (not `main` / not public OTA): detect `IARX20.shield` in bytecode, per-token notes, call the **token** not `0x801`.

## Product rules (frozen)

* Public `0x` pocket is always public. No flags on public ERC-20 / public ARX send.
* Vault = notes in **that asset’s** pool (native pool or per-token tree). One shared pool per asset, not per user.
* Shield / unshield **edges** publish the door amount (balance delta). Vault running total is not on `eth_getBalance`.
* Selective flags (hide sender / receiver / amount) are for **private pay** inside the pool.
* Unshield to a public `0x` (own or someone else’s) publishes receiver and amount.
* `hide_balance` (bit 3) is **not** constrained by Circuit 1. Circuit 5 forces bit 3 = 0. Real hide-balance is runtime: stay in the pool, block unshield, pay fees from the pool via the C2 fee row (currently **0**, so the relayer’s public `0x` pays gas).

## What is still open (this is the circuit/runtime follow-up)

1. **Hide-balance for native ARX** — `set_balance_visibility` only writes `HideBalanceAccounts`. `unshield` does **not** read it yet. Wanted: flag on → no unshield to any public `0x`; change stays as notes; C2 `fee` from the pool so the user’s EVM from is not the gas payer.
2. **`leaf_at` indexer** — `KnownLeaves` is O(1) leaf → index. `leaf_at` scans the prefix (O(n) per call, O(n²) to hydrate a tree). Add index → leaf storage and batched `getNoteLeaf` on `0x800` / `0x802`.
3. **Live testnet** — `0x802` is on this branch. Public RPC still needs a **runtime upgrade** before wallets can call it.
4. **Do not** put token ids in the note circuit unless product later quotes a VK break. Do not add shield methods to plain ERC-20.
5. **Testnet AMM + Sepolia bridge** — parked, agreed plan in `docs/TESTNET_SWAP_AND_BRIDGE.md`. Public Uniswap V2 on 7171, then shield on `0x802`. Do not implement until that doc is reopened.

## Keys that never belong in git

Seeds, mnemonics, `RELAYER_KEY`, Aura/Grandpa **secret** seeds, sudo secret, node-key files, Cloudflare tokens, `/root/*.env`. Public genesis **addresses** and Aura/Grandpa **public** keys in `chain_spec.rs` are on-chain and are supposed to be here.

See `docs/PUSH_LOG.md` for what landed in each push.
