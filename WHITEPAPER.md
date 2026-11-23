# Arxon: A Sovereign EVM Layer 1 with Selective Transaction Privacy

## Title + abstract

Public ledgers publish sender, receiver, amount, and balance on every transfer. Fully private systems hide those fields with no way for the user to open one payment later. Arxon is a sovereign EVM Layer 1 where the user chooses, per transaction, which of four fields to hide: sender, receiver, amount, and balance. Nobody else flips those switches. Halo2 proofs must match that choice before state moves. Value shields into a vault, pays among notes, and unshields to a public ARX address. The public testnet at rpc-test.arxonchain.xyz already runs that loop on spec 7, chain 7171.

## Introduction / problem statement

A payroll, remittance, or vendor payment on a public ledger is a permanent graph of counterparties, sizes, and timing. That exposure is the default on Ethereum style chains. Systems that hide every field then fail listings and audits, because there is no way to open one payment when a party consents. The missing piece is an EVM home chain that lets a user hide only what they need, prove conservation of value, and open a receipt later.

We built that chain for people who send money first: unbanked and underbanked users in Africa, Asia, and Latin America, starting from Nigeria. Bitcoin proved money without banks. Ethereum proved programmable money. We are shipping private, accessible settlement on a chain we operate, with a mobile wallet and ARX P mining in front of it.

## Background / context

Transparent Layer 1 chains give Solidity and MetaMask. Privacy there sits in mixers or stealth addresses and is not a consensus mask.

Fully private Layer 1 chains prove spends and conservation. The default is opacity. Selective reveal is a viewing key or a memo, not a four flag mask the sender sets per payment. Optional later reveal of chosen fields is still the user’s choice.

Private L2s and rollups put ZK execution above Ethereum. Users still depend on Ethereum liveness and bridges. Arxon is not a rollup.

A parachain is not a sovereign settlement layer. EVM on Substrate is usually public balances with no shielded pool.

 We run AURA plus GRANDPA. It names Halo2 after the six circuits; those circuits now verify on chain. If it groups “tokens” with membership, writers must keep three products apart: ARX20 is issued token privacy, pallet 16 is anti rug badges, Circuit 6 is a counterparty allowlist. We are not Bitcoin privacy and not an Ethereum L2.

## Proposed solution

The user picks a PrivacyMask of four bits on shield, private transfer, or unshield. Any combination is valid. The runtime builds the public inputs from the extrinsic or the EVM call. Halo2 proofs must match that mask and a bundle digest. If a proof fails, the pallet writes nothing.

Value moves in three operations over a shielded pool:

- shield: public units in, notes out
- private transfer: notes to notes
- unshield: notes spent, public units out to a public ARX address

Native ARX and each ARX20 token use separate trees and nullifier sets. The six circuits stay single asset. A note carries no token id. This is not a mixer.

**Hide balance is vault, not a missing flag.** Public ARX sits on a public ARX address and is visible as a public balance. To hide holdings, the user shields into the vault. Vault notes are not shown as that public ARX balance. Private pays stay among notes. Unshield to a public ARX address still publishes the amount leaving the vault. That edge is how a listing, payroll, or cash out works.

Litepaper items, what we built, and how:

**Sovereign Layer 1.** We forked Frontier on Polkadot SDK stable2512 into `arxon-node`. It is not a parachain. Native token ARX, 18 decimals, 1 000 000 000 genesis supply split across treasury, mining, investors, team, and staking allocations. Accounts are AccountId20, so the public ARX address is the native account. Existential deposit is 0.

**Selective four flag privacy.** Pallet 13 stores `PrivacyMask`: hide sender, hide receiver, hide amount, hide balance. Native FRAME calls and EVM calls share that mask. Circuits 1 through 6 enforce it on shield, private pay, and unshield. Flags cannot be painted onto an unrelated hash.

**EVM, chain 7171.** Frontier EVM is live. Solidity, Hardhat, Foundry, Remix, and MetaMask talk to chain 7171. Standard Ethereum precompiles sit at 1 through 5. Arxon doors are 800 (view), 801 (native vault), 802 (ARX20). On testnet MetaMask should add symbol **tARX**. It can hold and send the native gas token. It cannot spend vault notes; notes are owned by a Poseidon spending key, not by the public address.

**Consensus and fees.** Block production is AURA. Finality is GRANDPA. Slot time is about 6 seconds (`MILLISECS_PER_BLOCK` = 6000). Base fee is 0.1 Gwei. Block gas is 75 000 000. Block length cap is 10 MB. Litepaper “instant finality” is GRANDPA on that slot, not a different consensus.

**Zero knowledge.** We shipped Halo2 on Pasta (Pallas prove, Vesta recurse), IPA, no trusted setup, Poseidon hashes. Wallets prove off chain. Nodes verify with the host function `verify_halo2_ipa`. Public inputs are built by the pallet, never taken from the caller. Every proof binds chain 7171 and an expiry block in `[now, now + 128]`.

**Vault and notes.** Shield moves ARX into pool account `PalletId arx/shld`. Unshield pays out of that pool. The pool never mints. A note is `cm = H_NOTE(pk, amount, rho)`. Spend tags are nullifiers. The note tree is depth 32, append only, Poseidon, with a history of the last 65536 roots as anchors. Encrypted notes travel in events for the wallet.

**Receipts and disclosure.** Circuit 4 commits a receipt at pay time. Circuit 5 opens chosen fields to a named audience. Private disclosure is an off chain proof the auditor checks on 800. On chain `disclose` publishes the revealed fields. Plaintext receipts and one time disclosure codes are gone.

**ARX20, badges, membership (do not mix).**

- ARX20 at 802: issued token privacy. Builders who want the four flags on a token they issue burn into a per token tree, pay privately, and mint on unshield. A plain ERC20 on Arxon stays public. Native ARX never goes through 802.
- Pallet 16 anti rug: Bronze / Silver / Gold project badges, lock durations, community alerts, sudo revoke. This is not a ZK tree.
- Circuit 6 membership: a separate depth 16 allowlist of counterparties. A private pay may attach a proof that the paid note belongs to a registered member. This is an optional tool the user can attach; it is not a back door for someone else to watch the wallet. The circuit name is TrustRegistryMembership; that name is not ARX20 and is not pallet 16.

**Relayer.** `POST /relay` submits 801 unshield and private transfer so the user’s public ARX address is not the transaction signer. On private pay and unshield the user pays a private fee from the note while the relayer stays `tx.from`; testnet today that fee is 0 and the relayer is subsidized. Shield and public send already pay public gas from the user address. The vault does not pay the relayer yet.

**Mining ARX P.** Pallet 12: `register_miner`, root `credit_points`. The mining app at arxonchain.xyz (web and Play; iOS later) awards ARX P off chain; the pallet records points. Pallet 14 `claim_arx` records a claim against a snapshot. It does not yet move ARX. That payout is ARX P conversion at mainnet launch. Testnet campaign in the Arxon app: complete Shield, Private pay, Unshield to your public balance, and Unshield to another public address in one day, and the mining app credits 25000 ARX P once for that set. Extra txs the same day do not stack this daily cap.

**Mobile wallet.** arxon-mobile is the Arxon door: keys on device, four flags on send, vault notes, shield / private pay / unshield against 7171. Mining lives in the mining app at arxonchain.xyz.

**Public testnet.** rpc-test.arxonchain.xyz, scan.arxonchain.xyz, app.arxonchain.xyz. Spec 7. Faucet on the relayer drips **tARX** (same 18 decimals, native gas/vault token). Worthless. Not the 1,000,000,000 mainnet ARX. Holding tARX does not mean you hold that 1B. Different chain. Same as Sepolia ETH vs Ethereum ETH. One operator set runs it.

**Post quantum accounts.** Pallet 17, ML-DSA-65, opt in `quantum_dispatch`. Independent of Halo2.



## Technical design / methodology

Shielded amounts are `u64` multiples of 10^9 base units (1 gwei of ARX). A bundle is at most 2 inputs and 2 outputs. Unused slots are the public dummy `H_CV(0, 0)`. The bundle digest binds recipient, amounts, nullifiers, commitments, mask, encrypted notes, receipt, and compliance. The signer is omitted so a relayer can submit.

Mask packing, frozen: bit 0 hide_sender, bit 1 hide_receiver, bit 2 hide_amount, bit 3 hide_balance. Circuit 1 reveal gates force the public receiver and amount rows unless the matching hide bit is set. Sender reveal lives in Circuit 3. Bit 3 is recorded with the bundle. Conservation Circuit 2 `fee` row is 0; the visible fee payer pays gas.

Six circuits:

1. flags: mask valid, reveal rows match the bits
2. conservation: value in equals value out, 64 bit range checks
3. nullifiers: spend key, Merkle path under a recent anchor, unique spend tag
4. receipt: the receipt names the real spender and the paid note
5. disclosure: open chosen fields of that receipt to one audience
6. membership: paid output belongs to a leaf in the counterparty tree

Verification order is C3, C1, C2, then C4 and C6 when attached. Value commitments are Poseidon `cv = H_CV(amount, blinding)`, not Pedersen. Isolation of ARX20 is outside the circuit: `TreeId::Arx20(token)`, per token nullifiers, `arx20_bundle_digest`. 802 rejects any caller that is not the token contract.

EVM doors: 800 view (`verifyPrivacyProof`, nullifiers, note and membership roots). 801 native shield (payable `msg.value`), unshield, `submitPrivateTransfer`. 802 ARX20, same three ops, `msg.sender` must be the token. Live RPC serves 800 and 801. 802 is in this repo and needs the live runtime upgrade before wallets call it.

## Evaluation / results

Public testnet is on spec 7, chain 7171, producing blocks on the 6 second slot.

`make measure-zk` on a 24 thread developer laptop: wallet proving 130 to 500 ms per proof. Single instance proofs 3456 to 3584 bytes (two instance proofs up to 5088), under the 5 KB target. Nodes verify single threaded: 10 to 31 ms per proof (Circuit 3 at the high end). Note tree insert about 3.6 ms. A 2 in / 2 out private transfer is about 61 ms of ref time on that machine. Verifying key hashes are frozen and checked by every node.

Measured on one phone, Arxon public testnet, Halo2 WASM in the wallet. Not a SLA. Not an average. Not a laptop. Not mainnet.

| Call | Prove | In block |
| --- | --- | --- |
| Shield | 52s | 6s |
| Shield | 15s | 6s |
| Unshield | 37s | 1s |
| Unshield | 37s | 1s |
| Private pay | 59s | 5s |

In block time is inclusion after send, about one 6 second block. Prove time is the phone building the proof before send. These samples are not TPS and are not mixed with the gas ceiling below. Private pay is the wallet label Private. Amount is hidden. Relayer gas is public. Hidden 0 is not a failed send.

`make test-zk-e2e` runs real proofs through the runtime: shield, relayed private transfer, unshield, receipt and disclosure, membership attestation; a tampered proof and a retargeted recipient are rejected. `make test` includes those plus MockProver constraint tests. ts-tests hit 800 and 801 on a running node.

Block capacity from protocol constants, not a load test. Block gas 75 000 000, slot about 6 s, simple transfer about 21 000 gas:

- about 3571 simple transfers per block (`75 000 000 / 21 000`)
- about 595 simple transfer TPS (`3571 / 6`)

Private shield and unshield use more gas, so mixed TPS is lower. Runtime comments state design targets next to that math: 2000 to 3000 transparent TPS, 500 to 800 mixed. Those are targets, not a benchmark we ran.

## Security, risks and limitations

Validators and RPC operators see the signer, the mask bits, commitments, nullifiers, and events. A relayer sees the bundle it submits. An auditor learns only what a disclosure proof or an on chain `disclose` reveals.

Real limits:

- The fee payer is visible. In v1 that is the extrinsic signer or the relayer.
- Unshield to a public ARX address publishes receiver and amount. That is the door out of the vault.
- The public network is testnet spec 7, not mainnet.
- A single operator set runs the live validators, RPC, and relayer.
- MetaMask cannot spend vault notes. It only sees and sends public ARX. Vault spend needs the Arxon wallet (Poseidon keys plus Halo2 proofs).

Halo2, IPA, and Poseidon are assumed sound as instantiated. Frozen verifying keys must match the node binary. There is no public audit yet. `register_shielded_key` does not yet prove key ownership. Quantum registration is opt in; ECDSA can still bind or remove a quantum key. `claim_arx` does not pay ARX.

## Use cases / benefits

- People sending money: hide amount or counterparties on a remittance or salary, keep a public ARX address for cash out and listings.
- Optional receipts: the user can save a receipt and later show chosen fields to someone they pick.
- Treasuries: public when needed, vault notes on a vendor payment.
- Auditors with consent: verify one payment from a receipt, privately or on chain.
- Community: mine ARX P toward a later claim that pays ARX.
- Builders: Solidity and MetaMask for public contracts; ARX20 when an issued token needs the same four flags.

## Roadmap / future work

Ordered. How we will do each.

1. **Validator expansion.** We add independent AURA and GRANDPA operators on the live peer set.
2. **ZK voting phase 1.** We add ballot circuits on the Halo2 stack already verified on chain, one nullifier per vote, choice under the same four flags.
3. **Privacy DeFi primitives.** We build lend and swap on the vault and ARX20 trees with the same mask and the same verify path.
4. **Third party ZK circuit audit.** We hire an external reviewer for circuits 1 through 6, the frozen keys, and 800 / 801 / 802.
5. **ZK voting phase 2 / national elections.** We take phase 1 to national ballots with larger membership trees and receipts for observers, still verified on the node.
6. **Remittance corridor integrations.** We plug shield, private pay, and unshield into corridor partners, starting from Nigeria, with cash out to a public ARX address.
7. **Cross chain bridges.** We lock foreign assets onto Arxon. Vault and four flags stay here.
8. **Mainnet and ARX P conversion at launch.** We cut genesis with new sudo, treasury, and validator keys, and `claim_arx` pays ARX from the mining allocation at a published ratio when that chain starts.

## Conclusion

We built an EVM home chain with a vault where privacy is a user chosen, proof enforced mask, plus mining, a mobile wallet, ARX20, and a public spec 7 testnet. Next we ship validator expansion, ZK voting phase 1, privacy DeFi primitives, a third party ZK circuit audit, ZK voting phase 2 / national elections, remittance corridor integrations, cross chain bridges, then mainnet and ARX P conversion at launch.

## References / appendix

### Glossary

- public ARX address: the user’s transparent account (technical form: 0x plus 40 hex characters)
- vault: notes in the shielded pool for that asset; not the public ARX balance
- note: shielded commitment `cm`, owned by a Poseidon `pk`
- nullifier: spend tag; reuse is rejected
- flags / PrivacyMask: four bits, sender, receiver, amount, balance
- shield / unshield: enter / leave the vault
- 800 / 801 / 802: EVM view / native submit / ARX20
- ARX: native coin, 18 decimals (mainnet ticker)
- tARX: testnet display ticker for the same native gas/vault token on chain 7171; not a second ERC20; not mainnet ARX
- ARX P: mining points; claim does not pay ARX yet
- ARX20: issued token selective privacy; a public ERC20 stays public
- membership (Circuit 6): optional counterparty allowlist the user may attach; not a watcher for the wallet
- pallet 16: anti rug badges, not membership, not ARX20
- IPA: inner product argument, no trusted setup
- Pasta: Pallas / Vesta curve cycle used by Halo2 here

### Formulas

- Mask: `bits = hide_sender | hide_receiver<<1 | hide_amount<<2 | hide_balance<<3`
- `pk = H_PK(sk)`
- `cm = H_NOTE(pk, amount, rho)`
- `nf = H_NF(nk, cm)`
- `cv = H_CV(amount, blinding)` Poseidon, not Pedersen
- Conservation: `v_in0 + v_in1 + transparent_in = v_out0 + v_out1 + transparent_out + fee` with `fee = 0`
- Simple transfer block capacity: `floor(75_000_000 / 21_000)` transfers per block, divide by 6 s for simple transfer TPS

### Public URLs

- [https://rpc-test.arxonchain.xyz](https://rpc-test.arxonchain.xyz)
- [https://scan.arxonchain.xyz](https://scan.arxonchain.xyz)
- [https://app.arxonchain.xyz](https://app.arxonchain.xyz)
- [https://arxonchain.xyz](https://arxonchain.xyz)
- [https://arxonchain.xyz/litepaper](https://arxonchain.xyz/litepaper)

### Repo files

- `README.md`
- `.github/ENGINEER_BRIEFING.md`
- `docs/ARX-20.md`
- `template/pallets/privacy`
- `template/pallets/mining`
- `template/pallets/arx-claim`
- `template/pallets/trust-registry`
- `template/pallets/note-tree`
- `template/precompiles/zk`
- `template/runtime/src/lib.rs` (gas, slot, TPS targets)
- `crates/zk` (`examples/measure.rs`)
- `crates/zk-primitives`
- `contracts/iarx20`
- `template/runtime/src/zk_integration.rs`
- `template/node/src/chain_spec.rs`

