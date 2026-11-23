# Push log

What landed on GitHub, what stayed private, and what to read next. Append a dated entry on every push that changes protocol, privacy, or deploy docs.

---

## 2026-10-03 — `feat/arx-20` (this branch)

**Why:** Issued-token privacy without mixing junk into native ARX. Ruben could not see ARX-20 on `stable2512`; circuits looked single-asset because they **are**.

**Pushed (public):**

* `TreeId::Arx20(H160)`, per-token nullifiers, `arx20_bundle_digest`, pallet calls 7–9, precompile `0x802`, `contracts/iarx20/`.
* Prover JSON `token` field (`crates/zk-prover`, wasm bindgen crate). `crates/zk` circuits **not** edited.
* Public testnet genesis **addresses** and Aura/Grandpa **public** keys in `template/node/src/chain_spec.rs` (`local_testnet_config` / chain id `arxon_testnet`).
* Relayer HTTP shape in `deploy/relayer.py` (reads `RELAYER_KEY` from the environment; well-known Baltathar is `--dev` only).
* `deploy/run-node-testnet.sh` (how the public node is started; no secrets).
* This log, `docs/ARX-20.md`, briefing/whitepaper/README updates.

**Not pushed (private / VPS-only):**

* Seeds, mnemonics, relayer private key, sudo/Aura/Grandpa **secrets**, node-key files.
* One-off helpers that ingest `/tmp/*.txt` seeds (`insert-testnet-keys.py`, `apply-relayer-key.py`, `inspect-sudo-pub.py`, `recover-treasury.py`).
* Encoded dumps (`deploy/*.b64`, `deploy/paste-chunks/`, generated explorer/dapp copies).

**Wallet:** ARX-20 listing + vault UX is on **arxon-mobile** `wallet-on-ota`, not `arxon-mobile` `main` (that would OTA the public APK).

**Live RPC:** `0x802` is not on the running testnet until this runtime is upgraded.

**Read next:** `docs/ARX-20.md`, then `contracts/iarx20/IARX20.sol`, `template/precompiles/zk/src/arx20.rs`.
