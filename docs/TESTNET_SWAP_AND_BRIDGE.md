# Testnet AMM swap and Sepolia bridge

**Status: parked.** Agreed 2026-11-19. Do not deploy or wire until we explicitly reopen this.

Play-money testnets only. Real on-chain transactions. No fake quotes, fake success screens, or mint-without-lock. No mainnet. No real USDT/USDC.

Wallet copy lives in **arxon-mobile**. Chain/contracts live here. Mobile pointer: `arxon-mobile/docs/TESTNET_SWAP_AND_BRIDGE.md`.

## Decisions (frozen)

- **AMM**, not a fixed-rate converter. Uniswap V2 factory + router on Arxon **7171**. Pairs: tARX/USDTarx, tARX/USDCarx, optional USDTarx/USDCarx.
- Quotes from `router.getAmountsOut`. Success only after a receipt. Scan: https://scan.arxonchain.xyz
- Official **ARX-20** `USDTarx` and `USDCarx` from `contracts/iarx20/ARX20.sol`. Plain ERC-20 stays public; privacy is shield on `0x802` after the swap.
- **Sepolia lock-mint** in scope: lock Sepolia test USDC or ETH, then mint USDCarx or tARX on 7171. Reverse burn/unlock. Watcher is a single operator (acceptable because tokens are worthless; not acceptable on mainnet).
- Privacy model: AMM and bridge are **public**. Four flags apply after the user shields that asset. No private-vault DEX in this slice.
- Cost: no real money. Faucets + treasury test inventory. Production still needs audits before real stables.

## Why AMM

Automated Market Maker: a pool of two tokens in a contract. User sends one in; pool sends the other out. Price is `x * y = k`. That is a real swap tx, not an order book and not a UI credit.

## Prerequisites still missing

- Live `0x802` on rpc-test (runtime upgrade). Native `0x801` stays as-is.
- Deployed USDTarx / USDCarx, V2 factory/router/WETH wrapper, seeded pairs.
- Relayer submit for `0x802` unshield/private (`deploy/relayer.py`).
- Wallet: pin addresses, live balances, drop Swap `Unavailable`, ARX-20 vault for stables.
- Sepolia lock contract + Arxon minter, replay protection (one source tx hash once), caps, pause.

See `docs/ARX-20.md` for trees, digests, and the 801 vs 802 rule.

## Phases (when reopened)

0. Chain: `0x802` live, tokens, V2 pools, pin addresses.
1. Wallet swap: live balances, approve + `swapExact*`, receipt-gated UI, ARX-20 vault.
2. Sepolia bridge: lock → confirm → mint; burn → unlock; both explorers.
3. Hardening (still testnet): fuzz router + bridge replay. No mainnet.
4. Later: privacy DeFi (swap inside vault trees) after ZK audit.
5. Later: mainnet multi-party lock-mint and real USDC/USDT.

## Security (still on-chain)

- No mainnet chain id, RPC, or token in the allowlist.
- Stock Uniswap V2. Treasury seeds liquidity. Wallet allowlist official tokens only.
- Bridge mint amount = locked amount; watcher-only mint; pause independent of the vault.
- Relayer never holds Poseidon `sk`.
- Admin keys split from sudo/relayer.

## Do not do until this doc is reopened

- Do not deploy AMM, USDTarx/USDCarx, or Sepolia lock contracts.
- Do not enable live Swap in the wallet.
- Do not take mainnet ETH/USDT/USDC/SOL.
- Do not invent a custom AMM or a ZK cross-asset circuit for this slice.
