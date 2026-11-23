# Deploy helpers

Public pieces of how the testnet is run. **No secrets in this folder.**

| File | What it is |
|---|---|
| `relayer.py` | Local HTTP: `POST /relay` submits `0x801` unshield/private as the fee payer; optional faucet and static sites. Faucet drips **tARX** (worthless testnet units, not the 1B mainnet ARX). Set `RELAYER_KEY` in the environment on the box. Default Baltathar key is Frontier `--dev` only. |
| `run-node-testnet.sh` | Public validator start line (custom spec, no `--alice`). |
| `upgrade-live.sh` | Spec 4 to 7 on the VPS: runtime first, then binary, then relayer. Keeps the recut spec, named tunnel, and `RELAYER_KEY`. |
| `apply-testnet-runtime.py` | `sudo.set_code` signed as live sudo `0x1681…`. Never Alith. Reads `/root/sudo.txt` or `/tmp/sudo.txt`. |

Never commit: `*.env`, node-key files, `key inspect` output with secret seeds, Cloudflare tunnel tokens, base64 dumps of the live spec/explorer, or scripts whose only job is to paste a seed from `/tmp` into the keystore.
