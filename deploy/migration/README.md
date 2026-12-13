# Arxon testnet deployment

Run from the extracted release on the existing server as root. Use only the two scripts below. Do not rerun install-sites.py because that legacy installer rewrites the tunnel and relayer.

1. Run bash deploy/migration/release.sh to back up the current frontend files, install the faucet animation, start the local static page on 127.0.0.1:18782 and update the history reader and explorer. Keep the backup paths. The node and relayer stay running.
2. For a locally managed tunnel with both zones on the same Cloudflare account, run bash deploy/migration/routes.sh. This adds routes to /root/cloudflared.yml, validates the routing and restarts arxon-tunnel. Expect a brief interruption. Existing domains remain configured. The Dapp links are updated only when its installed files match the original release.
3. For the arxonchain.org zone create proxied CNAMEs for rpc-test, scan, faucet and app to the printed tunnel target. Check for conflicting records first. Do not change the apex, mail records or nameservers. Ensure cache bypass for scan /feed/ and RPC requests. Allow app.arxonchain.org in the existing WalletConnect project if domain restrictions are enabled.
4. Verify eth_chainId returns 0x1c03 via the new RPC, the scan feed is fresh, the faucet animation loads and GET /faucet returns the expected quota. Check wallet deep links before changing defaults in a separate wallet release. Local storage is specific to each origin. Existing users can still open the old links. Mainnet and docs are outside this testnet rollout.

Rollback: restore original.yml from the printed routes backup to /root/cloudflared.yml and restart only arxon-tunnel. Restore Dapp files if present in that backup. Restore files from the printed site backup into the existing web roots. Stop the new arxonhistory and arxonfaucet units only if they were not in use before this release. Revert only new DNS records created for this rollout.
