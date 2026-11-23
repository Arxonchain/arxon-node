#!/bin/sh
# Public testnet: custom spec, no --alice, new DB so archive is allowed.
exec /root/arxon-node/target/release/arxon-node \
--base-path /root/arxon-chain \
--chain /root/arxon-spec-raw.json \
--validator \
--node-key-file /root/nk-test \
--rpc-cors all \
--blocks-pruning archive \
--state-pruning archive
