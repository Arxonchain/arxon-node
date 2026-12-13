#!/bin/bash
set -euo pipefail
SRC=/root/arxon-node/deploy
UNIT=/etc/systemd/system

test -f "$SRC/relayer.py"
test -d "$SRC/explorer"

rm -rf /root/arxon-explorer
mkdir -p /root/arxon-explorer
cp -a "$SRC/explorer/." /root/arxon-explorer/
cp "$SRC/relayer.py" /root/relayer.py
chmod 644 /root/relayer.py /root/arxon-explorer/*

systemctl restart arxon-relayer.service
systemctl is-active arxon-relayer
echo explorer https://rpc-test.arxonchain.xyz/explorer/
