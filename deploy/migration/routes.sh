#!/bin/bash
# Preserve all existing routes and use only the local config file. No DNS writes.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
cf=/root/cloudflared
config=/root/cloudflared.yml
test -f "$config"
test ! -L "$config"
test -x "$cf"
systemctl is-active --quiet arxon-tunnel arxonfaucet arxonhistory
curl -fsS --max-time 6 http://127.0.0.1:18782/arxonlogo.webp -o /dev/null
curl -fsS --max-time 6 -H 'Host: scan.arxonchain.org' http://127.0.0.1:8787/feed/live.json -o /dev/null
work=$(mktemp -d /root/arxonRoutes.XXXXXXXX)
cp -p "$config" "$work/original.yml"
echo "Tunnel backup: $work/original.yml"
python3 -I prepare.py "$config" "$work/next.yml"
"$cf" tunnel --config "$work/next.yml" ingress validate
for u in scan.arxonchain.org/ faucet.arxonchain.org/ faucet.arxonchain.org/faucet app.arxonchain.org/ rpc-test.arxonchain.org/;do
  rule=$("$cf" tunnel --config "$work/next.yml" ingress rule "https://$u" 2>&1)
  port=8787
  if [[ "$u" == faucet.arxonchain.org/ ]];then port=18782;fi
  grep -q "127.0.0.1:$port" <<< "$rule" || { echo "Check route $u";exit 1; }
done
cmp "$config" "$work/original.yml"
mv "$work/next.yml" "$config"
if ! systemctl restart arxon-tunnel || ! sleep 5 || ! systemctl is-active --quiet arxon-tunnel;then
  cp -p "$work/original.yml" "$config"
  systemctl restart arxon-tunnel
  echo 'Tunnel reverted'
  exit 1
fi
echo 'Tunnel routes installed. DNS still needs separate verification.'
python3 -I - <<'PY'
from pathlib import Path
from uuid import UUID
import re
data=Path('/root/cloudflared.yml').read_text()
m=re.search(r'^tunnel:\s*([\da-fA-F-]{36})\s*$',data,re.M)
if m: print('DNS CNAME target:',str(UUID(m.group(1)))+'.cfargotunnel.com')
PY
# Update links only if both installed Dapp files match the reviewed originals.
if (cd /root/arxon-dapp && sed 's|deploy/dapp/||g' "$OLDPWD/dapp.sha256" | sha256sum --check --status);then
  cp -a /root/arxon-dapp/index.html /root/arxon-dapp/app.js "$work/"
  for file in app.js index.html;do
    temp=$(mktemp /root/arxon-dapp/.site.XXXXXXXX)
    install -m 644 "../dapp/$file" "$temp"
    mv -f "$temp" "/root/arxon-dapp/$file"
  done
else
  echo "Dapp files differ. Preserved existing Dapp for separate review."
fi
