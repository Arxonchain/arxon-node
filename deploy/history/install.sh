#!/bin/bash
# Run from the extracted release. Do not execute the node or relayer installers.
set -euo pipefail
cd "$(dirname "$0")"
web=/root/arxon-explorer
state=/var/lib/arxonhistory
unit=arxonhistory.service
test "$(id -u)" = 0
test -f "$web/index.html"
test -f "$web/ui.js"
test -f "$web/vendor.js"
test ! -L "$web"
if [[ -e "$web/feed" || -L "$web/feed" ]]; then
  test "$(readlink "$web/feed")" = "$state/feed" || exit 1
fi
/usr/bin/python3 -I - <<'PY'
import json,http.client,sqlite3
c=http.client.HTTPConnection("127.0.0.1",9944,timeout=6)
c.request("POST","/",json.dumps(dict(id=1,jsonrpc="2.0",method="eth_chainId",params=[])),{"Content-Type":"application/json","Host":"127.0.0.1"})
assert int(json.load(c.getresponse())["result"],16)==7171,"Unexpected local network"
PY
backup=$(mktemp -d /root/arxonLiveBackup.XXXXXXXX)
cp -a "$web/app.js" "$web/index.html" "$backup/"
echo "Backup: $backup"
install -d -m 755 /usr/local/lib/arxonhistory
install -D -m 644 indexer.py /usr/local/lib/arxonhistory/indexer.py
install -m 644 "$unit" "/etc/systemd/system/$unit"
systemctl daemon-reload
systemctl enable "$unit"
systemctl restart "$unit"
for i in {1..45};do
  if [[ -s "$state/feed/live.json" && "$state/feed/live.json" -nt "$backup" ]];then break;fi
  sleep 1
done
if [[ ! -s "$state/feed/live.json" || ! "$state/feed/live.json" -nt "$backup" ]];then
  echo "No fresh feed. Existing interface unchanged."
  journalctl -u "$unit" -n 10 --no-pager
  exit 1
fi
test -L "$web/feed" || ln -s "$state/feed" "$web/feed"
# Verify the actual static host can serve the feed before switching the frontend.
curl -fsS --max-time 8 -H 'Host: scan.arxonchain.xyz' http://127.0.0.1:8787/feed/live.json | /usr/bin/python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["chain"]==7171 and d["blocks"]'
for file in app.js index.html;do
  target=$(mktemp "$web/.live.XXXXXXXX")
  install -m 644 "../explorer/$file" "$target"
  mv -f "$target" "$web/$file"
done
systemctl is-active "$unit"
echo 'Explorer updated'
