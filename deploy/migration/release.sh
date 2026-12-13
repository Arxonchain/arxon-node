#!/bin/bash
# Publish the two static sites and the local history reader independently of DNS.
set -euo pipefail
cd "$(dirname "$0")/.."
test "$(id -u)" = 0
umask 077
test -d /root/arxon-explorer
test -d /root/arxon-start
for site in explorer start;do
  test ! -L "/root/arxon-$site"
  test -f "/root/arxon-$site/index.html"
done
backup=$(mktemp -d /root/arxonSites.XXXXXXXX)
echo "Site backup: $backup"
cp -a /root/arxon-explorer /root/arxon-start "$backup/"
install -d -m 755 /usr/local/share/arxonfaucet
install -m 644 start/* /usr/local/share/arxonfaucet/
install -D -m 644 migration/static.py /usr/local/lib/arxonfaucet.py
install -m 644 migration/arxonfaucet.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable arxonfaucet
systemctl restart arxonfaucet
curl -fsS --retry 5 --retry-connrefused --max-time 5 http://127.0.0.1:18782/ | cmp - start/index.html
replace(){
  local file="$1" target="$2" temp
  temp=$(mktemp "$target.stage.XXXXXXXX")
  install -m 644 "$file" "$temp"
  mv -f "$temp" "$target"
}
for file in start/*;do
  if [[ "$file" != start/index.html ]];then replace "$file" "/root/arxon-start/${file#*/}";fi
done
replace start/index.html /root/arxon-start/index.html
echo 'Faucet animation published'
replace explorer/ui.js /root/arxon-explorer/ui.js
bash history/install.sh
systemctl is-active arxon-node arxon-relayer arxonhistory arxonfaucet
