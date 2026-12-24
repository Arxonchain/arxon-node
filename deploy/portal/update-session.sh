#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
live=/root/arxon-dapp
[[ -d "$live" && ! -L "$live" ]]
sha256sum -c assets.sha256
for f in index.html portal.js; do [[ -f "$live/$f" && ! -L "$live/$f" ]]; done
if cmp -s portal.js "$live/portal.js" && cmp -s index.html "$live/index.html"; then
  echo "Session update already installed"
  exit 0
fi
echo "75338bdf8cb279f26562dd40f9330dfd15242944942a556f64ee399c46ce8c2b  $live/index.html" | sha256sum -c -
echo "e50f3d34c8751a966396256a75a4cabf0c9651667b928a5652b53bbd1a54b06e  $live/portal.js" | sha256sum -c -
work=$(mktemp -d /root/arxonSession.XXXXXXXX)
cp -a "$live/portal.js" "$live/index.html" "$work/"
cat > "$work/restore.sh" <<'RESTORE'
#!/bin/bash
set -eu
cd "$(dirname "$0")"
cp -a portal.js index.html /root/arxon-dapp/
RESTORE
echo "Rollback with bash $work/restore.sh"
trap 'bash "$work/restore.sh"' ERR
for f in portal.js index.html; do
  install -m 644 "$f" "$work/new"
  mv -f "$work/new" "$live/$f"
done
curl -fsS --max-time 10 -H 'Host: app.arxonchain.org' 'http://127.0.0.1:8787/portal.js?v=7175' | cmp - portal.js
curl -fsS --max-time 10 -H 'Host: app.arxonchain.org' http://127.0.0.1:8787/ | cmp - index.html
trap - ERR
echo "Portal session update installed and origin verified"
