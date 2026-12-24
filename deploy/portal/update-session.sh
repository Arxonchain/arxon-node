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
echo "947644af47afa17023304f000b6e7fcba4a0f9368c7c244b9e2dd2c4795a121c  $live/index.html" | sha256sum -c -
echo "cf51f67c422e6a1c3eb425ed5addd33557a383810a60c3c3b2568f9defbefc18  $live/portal.js" | sha256sum -c -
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
curl -fsS --max-time 10 -H 'Host: app.arxonchain.org' 'http://127.0.0.1:8787/portal.js?v=7174' | cmp - portal.js
curl -fsS --max-time 10 -H 'Host: app.arxonchain.org' http://127.0.0.1:8787/ | cmp - index.html
trap - ERR
echo "Portal session update installed and origin verified"
