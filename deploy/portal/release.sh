#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
live=/root/arxon-dapp
[[ -d "$live" && ! -L "$live" ]]
sha256sum -c assets.sha256
files=(walletconnect-2.21.4.js portal.css portal.js qr.js token.js wordmark.png jakarta.woff2 readex.woff2 NOTICES.txt rpc.html index.html)
for f in "${files[@]}";do
 [[ ! -L "$live/$f" && ( ! -e "$live/$f" || -f "$live/$f" ) ]]
done
if ! cmp -s "$live/index.html" index.html;then
 echo "947644af47afa17023304f000b6e7fcba4a0f9368c7c244b9e2dd2c4795a121c  $live/index.html" | sha256sum -c -
fi
work=$(mktemp -d /root/arxonPortal.XXXXXXXX)
curl -fsSL --proto '=https' --max-time 60 --retry 2 https://cdn.jsdelivr.net/npm/@walletconnect/ethereum-provider@2.21.4/dist/index.umd.js -o "$work/sdk"
echo "582531f003d21535ee355f12525c424ba81956f4415610bfa9004adf26049d8f  $work/sdk" | sha256sum -c -
cp -a "$live" "$work/original"
echo "Backup $work/original"
cat > "$work/restore.sh" <<'RESTORE'
#!/bin/bash
set -eu
cd "$(dirname "$0")"
cp -a original/. /root/arxon-dapp/
RESTORE
echo "Restore previous site with bash $work/restore.sh"
function restore_site() { bash "$work/restore.sh"; }
trap restore_site ERR
for f in "${files[@]}";do
 src=$f
 if [[ $f == walletconnect-2.21.4.js ]]; then src="$work/sdk"; fi
 install -m 644 "$src" "$work/$f"
 mv -f "$work/$f" "$live/$f"
done
for f in "${files[@]}";do
 curl -fsS --max-time 8 -H 'Host: app.arxonchain.org' "http://127.0.0.1:8787/$f" | cmp - "$live/$f"
done
curl -fsS --max-time 8 -H 'Host: app.arxonchain.org' http://127.0.0.1:8787/ | cmp - index.html
trap - ERR
echo "Portal installed and origin verified"
python3 -I history.py
