#!/usr/bin/env python3
"""Copy sites, point the named tunnel at scan/app/rpc, restart. No secrets."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

CF = "/root/cloudflared"
CRED = Path("/etc/cloudflared/t.json")
YML = Path("/root/cloudflared.yml")
RUN = Path("/root/run-tunnel")


def run(cmd: list[str]) -> subprocess.CompletedProcess:
	print("run", " ".join(cmd), flush=True)
	return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def copy_dir(src: Path, dest: Path) -> int:
	dest.mkdir(parents=True, exist_ok=True)
	n = 0
	for p in src.iterdir():
		if p.is_file():
			shutil.copy2(p, dest / p.name)
			n += 1
	return n


def main() -> int:
	src = Path("/root/arxon-node/deploy")
	ex = src / "explorer"
	dapp = src / "dapp"
	relayer = src / "relayer.py"
	if not ex.is_dir() or not dapp.is_dir() or not relayer.is_file():
		print("missing deploy explorer/dapp/relayer")
		return 2
	n_ex = copy_dir(ex, Path("/root/arxon-explorer"))
	n_app = copy_dir(dapp, Path("/root/arxon-dapp"))
	start = src / "start"
	n_start = copy_dir(start, Path("/root/arxon-start")) if start.is_dir() else 0
	shutil.copy2(relayer, "/root/relayer.py")
	print("explorer_files", n_ex, "dapp_files", n_app, "start_files", n_start)

	if not CRED.is_file():
		print("missing", CRED)
		return 2
	data = json.loads(CRED.read_text())
	tid = str(data.get("TunnelID") or data.get("TunnelId") or "")
	if not tid:
		print("no TunnelID in credentials")
		return 2
	print("tunnel_id", tid)
	YML.write_text(
		"tunnel: %s\ncredentials-file: /etc/cloudflared/t.json\ningress:\n"
		"  - hostname: rpc-test.arxonchain.xyz\n    service: http://127.0.0.1:8787\n"
		"  - hostname: scan.arxonchain.xyz\n    service: http://127.0.0.1:8787\n"
		"  - hostname: app.arxonchain.xyz\n    service: http://127.0.0.1:8787\n"
		"  - service: http_status:404\n" % tid
	)
	RUN.write_text("#!/bin/sh\nexec /root/cloudflared tunnel --config /root/cloudflared.yml run\n")
	os.chmod(RUN, 0o755)
	print("wrote", YML, RUN)

	for unit in ("arxon-relayer", "arxon-tunnel"):
		r = run(["systemctl", "restart", unit])
		print(unit, "restart", r.returncode)
		if r.stderr:
			print(r.stderr[-400:])
		a = run(["systemctl", "is-active", unit])
		print(unit, (a.stdout or "").strip())

	cf = CF if os.path.isfile(CF) else "cloudflared"
	for host in ("rpc-test.arxonchain.xyz", "scan.arxonchain.xyz", "app.arxonchain.xyz"):
		r = run([cf, "tunnel", "route", "dns", "arxon-rpc", host])
		print("dns", host, r.returncode)
		out = ((r.stdout or "") + (r.stderr or ""))[-600:]
		if out.strip():
			print(out)
	print("cname_target", tid + ".cfargotunnel.com")
	print("scan https://scan.arxonchain.xyz/")
	print("app https://app.arxonchain.xyz/")
	print("start https://rpc-test.arxonchain.xyz/start/")
	print("rpc_explorer https://rpc-test.arxonchain.xyz/explorer/")
	print("ok")
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
