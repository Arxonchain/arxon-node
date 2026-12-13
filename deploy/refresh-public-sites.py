#!/usr/bin/env python3
"""Rewrite live start/dapp/explorer files onto arxonchain.xyz and tARX."""

from pathlib import Path

DIRS = [
	Path("/root/arxon-start"),
	Path("/root/arxon-dapp"),
	Path("/root/arxon-explorer"),
	Path("/root/arxon-node/deploy/start"),
	Path("/root/arxon-node/deploy/dapp"),
	Path("/root/arxon-node/deploy/explorer"),
]

REPLACES = [
	("arxon.io", "arxonchain.xyz"),
	("name: 'ARX', symbol: 'ARX'", "name: 'tARX', symbol: 'tARX'"),
	(">ARX<", ">tARX<"),
	("1 ARX", "1 tARX"),
	("0.001 ARX", "0.001 tARX"),
	("Native token ARX", "Native token tARX"),
	("} ARX`", "} tARX`"),
	("} ARX<", "} tARX<"),
	("} ARX</", "} tARX</"),
	(" ${esc(bal)} ARX", " ${esc(bal)} tARX"),
	("Chain 7171. Recent is 256 blocks.", "Chain 7171 · tARX. Recent is 256 blocks."),
	("src=\"./app.js\"", "src=\"./app.js?v=xyz1\""),
	("src=\"./app.js?v=2\"", "src=\"./app.js?v=xyz1\""),
]


def main() -> int:
	n = 0
	for folder in DIRS:
		if not folder.is_dir():
			print("skip", folder)
			continue
		for path in folder.iterdir():
			if not path.is_file() or path.suffix not in {".html", ".js"}:
				continue
			text = path.read_text(encoding="utf-8")
			next_text = text
			for old, new in REPLACES:
				next_text = next_text.replace(old, new)
			if next_text != text:
				path.write_text(next_text, encoding="utf-8")
				print("patched", path)
				n += 1
			else:
				print("ok", path)
	print("files", n)
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
