#!/usr/bin/env python3
"""Local HTTP front for the testnet box.

POST /relay submits 0x801 (private / unshield) as the fee payer so the user's
EVM from is not in the tx. Live key is env RELAYER_KEY. The Baltathar default
is the well-known Frontier --dev account only — never the public relayer.

Does not serve 0x802; ARX-20 shield/unshield/private are called on the token.
"""

from __future__ import annotations

import http.client
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

LISTEN = ("127.0.0.1", 8787)
RPC_HOST, RPC_PORT = "127.0.0.1", 9944
EXPLORER_DIR = os.environ.get("EXPLORER_DIR") or "/root/arxon-explorer"
DAPP_DIR = os.environ.get("DAPP_DIR") or "/root/arxon-dapp"
START_DIR = os.environ.get("START_DIR") or "/root/arxon-start"
PROVE_DIR = os.environ.get("PROVE_DIR") or "/root/arxon-prove-web"
SUBMIT = "0x0000000000000000000000000000000000000801"
CHAIN_ID = 7171
GAS = 8_000_000
# Frontier --chain dev well-known account (not sudo). Override with RELAYER_KEY.
BALTATHAR_KEY = "0x8075991ce870b93a8870eca0c0f91913d12f47948ca0fd25b49c6fa7cdbeee8b"
ALLOW = {"0xcda7b865", "0x6148385b"}  # submitPrivateTransfer, unshield
MAX_BODY = 2_000_000
WINDOW = 60.0
MAX_PER_WINDOW = 30
FAUCET_WEI = 10**18
FAUCET_GAS = 21_000
FAUCET_COOLDOWN = 24 * 3600
FAUCET_IP_HOUR = 3
FAUCET_HOUR_MAX = 20

_hits: list[float] = []
_faucet_addr: dict[str, float] = {}
_faucet_ip: dict[str, list[float]] = {}
_faucet_hour: list[float] = []


def cors(handler: BaseHTTPRequestHandler) -> None:
	handler.send_header("Access-Control-Allow-Origin", "*")
	handler.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	handler.send_header("Access-Control-Allow-Headers", "content-type")


def rpc(method: str, params: list) -> object:
	body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
	conn = http.client.HTTPConnection(RPC_HOST, RPC_PORT, timeout=60)
	try:
		conn.request("POST", "/", body, {"Host": "127.0.0.1", "Content-Type": "application/json"})
		raw = conn.getresponse().read()
	finally:
		conn.close()
	msg = json.loads(raw)
	if "error" in msg and msg["error"]:
		err = msg["error"]
		if isinstance(err, dict):
			raise RuntimeError(str(err.get("message") or err))
		raise RuntimeError(str(err))
	return msg.get("result")


def limited() -> bool:
	now = time.time()
	_hits[:] = [t for t in _hits if now - t < WINDOW]
	if len(_hits) >= MAX_PER_WINDOW:
		return True
	_hits.append(now)
	return False


def account():
	from eth_account import Account

	key = os.environ.get("RELAYER_KEY") or BALTATHAR_KEY
	return Account.from_key(key)


def client_ip(handler: BaseHTTPRequestHandler) -> str:
	raw = handler.headers.get("CF-Connecting-IP") or handler.headers.get("X-Forwarded-For") or handler.client_address[0] or ""
	return str(raw).split(",")[0].strip() or "0"


def checksum_addr(value: str) -> str:
	from eth_utils import to_checksum_address

	s = (value or "").strip()
	if not s.startswith("0x") or len(s) != 42:
		raise ValueError("need a 0x address")
	int(s[2:], 16)
	return to_checksum_address(s)


def faucet_ok(addr: str, ip: str) -> None:
	now = time.time()
	last = _faucet_addr.get(addr.lower())
	if last is not None and now - last < FAUCET_COOLDOWN:
		left = int(FAUCET_COOLDOWN - (now - last))
		raise ValueError("already dripped, wait %s hours" % max(1, left // 3600))
	hits = [t for t in _faucet_ip.get(ip, []) if now - t < 3600]
	if len(hits) >= FAUCET_IP_HOUR:
		raise ValueError("too many faucet requests from this network")
	hour = [t for t in _faucet_hour if now - t < 3600]
	if len(hour) >= FAUCET_HOUR_MAX:
		raise ValueError("faucet busy, try later")


def faucet_mark(addr: str, ip: str) -> None:
	now = time.time()
	_faucet_addr[addr.lower()] = now
	hits = [t for t in _faucet_ip.get(ip, []) if now - t < 3600]
	hits.append(now)
	_faucet_ip[ip] = hits
	_faucet_hour[:] = [t for t in _faucet_hour if now - t < 3600]
	_faucet_hour.append(now)


def drip(to: str) -> str:
	acct = account()
	dest = checksum_addr(to)
	if dest.lower() == acct.address.lower():
		raise ValueError("faucet cannot drip to itself")
	nonce = int(rpc("eth_getTransactionCount", [acct.address, "pending"]), 16)
	gas_price = int(rpc("eth_gasPrice", []), 16)
	signed = acct.sign_transaction(
		{
			"nonce": nonce,
			"gasPrice": gas_price,
			"gas": FAUCET_GAS,
			"to": dest,
			"value": FAUCET_WEI,
			"data": b"",
			"chainId": CHAIN_ID,
		}
	)
	raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
	tx_hex = raw.hex()
	if not tx_hex.startswith("0x"):
		tx_hex = "0x" + tx_hex
	h = rpc("eth_sendRawTransaction", [tx_hex])
	if not isinstance(h, str):
		raise RuntimeError("no tx hash")
	return h


def account_b():
	from eth_account import Account

	key = os.environ.get("RELAYER_KEY_2")
	if not key:
		return None
	return Account.from_key(key)


def submit(data: str, acct=None) -> str:
	if not data.startswith("0x") or len(data) < 10:
		raise ValueError("data must be 0x-prefixed calldata")
	sel = data[:10].lower()
	if sel not in ALLOW:
		raise ValueError("relayer only submits private transfer and unshield")
	# Do not eth_call the Halo2 bundle first. That re-verifies the proof
	# (tens of seconds) before the tx even reaches the pool, then the block
	# verifies it again. Broadcast; the chain still rejects a bad proof.
	signer = acct or account()
	nonce = int(rpc("eth_getTransactionCount", [signer.address, "pending"]), 16)
	gas_price = int(rpc("eth_gasPrice", []), 16)
	signed = signer.sign_transaction(
		{
			"nonce": nonce,
			"gasPrice": gas_price,
			"gas": GAS,
			"to": SUBMIT,
			"value": 0,
			"data": data,
			"chainId": CHAIN_ID,
		}
	)
	raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
	tx_hex = raw.hex()
	if not tx_hex.startswith("0x"):
		tx_hex = "0x" + tx_hex
	h = rpc("eth_sendRawTransaction", [tx_hex])
	if not isinstance(h, str):
		raise RuntimeError("no tx hash")
	return h


class Handler(BaseHTTPRequestHandler):
	def log_message(self, fmt: str, *args) -> None:
		# Do not persist client IPs on relay/faucet access logs.
		sys_stderr = __import__("sys").stderr
		sys_stderr.write("%s\n" % (fmt % args))

	def _json(self, code: int, obj: dict) -> None:
		blob = json.dumps(obj).encode()
		self.send_response(code)
		cors(self)
		self.send_header("Content-Type", "application/json")
		self.send_header("Content-Length", str(len(blob)))
		self.end_headers()
		self.wfile.write(blob)

	def do_OPTIONS(self) -> None:
		self.send_response(204)
		cors(self)
		self.end_headers()

	def _host(self) -> str:
		return (self.headers.get("Host") or "").split(":")[0].lower()

	def _site(self) -> str:
		h = self._host()
		if h.startswith("scan."):
			return "scan"
		if h.startswith("app.") or h.startswith("dapp."):
			return "dapp"
		return "rpc"

	def do_GET(self) -> None:
		path = urlparse(self.path).path
		site = self._site()
		if site == "scan":
			self._static(EXPLORER_DIR, path)
			return
		if site == "dapp":
			self._static(DAPP_DIR, path)
			return
		if path.rstrip("/") == "/explorer" and not path.endswith("/"):
			self.send_response(301)
			self.send_header("Location", "/explorer/")
			self.end_headers()
			return
		if path == "/explorer/" or path.startswith("/explorer/"):
			self._static(EXPLORER_DIR, path[len("/explorer") :] or "/")
			return
		if path.rstrip("/") == "/app" and not path.endswith("/"):
			self.send_response(301)
			self.send_header("Location", "/app/")
			self.end_headers()
			return
		if path == "/app/" or path.startswith("/app/"):
			self._static(DAPP_DIR, path[len("/app") :] or "/")
			return
		if path.rstrip("/") == "/start" and not path.endswith("/"):
			self.send_response(301)
			self.send_header("Location", "/start/")
			self.end_headers()
			return
		if path == "/start/" or path.startswith("/start/"):
			self._static(START_DIR, path[len("/start") :] or "/")
			return
		if path == "/prove/" or path.startswith("/prove/"):
			self._static(PROVE_DIR, path[len("/prove") :] or "/")
			return
		path = path.rstrip("/") or "/"
		if path == "/relay" or path == "/relay-b":
			try:
				acct = account_b() if path == "/relay-b" else account()
				if acct is None:
					self._json(503, {"error": "backup relayer is not configured"})
					return
				payer = acct.address
			except Exception as e:
				self._json(500, {"error": str(e)})
				return
			self._json(200, {"ok": True, "payer": payer})
			return
		if path == "/faucet":
			self._json(
				200,
				{
					"ok": True,
					"amount_arx": "1",
					"symbol": "tARX",
					"note": "tARX on Arxon testnet. Worthless. Not the 1,000,000,000 mainnet ARX.",
					"cooldown_sec": FAUCET_COOLDOWN,
				},
			)
			return
		self._proxy()

	def _static(self, root_dir: str, url_path: str) -> None:
		rel = url_path.lstrip("/")
		if rel == "" or rel.endswith("/"):
			rel = "index.html"
		rel = rel.replace("\\", "/")
		if ".." in rel.split("/"):
			self.send_error(404)
			return
		root = os.path.abspath(root_dir)
		full = os.path.abspath(os.path.join(root, rel))
		if not full.startswith(root + os.sep) and full != root:
			self.send_error(404)
			return
		if not os.path.isfile(full):
			self.send_error(404)
			return
		ext = os.path.splitext(full)[1].lower()
		types = {
			".html": "text/html; charset=utf-8",
			".js": "application/javascript; charset=utf-8",
			".css": "text/css; charset=utf-8",
			".wasm": "application/wasm",
			".txt": "text/plain; charset=utf-8",
		}
		try:
			with open(full, "rb") as f:
				data = f.read()
		except OSError:
			self.send_error(404)
			return
		self.send_response(200)
		cors(self)
		self.send_header("Content-Type", types.get(ext, "application/octet-stream"))
		self.send_header("Content-Length", str(len(data)))
		self.send_header("Cache-Control", "no-cache")
		self.end_headers()
		self.wfile.write(data)

	def do_POST(self) -> None:
		if self._site() != "rpc":
			self.send_error(405)
			return
		path = urlparse(self.path).path.rstrip("/") or "/"
		if path == "/relay":
			self._relay(account())
			return
		if path == "/relay-b":
			backup = account_b()
			if backup is None:
				self._json(503, {"error": "backup relayer is not configured"})
				return
			self._relay(backup)
			return
		if path == "/faucet":
			self._faucet()
			return
		self._proxy()

	def _faucet(self) -> None:
		n = int(self.headers.get("Content-Length") or 0)
		if n <= 0 or n > 4096:
			self._json(400, {"error": "bad body"})
			return
		try:
			payload = json.loads(self.rfile.read(n))
			address = checksum_addr(str(payload.get("address") or ""))
			ip = client_ip(self)
			faucet_ok(address, ip)
			h = drip(address)
			faucet_mark(address, ip)
		except Exception as e:
			self._json(400, {"error": str(e)})
			return
		self._json(200, {"hash": h})

	def _relay(self, acct) -> None:
		if limited():
			self._json(429, {"error": "relayer busy, try again"})
			return
		n = int(self.headers.get("Content-Length") or 0)
		if n <= 0 or n > MAX_BODY:
			self._json(400, {"error": "bad body"})
			return
		try:
			payload = json.loads(self.rfile.read(n))
			data = payload["data"]
			if not isinstance(data, str):
				raise ValueError("data")
			h = submit(data.strip(), acct)
		except Exception as e:
			self._json(400, {"error": str(e)})
			return
		self._json(200, {"hash": h})

	def _proxy(self) -> None:
		n = int(self.headers.get("Content-Length") or 0)
		if n > MAX_BODY:
			self.send_error(413)
			return
		body = self.rfile.read(n) if n else b""
		headers = {"Host": "127.0.0.1"}
		ct = self.headers.get("Content-Type")
		if ct:
			headers["Content-Type"] = ct
		conn = http.client.HTTPConnection(RPC_HOST, RPC_PORT, timeout=60)
		try:
			conn.request(self.command, self.path, body, headers)
			resp = conn.getresponse()
			data = resp.read()
		except Exception as e:
			self._json(502, {"error": "rpc proxy: %s" % e})
			return
		finally:
			conn.close()
		self.send_response(resp.status)
		cors(self)
		self.send_header("Content-Type", resp.getheader("Content-Type") or "application/json")
		self.send_header("Content-Length", str(len(data)))
		self.end_headers()
		self.wfile.write(data)


def main() -> int:
	try:
		acct = account()
	except Exception as e:
		print("need eth-account:", e)
		print("pip3 install eth-account")
		return 1
	print("relayer", acct.address, "listen", "%s:%s" % LISTEN)
	ThreadingHTTPServer(LISTEN, Handler).serve_forever()
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
