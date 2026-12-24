"use strict";
const $ = (s) => document.querySelector(s),
  rpc = "https://rpc-test.arxonchain.org/",
  scan = "https://scan.arxonchain.org/",
  chain = 7171,
  dialog = $("dialog"),
  content = $("#content");
const paths = {
  Overview: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  Token: "M12 2a10 10 0 1 0 .01 0M8 12h8m-4-4v8",
  Privacy: "M12 2l9 4v6q-1 7-9 10-8-3-9-10V6zM9 12l2 2 4-5",
  Developers: "M8 6l-6 6 6 6m8-12 6 6-6 6M14 3l-4 18",
  block: "M12 2l9 5v10l-9 5-9-5V7zM3 7l9 5 9-5m-9 5v10",
  gas: "M14 2L4 14h7l-1 8 10-13h-7z",
  clock: "M12 2a10 10 0 1 0 .01 0M12 6v6l4 2",
  balance: "M3 6l14-3v4M3 6v13h18V7H3m18 5h-6v4h6",
  arrow: "M6 18L18 6M7 6h11v11",
};
const icon = (k) =>
  '<svg class="line" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.6" viewBox="0 0 24 24" aria-hidden="true"><path d="' +
  paths[k] +
  '"/></svg>';
const tabs = {
  Overview: "Overview",
  Token: "Create token",
  Privacy: "Privacy",
  Developers: "Developers",
};
const labels = ["Sender key", "Receiver key", "Note amount", "Balance privacy"];
const short = (s) => s.slice(0, 6) + "…" + s.slice(-4),
  valid = (s) => /^0x[0-9a-f]{40}$/i.test(s),
  hash = (s) => /^0x[0-9a-f]{64}$/i.test(s);
const fmt = (n) => Number(n).toLocaleString("en-US"),
  coins = (n) =>
    BigInt(n) / 10n ** 18n +
    "." +
    (BigInt(n) % 10n ** 18n)
      .toString()
      .padStart(18, "0")
      .replace(/0+$/, "")
      .padEnd(2, "0");
let provider,
  account = "",
  page,
  epoch = 0,
  reading = false,
  noticeTimer;
function art() {
  let svg =
    '<defs><linearGradient id="glass" x2="1" y2=".8"><stop stop-color="#172c6b"/><stop offset=".43" stop-color="#83b7ff"/><stop offset=".67" stop-color="#405fd0"/><stop offset="1" stop-color="#111d54"/></linearGradient><linearGradient id="edge"><stop stop-color="#5381f8"/><stop offset=".53" stop-color="#fff"/><stop offset="1" stop-color="#7f97ff"/></linearGradient></defs>';
  for (let j = 0; j < 2; j++)
    for (let n = -12; n <= 12; n++)
      svg +=
        '<path d="M' +
        (263 + n * 36) +
        " 135l" +
        (j ? 310 : -310) +
        " 160m" +
        (j ? -310 : 310) +
        " -160l" +
        (j ? -310 : 310) +
        ' -160" stroke="#9dbbff" opacity=".1" fill="none"/>';
  for (let j = 3; j >= 0; j--)
    for (let n = 9; n >= 0; n--)
      svg +=
        '<rect x="-98" y="-98" width="196" height="196" rx="25" transform="translate(260 ' +
        (83 + j * 31 + n) +
        ') scale(1.23 .57) rotate(45)" fill="url(#glass)" fill-opacity="' +
        (n ? ".14" : ".93") +
        '" stroke="url(#edge)" stroke-opacity="' +
        (n && n !== 9 ? ".26" : "1") +
        '" stroke-width="1.6"/>';
  $("#art").innerHTML =
    svg +
    '<g transform="translate(260 83) scale(1.3 .83) rotate(18)" fill="#fff"><rect x="-26" y="-37" width="52" height="13" rx="7"/><circle cy="-16" r="5"/><rect x="-42" y="-8" width="84" height="13" rx="7"/><circle cx="-22" cy="13" r="5"/><circle cx="22" cy="13" r="5"/><rect x="-59" y="21" width="118" height="14" rx="7"/></g>';
}
art();
async function call(method, ...params) {
  const res = await fetch(rpc, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_" + method,
      params,
    }),
    signal: AbortSignal.timeout(12000),
  });
  if (!res.ok) throw Error("Network unavailable. Try again.");
  const data = await res.json();
  if (data.error) throw Error(String(data.error.message).slice(0, 170));
  return data.result;
}
function message(s) {
  clearTimeout(noticeTimer);
  $("#notice").textContent = s;
  noticeTimer = setTimeout(() => ($("#notice").textContent = ""), 4000);
}
function bind(id, fn) {
  const b = $("#" + id);
  b.onclick = async () => {
    b.disabled = true;
    try {
      await fn();
    } catch (e) {
      const err = String(e.message || e).slice(0, 180);
      if (dialog.open) {
        const p = document.createElement("p");
        p.textContent = err;
        content.append(p);
      } else if (b.closest(".card")?.querySelector(".out"))
        b.closest(".card").querySelector(".out").textContent = err;
      else message(err);
    } finally {
      b.disabled = false;
    }
  };
}
function show(html) {
  content.innerHTML = html;
  if (!dialog.open) dialog.showModal();
}
$(".close").onclick = () => dialog.close();
dialog.onclose = () => {
  epoch++;
  content.replaceChildren();
};
function walletButton() {
  $("#connect").textContent = account ? short(account) : "Connect wallet";
}
// Store only the transport choice. The SDK or wallet owns the actual grant.
const choiceKey = "arxon.portal.resume.v1";
let choice = "", kitTask, wcProvider, connecting = false, restoring = false;
try {
  choice = localStorage.getItem(choiceKey) || localStorage.getItem("arxon.portal.connector") || "";
} catch {}
function remember(value) {
  choice = value;
  try { localStorage.setItem(choiceKey, value); } catch {}
}
function walletKit() {
  if (!kitTask) kitTask = (async () => {
    const pid = "ad97f37c7b1d18d86464a0f3d65c5db2";
    if (!window["@walletconnect/ethereum-provider"])
      await new Promise((ok, fail) => {
        let s = document.createElement("script");
        s.crossOrigin = "anonymous";
        s.integrity =
          "sha384-J1yPqqy22iVi/xFK34anbPsZV6lINF4GlHpXKNNvFQs6tdT2YjkUUuFexdAfhwYD";
        s.src =
          "./walletconnect-2.21.4.js";
        s.onload = ok;
        s.onerror = () => fail(Error("WalletConnect could not load."));
        document.head.append(s);
      });
    const p = await window[
      "@walletconnect/ethereum-provider"
    ].EthereumProvider.init({
      projectId: pid,
      chains: [chain],
      methods: ["eth_sendTransaction", "personal_sign"],
      showQrModal: false,
      rpcMap: { 7171: rpc },
      metadata: {
        name: "Arxon Portal",
        description: "Arxon Testnet",
        url: "https://app.arxonchain.org",
        icons: ["https://app.arxonchain.org/wordmark.png"],
      },
    });
    wcProvider = p;
    return p;
  })().catch(error => { kitTask = null; throw error; });
  return kitTask;
}
let unsubscribe = () => {};
function reset() {
  epoch++;
  unsubscribe();
  account = "";
  provider = null;
  walletButton();
  dialog.close();
  render();
}
function authorized(p, addr) {
  if (p !== wcProvider) return true;
  const session = p.session;
  return session?.expiry > Date.now() / 1000 &&
    Object.values(session.namespaces || {}).some(ns =>
      ns.accounts?.some(a => a.toLowerCase() === 'eip155:' + chain + ':' + addr.toLowerCase()));
}
async function check(p) {
  const [net, accounts] = await Promise.all([
    p.request({ method: "eth_chainId" }),
    p === wcProvider ? p.accounts : p.request({ method: "eth_accounts" }),
  ]);
  if (Number(net) !== chain || !valid(accounts?.[0]) || !authorized(p, accounts[0]))
    throw Error("Select Arxon Testnet in your wallet.");
  return accounts[0];
}
async function attach(p, id, silent = false) {
  const addr = await check(p);
  if (id !== epoch || (silent ? dialog.open : !dialog.open) || !authorized(p, addr)) return;
  unsubscribe();
  provider = p;
  account = addr;
  remember(p === wcProvider ? "wc" : "direct");
  const handlers = {
    disconnect: () => { if (p === provider) reset(); },
    accountsChanged: list => {
      if (p === provider && list?.[0]?.toLowerCase() !== addr.toLowerCase()) reset();
    },
    chainChanged: net => { if (p === provider && Number(net) !== chain) reset(); },
  };
  for (const [name, fn] of Object.entries(handlers)) p.on?.(name, fn);
  unsubscribe = () => {
    for (const [name, fn] of Object.entries(handlers)) p.removeListener?.(name, fn);
    unsubscribe = () => {};
  };
  if (!silent) dialog.close();
  walletButton();
  render();
}
async function restoreSession() {
  if (restoring || connecting || document.hidden || dialog.open || provider || choice === "off") return;
  const id = epoch;
  restoring = true;
  try {
    const direct = choice === "direct" || (!choice && window.ethereum?.isArxon);
    const p = direct ? window.ethereum : await walletKit();
    if (!p || id !== epoch || (!direct && !p.session)) return;
    await attach(p, id, true);
  } catch {
    // No prompts, fresh pairings or grant removal on a failed background read.
  } finally { restoring = false; }
}
function connect() {
  epoch++;
  if (account) {
    show(
      "<h2>Connected wallet</h2><pre>" +
        account +
        '</pre><button id="disconnect">Disconnect</button>',
    );
    bind("disconnect", async () => {
      let p = provider;
      remember("off");
      reset();
      if (p === wcProvider || p.isArxon) await p.disconnect?.();
    });
    return;
  }
  show(
    '<h2>Connect wallet</h2><p>Approve the connection in your wallet on Arxon Testnet.</p><div class="actions">' +
      (window.ethereum ? '<button id="browser">Browser wallet</button>' : "") +
      '<button class="primary" id="wc">WalletConnect</button></div><div id="pair"></div>',
  );
  if (window.ethereum)
    bind("browser", async () => {
      const id = ++epoch,
        p = window.ethereum;
      await p.request({ method: "eth_requestAccounts" });
      if (Number(await p.request({ method: "eth_chainId" })) !== chain)
        await p.request({
          method: "wallet_switchEthereumChain",
          params: [{ chainId: "0x1c03" }],
        });
      await attach(p, id);
    });
  bind("wc", async () => {
    const id = ++epoch;
    $("#pair").textContent = "Opening WalletConnect…";
    let stage = "Loading the wallet library";
    setTimeout(() => {
      const pair = $("#pair");
      if (epoch === id && dialog.open && pair && !pair.querySelector("canvas")) {
        pair.textContent = stage + " is taking longer than expected. Close and retry or try a different network.";
      }
    }, 15000);
    const p = await walletKit();
    if (id !== epoch || !dialog.open) return;
    const display = async (uri) => {
      if (id !== epoch || !dialog.open || !uri.startsWith("wc:")) return;
      $("#pair").innerHTML =
        '<canvas></canvas><p>Scan with your wallet or paste the link into Connect. Keep this link private.</p><button id="copy">Copy link</button>';
      if (navigator.userAgent.includes("ArxonPair/1") && location.origin === "https://app.arxonchain.org") {
        const link = document.createElement("a");
        link.className = "primary";
        link.style.cssText = "display:block;padding:12px 18px;border-radius:30px;margin-top:16px;text-align:center";
        link.href = uri;
        link.textContent = "Continue in Arxon Wallet";
        $("#pair").prepend(link);
        $("#pair p").textContent = "Tap Continue and review the request in your wallet.";
      }
      bind("copy", async () => {
        await navigator.clipboard.writeText(uri);
        $("#copy").textContent = "Copied";
      });
      await QR.toCanvas($("canvas"), uri, { width: 256 });
    };
    if (p.session && p.session.expiry <= Date.now() / 1000) await p.disconnect();
    if (id !== epoch || !dialog.open) return;
    if (!p.session) {
      if (connecting) throw Error("A pairing is already pending. Close and reload to start over.");
      stage = "Connecting to the WalletConnect relay";
      $("#pair").textContent = stage + "…";
      connecting = true;
      p.on("display_uri", display);
      try {
        await p.connect();
        if (id !== epoch || !dialog.open) {
          await p.disconnect();
          return;
        }
      } finally {
        connecting = false;
        p.removeListener?.("display_uri", display);
      }
    }
    await attach(p, id);
  });
  if (!window.ethereum) $("#wc").click();
}
$("#connect").onclick = connect;
const item = (i, t, d, url) =>
  '<a class="row item" href="' +
  url +
  '"><span class="icon">' +
  icon(i) +
  "</span><span><strong>" +
  t +
  "</strong><p>" +
  d +
  "</p></span><span>" +
  icon("arrow") +
  "</span></a>";
function overview() {
  $("#page").innerHTML =
    '<div class="title"><h2>Network overview</h2><a href="' +
    scan +
    '">View explorer ↗</a></div><div class="stats">' +
    [
      ["block", "Latest block", "height"],
      ["clock", "Block time", "time"],
      ["gas", "Gas price", "gas"],
      ["balance", "Wallet balance", "bal"],
    ]
      .map(
        ([k, l, id]) =>
          '<div class="card"><div class="row">' +
          icon(k) +
          l +
          '</div><b class="stat" id="' +
          id +
          '">' +
          (id === "bal" && !account ? "Connect wallet" : "…") +
          "</b></div>",
      )
      .join("") +
    '</div><div class="title"><h2>Workspace</h2></div><div class="grid"><div class="card"><h2>Build on Arxon</h2>' +
    item("Token", "Create token", "Deploy an ARX20 test token", "#token") +
    item(
      "Privacy",
      "Privacy playground",
      "See what a transaction reveals",
      "#privacy",
    ) +
    item(
      "Developers",
      "Developer tools",
      "Read contracts and test signatures",
      "#developers",
    ) +
    '</div><div class="card"><h2>Recent activity</h2><div id="recent">Loading transactions…</div></div></div>';
  if (!account) {
    $("#bal").innerHTML = '<button id="link">Connect wallet</button>';
    $("#link").onclick = connect;
  }
  activity();
}
const kinds = {
  "0x10dd48ec": ["Shield", 1],
  "0x6148385b": ["Unshield", 5],
  "0xcda7b865": ["Private transfer", 3],
};
function kind(t) {
  return /^0x0{37}801$/i.test(t.to) ? kinds[t.input.slice(0, 10)] : null;
}
async function activity() {
  const el = $("#recent");
  if (!el) return;
  try {
    const res = await fetch(scan + "feed/live.json", {
        cache: "no-store",
        signal: AbortSignal.timeout(9000),
      }),
      f = await res.json();
    if (f.chain !== chain || !f.recent?.length) throw Error();
    el.innerHTML = f.recent
      .slice(0, 3)
      .filter((t) => hash(t.hash))
      .map((t) =>
        item(
          kind(t) ? "Privacy" : "block",
          kind(t)?.[0] ||
            (!t.to
              ? "Contract creation"
              : t.input === "0x"
                ? "Transfer"
                : "Contract call"),
          short(t.hash) + " · #" + fmt(t.blockNumber),
          scan + "#/tx/" + t.hash,
        ),
      )
      .join("");
  } catch {
    el.innerHTML =
      '<a href="' +
      scan +
      '#/transactions">View transactions in Explorer ↗</a>';
  }
}
async function refresh() {
  if (reading) return;
  reading = true;
  const addr = account;
  try {
    const [net, head, gas, balance] = await Promise.all([
      call("chainId"),
      call("getBlockByNumber", "latest", false),
      call("gasPrice"),
      addr ? call("getBalance", addr, "latest") : null,
    ]);
    if (Number(net) !== chain) throw Error();
    if ($("#height")) {
      $("#height").textContent = "#" + fmt(head.number);
      $("#gas").textContent = Number(gas) / 1e9 + " Gwei";
      if (addr && addr === account)
        $("#bal").textContent =
          Number(coins(balance)).toLocaleString("en-US", {
            maximumFractionDigits: 6,
          }) + " tARX";
      let prev = await call(
        "getBlockByNumber",
        "0x" + (Number(head.number) - 1).toString(16),
        false,
      );
      if ($("#time"))
        $("#time").textContent =
          (
            (Number(head.timestamp) - Number(prev.timestamp)) /
            (Number(head.timestamp) > 1e12 ? 1000 : 1)
          ).toFixed(1) + " s";
    }
    $("#network").textContent =
      "Connected · " + new Date().toLocaleTimeString();
    $("i").className = "";
  } catch {
    $("#network").textContent = "Network unavailable";
    $("i").className = "off";
  } finally {
    reading = false;
  }
}
function layout(title, left, right) {
  $("#page").innerHTML =
    '<div class="title"><h2>' +
    title +
    '</h2><a href="#overview">Overview ↗</a></div><div class="grid"><section class="card">' +
    left +
    '<div class="out"></div></section><section class="card">' +
    right +
    '<div class="out"></div></section></div>';
}
const field = (label, id, hint = "", max = 128) =>
  "<label>" +
  label +
  '<input id="' +
  id +
  '" autocomplete="off" spellcheck="false" placeholder="' +
  hint +
  '" maxlength="' +
  max +
  '"></label>';
const btn = (id, t) =>
  '<button class="primary" id="' + id + '">' + t + "</button>";
const val = (id) => $("#" + id).value.trim();
const word = (n) => BigInt(n).toString(16).padStart(64, "0");
const hex = (s) =>
  Array.from(new TextEncoder().encode(s), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
function deployment(name, symbol, supply) {
  if (
    !/^[A-Za-z0-9][A-Za-z0-9 ]{0,31}$/.test(name) ||
    !/^[A-Z][A-Z0-9]{1,9}$/.test(symbol) ||
    !/^[1-9][0-9]{0,29}$/.test(supply)
  )
    throw Error(
      "Use a name up to 32 letters or digits, a symbol of 2 to 10 characters starting with a letter and a positive whole supply up to 30 digits.",
    );
  const str = (s) => word(s.length) + hex(s).padEnd(64, "0");
  return (
    bytecode +
    word(96) +
    word(160) +
    word(BigInt(supply) * 10n ** 18n) +
    str(name) +
    str(symbol)
  );
}
async function verify(p, a) {
  if (
    provider !== p ||
    account !== a ||
    (await check(p)).toLowerCase() !== a.toLowerCase()
  )
    throw Error("Reconnect the selected wallet.");
  if (
    (await call("getBlockByNumber", "0x0", false)).hash !==
    "0x89c0331ee64ba832c67a884bc2ae87a1b43c406e381c0bb6e136601a336fcb08"
  )
    throw Error("Unexpected chain.");
}
function token() {
  layout(
    "Create token",
    "<h2>Token details</h2>" +
      field("Name", "name", "Example Token", 32) +
      field("Symbol", "symbol", "DEMO", 10) +
      field("Initial supply", "supply", "1000000", 30) +
      btn("review", "Review token"),
    '<h2>ARX20 standard</h2><p>18 decimals · Arxon Testnet</p><p>Your connected address receives the full initial supply. The token name, symbol, supply and deployer are public.</p><p>Transfers are public by default. Shielded transfers require a compatible wallet.</p><a href="https://faucet.arxonchain.org/">Get test funds ↗</a>',
  );
  bind("review", async () => {
    const n = val("name"),
      s = val("symbol").toUpperCase(),
      q = val("supply"),
      data = deployment(n, s, q),
      p = provider,
      a = account;
    if (!a) return connect();
    const button = $("#review");
    await verify(p, a);
    const tx = { from: a, data, value: "0x0" };
    const [gas, price, bal] = await Promise.all([
      call("estimateGas", tx),
      call("gasPrice"),
      call("getBalance", a, "latest"),
    ]);
    if (!button.isConnected) return;
    const fee = BigInt(gas) * BigInt(price);
    if (fee > BigInt(bal)) throw Error("Get more tARX for gas.");
    show(
      "<h2>Review token</h2><p>Arxon Testnet · 7171</p><pre>" +
        n +
        " (" +
        s +
        ")\nSupply   " +
        BigInt(q).toLocaleString("en-US") +
        "\nDecimals 18\n\nRecipient\n" +
        a +
        "\n\nEstimated fee\n" +
        coins(fee) +
        " tARX</pre><p>Deployment is public and permanent on this testnet. Check the final fee in your wallet.</p>" +
        btn("deploy", "Approve in wallet"),
    );
    bind("deploy", async () => {
      const button = $("#deploy");
      await verify(p, a);
      if (!button.isConnected || !dialog.open) return;
      const result = await p.request({
        method: "eth_sendTransaction",
        params: [tx],
      });
      if (!hash(result))
        throw Error(
          "Missing transaction hash. Check wallet activity before retrying.",
        );
      if (!button.isConnected) {
        message("Submitted. Check your wallet for the receipt.");
        return;
      }
      show(
        '<h2>Submitted</h2><p id="confirm">Waiting for receipt…</p><a href="' +
          scan +
          "#/tx/" +
          result +
          '">View transaction ↗</a>',
      );
      const status = $("#confirm");
      for (let i = 0; i < 25 && status.isConnected; i++) {
        await new Promise((done) => setTimeout(done, 3000));
        const receipt = await call("getTransactionReceipt", result);
        if (receipt) {
          status.textContent =
            Number(receipt.status) === 1 && valid(receipt.contractAddress)
              ? "Token deployed · " + receipt.contractAddress
              : "Deployment failed. Check the receipt.";
          return;
        }
      }
      status.textContent = "Check confirmation in Explorer.";
    });
  });
}
function disclosure(m) {
  return labels
    .map(
      (l, j) =>
        l +
        " · " +
        (j === 3
          ? m & 8
            ? "Requested"
            : "Not requested"
          : m & (1 << j)
            ? "Hidden"
            : "May be disclosed"),
    )
    .join("\n");
}
function privacy() {
  layout(
    "Privacy playground",
    "<h2>Try disclosure settings</h2><p>Simulate a private transfer. These settings only change this preview.</p>" +
      labels
        .map(
          (t, j) =>
            '<label><input type="checkbox" checked value="' +
            (1 << j) +
            '">' +
            (j === 3 ? "Request balance privacy" : "Hide " + t.toLowerCase()) +
            "</label>",
        )
        .join("") +
      '<pre id="result"></pre><p>Deposits, withdrawals, transaction hashes and fees can remain public. A relayer may pay gas.</p>',
    "<h2>Inspect a receipt</h2><p>Check a native privacy transaction on Arxon Testnet. Use a public transaction hash only.</p>" +
      field("Transaction hash", "tx", "0x…", 66) +
      '<div class="actions">' +
      btn("inspect", "Inspect") +
      '<button id="example">Load example</button></div>',
  );
  const update = () =>
    ($("#result").textContent = disclosure(
      [...document.querySelectorAll("input:checked")].reduce(
        (m, b) => m | Number(b.value),
        0,
      ),
    ));
  document
    .querySelectorAll("input[type=checkbox]")
    .forEach((b) => (b.onchange = update));
  update();
  $("#example").onclick = () => {
    $("#tx").value =
      "0xf5881fc7c25c67a14346c6cbc334174c53744fb6e24f519319cd50ffc83d6dd5";
    $("#inspect").click();
  };
  bind("inspect", async () => {
    const h = val("tx"),
      out = $("#inspect").closest(".card").querySelector(".out");
    if (!hash(h)) throw Error("Enter a valid transaction hash.");
    out.textContent = "Checking receipt…";
    const [t, r] = await Promise.all([
      call("getTransactionByHash", h),
      call("getTransactionReceipt", h),
    ]);
    if (!t || !r) throw Error("No confirmed transaction found.");
    if (Number(r.status) !== 1) throw Error("Transaction failed.");
    const k = kind(t);
    if (!k) throw Error("This is not a native privacy call.");
    const at = 10 + k[1] * 64,
      m = parseInt(t.input.slice(at, at + 64), 16);
    if (!Number.isInteger(m) || m > 15)
      throw Error("Unknown disclosure settings.");
    out.textContent =
      k[0] +
      " · Confirmed · #" +
      fmt(r.blockNumber) +
      "\n" +
      disclosure(m)
        .split("\n")
        .filter((_, j) => !(j === 0 && k[0] === "Shield"))
        .join("\n") +
      "\n" +
      (k[0] === "Shield"
        ? "Public deposit"
        : k[0] === "Unshield"
          ? "Public withdrawal"
          : "Public gas payer") +
      "\n";
    const link = document.createElement("a");
    link.href = scan + "#/tx/" + h;
    link.textContent = "Full receipt ↗";
    out.append(link);
  });
}
function dev() {
  layout(
    "Developer tools",
    "<h2>Read a contract</h2><p>Run a read only call using encoded data. No signature required.</p>" +
      field("Contract address", "target", "0x…", 42) +
      '<label>Call data<textarea id="data" rows="4" maxlength="16386"></textarea></label><div class="actions">' +
      btn("read", "Run call") +
      '<button id="sample">Load example</button></div>',
    "<h2>Wallet tools</h2><p>Sign a fixed test message in your wallet. No transaction is submitted.</p><pre>gm arxon</pre>" +
      btn("sign", "Sign message") +
      '<p><a href="https://app.arxonchain.org/rpc.html">Network settings ↗</a></p>',
  );
  $("#sample").onclick = () => {
    $("#target").value = "0x" + "0".repeat(37) + "802";
    $("#data").value = "0x7976fcae" + "0".repeat(63) + "1";
  };
  bind("read", async () => {
    const to = val("target"),
      data = val("data"),
      out = $(".out");
    if (!valid(to) || !/^0x([0-9a-f]{2})*$/i.test(data))
      throw Error("Check the address and hex data.");
    out.textContent = "Reading…";
    out.textContent = await call("call", { to, data }, "latest");
  });
  bind("sign", async () => {
    if (!account) return connect();
    const p = provider,
      a = account,
      out = $("#sign").closest(".card").querySelector(".out");
    await verify(p, a);
    out.textContent = await p.request({
      method: "personal_sign",
      params: ["0x" + hex("gm arxon"), a],
    });
  });
}
function render() {
  page =
    Object.keys(tabs).find((t) => "#" + t.toLowerCase() === location.hash) ||
    "Overview";
  document.body.classList.toggle("compact", page !== "Overview");
  $("nav").innerHTML = Object.entries(tabs)
    .map(
      ([k, t]) =>
        "<a " +
        (k === page ? 'aria-current="page"' : "") +
        ' href="#' +
        k.toLowerCase() +
        '">' +
        icon(k) +
        t +
        "</a>",
    )
    .join("");
  ({ Overview: overview, Token: token, Privacy: privacy, Developers: dev })[
    page
  ]();
  refresh();
}
onhashchange = () => {
  dialog.close();
  render();
  scrollTo(0, 0);
};
render();
function resumePortal() {
  if (document.hidden || dialog.open) return;
  if (provider && !authorized(provider, account)) reset();
  if (!provider) void restoreSession();
}
window.addEventListener("online", resumePortal);
window.addEventListener("pageshow", resumePortal);
document.addEventListener("visibilitychange", resumePortal);
if (window.ethereum?.isArxon) {
  window.ethereum.on("accountsChanged", list => {
    if (list?.length && choice !== "wc") setTimeout(resumePortal, 0);
  });
}
resumePortal();
setInterval(() => {
  if (provider && !authorized(provider, account)) reset();
  if (!document.hidden && page === "Overview") refresh();
}, 8000);
setInterval(() => {
  if (!document.hidden) activity();
}, 24000);
