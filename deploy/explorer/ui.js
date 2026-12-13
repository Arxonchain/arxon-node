const $ = (s) => document.querySelector(s),
  app = $("#app"),
  dialog = $("dialog"),
  org = [
    "scan.arxonchain.org",
    "faucet.arxonchain.org",
    "rpc-test.arxonchain.org",
  ].includes(location.hostname),
  domain = org ? "arxonchain.org" : "arxonchain.xyz",
  rpc = "https://rpc-test." + domain,
  dapp = "https://app." + domain + "/",
  local = ["localhost", "127.0.0.1", ""].includes(location.hostname),
  scan = local ? "../explorer/index.html" : "https://scan." + domain + "/",
  start = local
    ? "../start/index.html"
    : org
      ? "https://faucet.arxonchain.org/"
      : rpc + "/start/",
  faucet = document.title.includes("Faucet");
const paths = {
  home: "M3 10L12 3l9 7v11h-6v-7H9v7H3Z",
  block: "M12 2 3 7v10l9 5 9-5V7ZM3 7l9 5 9-5M12 12v10",
  tx: "M3 7h17l-4-4M21 17H4l4 4",
  drop: "M12 2C9 7 5 10 5 14a7 7 0 0014 0c0-4-4-8-7-12ZM9 14q0 3 3 3",
  search: "M17 10a7 7 0 11-14 0 7 7 0 1114 0Zm-2 5 6 6",
  copy: "M9 9h12v12H9zM5 15H3V3h12v2",
  arrow: "M4 12h16m-7-7 7 7-7 7",
  refresh: "M20 10a8 8 0 10-1 7M20 4v6h-6",
  wallet: "M20 8H4a1 1 0 010-3l13-2v5M3 7v13h17V8m0 5h-5v3h5",
  clock: "M21 12a9 9 0 11-18 0 9 9 0 1118 0M12 7v5l3 2",
  gas: "M13 2 4 14h7l-1 8 10-13h-8Z",
  close: "M6 6l12 12M18 6 6 18",
  help: "M21 12a9 9 0 11-18 0 9 9 0 1118 0M9 9a3 3 0 115 2l-2 2v1m0 3h.1",
  network: "M4 19v-3m5 3V12m5 7V8m5 11V4",
};
const icon = (k) =>
    `<svg aria-hidden="true" viewBox="0 0 24 24"><path d="${paths[k]}"/></svg>`,
  esc = (x) =>
    String(x)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;"),
  short = (x) => x.slice(0, 8) + "…" + x.slice(-6),
  copy = (x) =>
    `<button type="button" class="tiny" aria-label="Copy ${esc(x)}" data-copy="${esc(x)}">${icon("copy")}</button>`,
  row = (k, v) => `<div class="row"><span>${k}</span><div>${v}</div></div>`;
const wave =
  '<svg class="wave" aria-hidden="true" viewBox="0 0 620 260" preserveAspectRatio="none">' +
  Array.from(
    { length: 44 },
    (_, i) =>
      `<path d="M0 ${240 - i * 2} C230 ${300 - i * 7} 210 ${-220 + i * 10} 405 ${75 + i * 3} S570 ${200 - i * 5} 660 ${-45 + i * 4}" stroke="hsl(${212 + i / 2} 95% ${85 - i * 0.65}%)"/>`,
  ).join("") +
  "</svg>";
function header(active) {
  $("header").innerHTML =
    `<div class="wrap"><a href="${scan}"><img src="./wordmark.png" alt="Arxon"></a><nav>${[
      ["home", "Explorer", scan],
      ["block", "Blocks", scan + "#/blocks"],
      ["tx", "Transactions", scan + "#/transactions"],
      ["drop", "Faucet", start],
    ]
      .map(
        ([k, t, url]) =>
          `<a class="${active === k ? "on" : ""}" href="${url}">${icon(k)}${t}</a>`,
      )
      .join(
        "",
      )}</nav><button class="pill" id="net">${icon("network")} Testnet</button><a class="dapp" href="${dapp}">Open app</a></div>`;
  $("#net").onclick = () => modal("Arxon Testnet", network());
}
function network() {
  return (
    row("Network", "Arxon Testnet") +
    row("Chain ID", "7171 " + copy("7171")) +
    row("Currency", "tARX · 18 decimals") +
    row("RPC", esc(rpc) + " " + copy(rpc)) +
    '<div class="actions"><button data-add>' +
    icon("wallet") +
    'Add to wallet</button><button data-copy="' +
    rpc +
    '">' +
    icon("copy") +
    "Copy RPC</button></div>"
  );
}
function modal(title, body) {
  dialog.innerHTML =
    '<div class="head"><h2>' +
    title +
    '</h2><button class="tiny" aria-label="Close" onclick="dialog.close()">' +
    icon("close") +
    "</button></div>" +
    body;
  if (!dialog.open) dialog.showModal();
}
let timer;
function toast(t) {
  $("#toast").textContent = t;
  clearTimeout(timer);
  timer = setTimeout(() => ($("#toast").textContent = ""), 3500);
}
document.addEventListener("click", async (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  if (b.dataset.copy)
    try {
      await navigator.clipboard.writeText(b.dataset.copy);
      toast("Copied");
    } catch {
      modal(
        "Copy manually",
        "<textarea readonly>" + esc(b.dataset.copy) + "</textarea>",
      );
    }
  if (b.hasAttribute("data-add")) {
    if (!window.ethereum?.request)
      return modal(
        "Add manually",
        "<p>Open in a wallet browser or copy these settings.</p>" +
          network().split('<div class="actions"')[0],
      );
    try {
      await ethereum.request({
        method: "wallet_addEthereumChain",
        params: [
          {
            chainId: "0x1c03",
            chainName: "Arxon Testnet",
            nativeCurrency: { name: "tARX", symbol: "tARX", decimals: 18 },
            rpcUrls: [rpc],
            blockExplorerUrls: ["https://scan." + domain],
          },
        ],
      });
      toast("Network added");
    } catch {
      toast("Network was not added");
    }
  }
});
const hash = (x) => /^0x[0-9a-f]{64}$/i.test(x),
  address = (x) => /^0x[0-9a-f]{40}$/i.test(x),
  num = (x) => BigInt(x).toLocaleString("en-US"),
  hex = (n) => "0x" + BigInt(n).toString(16),
  date = (x) =>
    new Date(Number(x) * 1000).toLocaleString("en-GB", {
      dateStyle: "medium",
      timeStyle: "medium",
      timeZone: "UTC",
    }) + " UTC";
async function call(method, ...params) {
  const r = await fetch(rpc, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_" + method,
      params,
    }),
    signal: AbortSignal.timeout(15000),
  });
  if (!r.ok) throw Error("Network unavailable. Please retry.");
  const data = await r.json();
  if (data.error || !("result" in data))
    throw Error("Network data unavailable. Please retry.");
  return data.result;
}
