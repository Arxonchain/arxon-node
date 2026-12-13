const RELAYER = "0xf55260F227cb6A1b5a4CafB4DD365A0531B41fa7";
const SEL = {
  shield: "0x10dd48ec",
  private: "0xcda7b865",
  unshield: "0x6148385b",
};
const ZERO = /^0x0+$/i;

const OUTPUT = {
  type: "tuple[]",
  components: [
    { type: "bytes32", name: "cm" },
    { type: "bytes32", name: "cv" },
    { type: "bytes32", name: "revealedReceiver" },
    { type: "bytes32", name: "revealedAmount" },
    { type: "bytes", name: "encryptedNote" },
  ],
};
const INPUT = {
  type: "tuple[]",
  components: [
    { type: "bytes32", name: "nullifier" },
    { type: "bytes32", name: "cv" },
    { type: "bytes32", name: "revealedSender" },
  ],
};
const PROOFS = {
  type: "tuple",
  components: [
    { type: "bytes", name: "spend" },
    { type: "bytes", name: "output" },
    { type: "bytes", name: "balance" },
    { type: "bytes", name: "receipt" },
    { type: "bytes", name: "compliance" },
  ],
};
const PTR = {
  type: "tuple",
  components: [
    { type: "bool", name: "present" },
    { type: "uint8", name: "outputIndex" },
    { type: "bytes32", name: "id" },
  ],
};

const SUBMIT_ABI = [
  {
    name: "shield",
    type: "function",
    inputs: [OUTPUT, { type: "uint8" }, { type: "uint256" }, PROOFS],
  },
  {
    name: "unshield",
    type: "function",
    inputs: [
      { type: "address" },
      { type: "uint256" },
      { type: "bytes32" },
      INPUT,
      OUTPUT,
      { type: "uint8" },
      { type: "uint256" },
      PROOFS,
    ],
  },
  {
    name: "submitPrivateTransfer",
    type: "function",
    inputs: [
      { type: "bytes32" },
      INPUT,
      OUTPUT,
      { type: "uint8" },
      { type: "uint256" },
      PTR,
      { ...PTR },
      PROOFS,
    ],
  },
];

const link = (route, t, cls = "") =>
    '<a class="' + cls + '" href="#/' + esc(route) + '">' + t + "</a>",
  blockLink = (n) => link("block/" + BigInt(n), "#" + num(n)),
  account = (a) =>
    address(a) ? link("address/" + a, short(a)) + copy(a) : "Contract creation",
  amount = (n) => EVM.formatEther(BigInt(n)) + " tARX",
  kind = (t) =>
    !t.to
      ? "Contract creation"
      : t.input === "0x"
        ? "Transfer"
        : !/^0x0{37}801$/i.test(t.to)
          ? "Contract call"
          : Object.entries(SEL)
              .find(([k, v]) => t.input?.startsWith(v))?.[0]
              .replace(/^./, (s) => s.toUpperCase()) || "Contract call";
const item = (path, k, name, sub, right, detail) =>
  link(
    path,
    `<span class="tile">${icon(k)}</span><div>${name}<small>${sub}</small></div><div>${right}<small>${detail}</small></div>`,
    "item",
  );
function blockItem(b) {
  return item(
    "block/" + BigInt(b.number),
    "block",
    "#" + num(b.number),
    date(b.timestamp).split(", ")[1],
    b.transactions.length + " txs",
    num(b.gasUsed) + " gas",
  );
}
function txItem(t) {
  return item(
    "tx/" + t.hash,
    "tx",
    esc(short(t.hash)),
    kind(t),
    "#" + num(t.blockNumber),
    kind(t) === "Transfer" ? amount(t.value) : "View details",
  );
}
let revision = 0,
  refreshTimer;
const empty = (t) => '<div class="empty">' + t + "</div>",
  panel = (title, text) =>
    '<section><div class="head"><h2>' +
    title +
    "</h2></div>" +
    text +
    "</section>";
const search = `<form id="search" class="bar">${icon("search")}<input required aria-label="Search by address, transaction hash, block number or block hash" placeholder="Address, transaction hash or block" autocomplete="off" spellcheck="false"><button class="primary" aria-label="Search"><span class="wide">Search</span>${icon("arrow")}</button></form><div role="alert" class="error" id="hint"></div>`;
const title = (name, extra = "") =>
  `<div class="head"><h1>${name}</h1>${extra}<button class="tiny" data-refresh>${icon("refresh")} Refresh</button></div>`;
async function block(n) {
  const b = await call("getBlockByNumber", hex(n), true);
  if (!b || !hash(b.hash) || !Array.isArray(b.transactions))
    throw Error("Block unavailable");
  return b;
}
async function range(end, count, id) {
  let list = [];
  for (let i = 0; i < count && end >= i; i += 4) {
    if (count === 256 && id === revision)
      $("#content").innerHTML = empty(
        "Reading blocks · " +
          i +
          " of " +
          Math.min(count, Number(end) + 1) +
          "<p>" +
          link(
            location.hash.slice(2).replace("/extended", ""),
            "Return to 16 blocks",
          ) +
          "</p>",
      );
    if (id !== revision) throw Error("Navigation changed");
    list.push(
      ...(await Promise.all(
        Array.from(
          { length: Math.min(4, count - i, Number(end) - i + 1) },
          (_, j) => block(end - BigInt(i + j)),
        ),
      )),
    );
  }
  return list;
}
function pagination(path, end, size, head) {
  return (
    '<div class="head">' +
    (end < head
      ? link(
          path + "/" + (end + size > head ? head : end + size),
          "← Newer",
          "btn",
        )
      : "<span>Latest</span>") +
    "<small>Blocks " +
    num(end >= size ? end - size + 1n : 0) +
    " to " +
    num(end) +
    "</small>" +
    (end >= size ? link(path + "/" + (end - size), "Older →", "btn") : "") +
    "</div>"
  );
}
const stat = (k, name, v) =>
  `<article><div class="line">${icon(k)}${name}</div><strong>${v}</strong></article>`;
async function home(head, id) {
  let [blocks, gas] = await Promise.all([
    range(head, 8, id),
    call("gasPrice").catch(() => null),
  ]);
  const last = blocks.at(-1),
    time =
      blocks.length > 1
        ? (
            (Number(blocks[0].timestamp) - Number(last.timestamp)) /
            (blocks.length - 1)
          ).toFixed(1) + " s"
        : "Unavailable",
    txs = blocks.flatMap((b) => b.transactions);
  return (
    '<div class="stats">' +
    stat("block", "Latest block", blockLink(head)) +
    stat("clock", "Avg block time", time) +
    stat(
      "gas",
      "Gas price",
      gas ? EVM.formatUnits(BigInt(gas), 9) + " Gwei" : "Unavailable",
    ) +
    stat("tx", "Txs in " + blocks.length + " blocks", txs.length) +
    '</div><div class="grid"><section><div class="head"><h2>Latest blocks</h2>' +
    link("blocks", "View all →") +
    "</div>" +
    blocks.slice(0, 6).map(blockItem).join("") +
    '</section><section><div class="head"><h2>Latest transactions</h2>' +
    link("transactions", "View all →") +
    "</div>" +
    (txs.slice(0, 6).map(txItem).join("") ||
      empty(
        "No transactions in these " +
          blocks.length +
          ' blocks.<p>Browse earlier blocks or try the faucet.</p><a class="btn" href="' +
          start +
          '">Get test tokens ' +
          icon("drop") +
          "</a>",
      )) +
    "</section></div>"
  );
}
function privacy(t) {
  try {
    const { functionName: f, args: a } = EVM.decodeFunctionData({
      abi: SUBMIT_ABI,
      data: t.input,
    });
    const shield = f === "shield",
      exit = f === "unshield",
      inputs = shield ? [] : a[exit ? 3 : 1],
      outputs = a[shield ? 0 : exit ? 4 : 2];
    const mask = Number(a[shield ? 1 : exit ? 5 : 3]);
    const hidden = '<span class="muted">Hidden</span>';
    const key = (x, bit) =>
      mask & bit
        ? hidden
        : !x || ZERO.test(x)
          ? "Not disclosed"
          : esc(x) + copy(x);
    // The privacy ABI carries field elements in little endian byte order.
    const revealed = (x) =>
      mask & 4
        ? hidden
        : !x || ZERO.test(x)
          ? "Not disclosed"
          : amount("0x" + x.slice(2).match(/../g).reverse().join(""));
    return panel(
      "Privacy details",
      "<p>" +
        (shield
          ? "The deposit and depositor are public."
          : exit
            ? "The payout address and exit amount are public."
            : "The gas payer may be a relayer. Revealed keys are shielded keys.") +
        "</p>" +
        (exit
          ? row("Payout", account(a[0])) + row("Exit amount", amount(a[1]))
          : "") +
        inputs
          .map((v, i) =>
            row(
              "Sender key" + (inputs.length > 1 ? " " + (i + 1) : ""),
              key(v.revealedSender, 1),
            ),
          )
          .join("") +
        outputs
          .map(
            (v, i) =>
              row(
                "Receiver key" + (outputs.length > 1 ? " " + (i + 1) : ""),
                key(v.revealedReceiver, 2),
              ) + row("Note amount", revealed(v.revealedAmount)),
          )
          .join("") +
        row("Balance privacy", mask & 8 ? "Requested" : "Not requested") +
        "<details><summary>Public proof references</summary>" +
        (!shield ? row("Anchor", esc(a[exit ? 2 : 0])) : "") +
        inputs.map((v) => row("Nullifier", esc(v.nullifier))).join("") +
        outputs.map((v) => row("Commitment", esc(v.cm))).join("") +
        "</details>",
    );
  } catch {
    return panel("Privacy details", "Could not decode this call.");
  }
}
async function transaction(h, head) {
  const [t, r] = await Promise.all([
    call("getTransactionByHash", h),
    call("getTransactionReceipt", h),
  ]);
  if (!t)
    return empty("Transaction not found. If just submitted, refresh shortly.");
  const b = t.blockNumber ? await block(t.blockNumber).catch(() => null) : null;
  const state = !r
    ? t.blockNumber
      ? "Receipt unavailable"
      : "Pending"
    : r.status === "0x1"
      ? "Success"
      : r.status === "0x0"
        ? "Reverted"
        : "Unknown";
  const special = ["Shield", "Private", "Unshield"].includes(kind(t));
  return (
    title(special ? kind(t) + " transaction" : "Transaction details") +
    '<div class="tabs" aria-label="Transaction views"><button data-tab="overview" class="on" aria-pressed="true">Overview</button><button data-tab="input" aria-pressed="false">Input data</button><button data-tab="events" aria-pressed="false">Events (' +
    (r?.logs?.length || 0) +
    ')</button></div><div data-pane="overview">' +
    panel(
      "Overview",
      row(
        "Status",
        '<span class="' +
          (state === "Success" ? "good" : state === "Reverted" ? "error" : "") +
          '">' +
          state +
          "</span>",
      ) +
        row("Hash", h + copy(h)) +
        row("Type", kind(t)) +
        (t.blockNumber
          ? row("Block", blockLink(t.blockNumber)) +
            row(
              "Confirmations",
              head >= BigInt(t.blockNumber)
                ? num(head - BigInt(t.blockNumber) + 1n)
                : "0",
            )
          : "") +
        (b ? row("Time", date(b.timestamp)) : "") +
        row(
          kind(t) === "Shield" ? "Depositor" : special ? "Gas payer" : "From",
          account(t.from) +
            (t.from.toLowerCase() === RELAYER.toLowerCase()
              ? " · Relayer"
              : ""),
        ) +
        row(special ? "Privacy contract" : "To", account(t.to)) +
        (r?.contractAddress ? row("Created", account(r.contractAddress)) : "") +
        (!special || kind(t) === "Shield"
          ? row(special ? "Public deposit" : "Value", amount(t.value))
          : "") +
        (r
          ? row("Gas used", num(r.gasUsed)) +
            row(
              "Fee",
              amount(
                BigInt(r.gasUsed) *
                  BigInt(r.effectiveGasPrice ?? t.gasPrice ?? 0),
              ),
            )
          : "") +
        row("Nonce", num(t.nonce)),
    ) +
    (special ? privacy(t) : "") +
    '</div><section data-pane="input" hidden><h2>Input data</h2><pre>' +
    esc(t.input) +
    '</pre></section><section data-pane="events" hidden><h2>Event logs</h2><pre>' +
    esc(
      r?.logs?.length ? JSON.stringify(r.logs, null, 2) : "No events recorded",
    ) +
    "</pre></section>"
  );
}
async function content(route, v, offset, head, id) {
  if (!route) return home(head, id);
  if (route === "tx" && hash(v)) return transaction(v, head);
  if (route === "block" && (/^\d{1,20}$/.test(v) || hash(v))) {
    const b = hash(v)
      ? await call("getBlockByHash", v, true)
      : BigInt(v) <= head
        ? await block(BigInt(v))
        : null;
    if (!b) return empty("Block not found");
    const n = BigInt(b.number);
    return (
      title("Block #" + num(n)) +
      '<div class="head">' +
      (n ? link("block/" + (n - 1n), "← Previous") : "<span></span>") +
      (n < head ? link("block/" + (n + 1n), "Next →") : "") +
      "</div>" +
      panel(
        "Block details",
        row("Time", date(b.timestamp)) +
          row("Hash", esc(b.hash) + copy(b.hash)) +
          row(
            "Parent",
            n
              ? link("block/" + b.parentHash, esc(short(b.parentHash)))
              : "Genesis",
          ) +
          row("Gas used", num(b.gasUsed)) +
          row("Gas limit", num(b.gasLimit)) +
          row("Size", num(b.size) + " bytes"),
      ) +
      panel(
        "Transactions (" + b.transactions.length + ")",
        b.transactions.map(txItem).join("") ||
          empty("No transactions in this block"),
      )
    );
  }
  const addr = route === "address" && address(v) ? v : null;
  if (!addr && !["blocks", "transactions"].includes(route))
    return empty("Page not found");
  const cursor = addr ? offset : v,
    end = cursor && /^\d{1,20}$/.test(cursor) ? BigInt(cursor) : head;
  if (end > head) return empty("Block not found");
  const deep = location.hash.endsWith("/extended"),
    size = route === "blocks" ? 12n : deep ? 256n : 16n,
    path = addr ? "address/" + addr : route;
  const [bs, bal, nonce, code] = await Promise.all([
    range(end, Number(size), id),
    ...(addr
      ? [
          call("getBalance", addr, "latest"),
          call("getTransactionCount", addr, "latest"),
          call("getCode", addr, "latest").catch(() => null),
        ]
      : []),
  ]);
  const pager = pagination(path, end, size, head);
  const depth =
    '<div class="tabs">' +
    link(path + "/" + end, "16 blocks", deep ? "" : "on") +
    link(path + "/" + end + "/extended", "256 blocks", deep ? "on" : "") +
    "</div>";
  if (route === "blocks")
    return (
      title("Blocks") +
      "<section>" +
      pager +
      bs.map(blockItem).join("") +
      "</section>"
    );
  const txs = bs
    .flatMap((b) => b.transactions)
    .filter(
      (t) =>
        !addr ||
        [t.from, t.to].some((a) => a?.toLowerCase() === addr.toLowerCase()),
    );
  const options = ["All types", ...new Set(txs.map(kind))]
    .map((k) => "<option>" + k + "</option>")
    .join("");
  return (
    (addr
      ? title(code && code !== "0x" ? "Contract" : "Address") +
        panel(
          "Public account",
          row("Address", addr + copy(addr)) +
            row("Public balance", amount(bal)) +
            row("Nonce", num(nonce)) +
            "<p>Only direct public activity in the selected blocks is shown.</p>",
        )
      : title("Transactions")) +
    "<section>" +
    depth +
    (deep ? pager.replaceAll(/href="([^"]+)"/g, 'href="$1/extended"') : pager) +
    '<div class="head"><h2>Activity (' +
    txs.length +
    ')</h2><select aria-label="Transaction type" id="filter">' +
    options +
    "</select></div>" +
    (txs
      .map((t) => '<div data-kind="' + kind(t) + '">' + txItem(t) + "</div>")
      .join("") || empty("No matching transactions in these blocks")) +
    "</section>"
  );
}
async function render(auto = false) {
  const id = ++revision;
  clearTimeout(refreshTimer);
  const [route, v, offset] = location.hash.replace(/^#\/?/, "").split("/");
  if (!auto) {
    header(
      route === "blocks" || route === "block"
        ? "block"
        : route === "transactions" || route === "tx"
          ? "tx"
          : "home",
    );
    app.innerHTML =
      (!route
        ? '<div class="hero">' +
          wave +
          '<div class="label">Arxon Testnet · 7171</div><h1>Explore Arxon</h1>' +
          search +
          "</div>"
        : link("", icon("arrow") + " Explorer", "back") + search) +
      '<div class="head" style="margin:18px 0 0" id="sync">Connecting…</div><div id="content">' +
      empty("Loading network data…") +
      "</div>";
    scrollTo(0, 0);
  }
  try {
    const [height, chain] = await Promise.all([
      call("blockNumber"),
      call("chainId"),
    ]);
    if (BigInt(chain) !== 7171n) throw Error("Wrong chain");
    const head = BigInt(height);
    const html = await content(route, v, offset, head, id);
    if (id !== revision) return;
    $("#content").innerHTML = html;
    $("#sync").innerHTML =
      '<small><span class="good">Connected</span> &nbsp; · &nbsp; Updated ' +
      new Date().toLocaleTimeString("en-GB") +
      "</small>" +
      (!route
        ? '<button class="tiny" data-refresh>' +
          icon("refresh") +
          " Refresh</button>"
        : "");
  } catch {
    if (id !== revision) return;
    $("#sync").innerHTML =
      '<span class="error">Update failed. ' +
      (auto ? "Showing previous data." : "Check your connection.") +
      "</span><button data-refresh>Retry</button>";
    if (!auto) $("#content").innerHTML = "";
  }
  if (!route && id === revision)
    refreshTimer = setTimeout(() => {
      if (!document.hidden) render(true);
    }, 30000);
}
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && !location.hash.replace(/^#\/?/, "")) render(true);
});
app.onclick = (e) => {
  const tab = e.target.closest("[data-tab]");
  if (tab) {
    document.querySelectorAll("[data-tab]").forEach((b) => {
      b.classList.toggle("on", b === tab);
      b.setAttribute("aria-pressed", String(b === tab));
    });
    document
      .querySelectorAll("[data-pane]")
      .forEach((el) => (el.hidden = el.dataset.pane !== tab.dataset.tab));
  }
  if (e.target.closest("[data-refresh]")) render();
};
app.onchange = (e) => {
  if (e.target.id === "filter")
    document
      .querySelectorAll("[data-kind]")
      .forEach(
        (d) =>
          (d.hidden =
            e.target.selectedIndex > 0 && d.dataset.kind !== e.target.value),
      );
};
app.onsubmit = async (e) => {
  e.preventDefault();
  const x = $("#search input").value.trim(),
    hint = $("#hint");
  hint.textContent = "";
  if (address(x)) location.hash = "#/address/" + x;
  else if (/^\d{1,20}$/.test(x)) location.hash = "#/block/" + x;
  else if (hash(x)) {
    hint.textContent = "Searching…";
    try {
      const t = await call("getTransactionByHash", x);
      if (hint.isConnected) {
        hint.textContent = "";
        location.hash = "#/" + (t ? "tx" : "block") + "/" + x;
      }
    } catch {
      hint.textContent = "Search unavailable. Try again.";
    }
  } else
    hint.textContent = "Enter a block number, a 0x address or a full hash.";
};
window.onhashchange = () => render();
render();
