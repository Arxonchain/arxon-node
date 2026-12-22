header("drop");
const key = "arxon.requests.7171";
let historyRows = [];
try {
  historyRows = JSON.parse(localStorage.getItem(key) || "[]").filter(
    (x) => hash(x.hash) && address(x.address) && Number.isFinite(x.time),
  );
} catch {}
app.innerHTML = `<div class="split"><div class="stack"><section class="claim"><div class="hero faucetHero"><div><div class="label">Testnet faucet</div><h1>Get 1 tARX</h1><p>One claim per address per day</p></div><img class="coin" src="./arxonlogo.webp" alt="" decoding="async" hidden></div>
<form id="claim" novalidate><div class="head"><label for="addr">Wallet address</label><button type="button" id="connect" class="tiny">${icon("wallet")} Use wallet</button></div>
<div class="bar"><input id="addr" enterkeyhint="go" autocapitalize="off" placeholder="Enter a 0x address" autocomplete="off" spellcheck="false" required><button type="button" id="paste">Paste</button></div>
<p id="msg" role="status"></p><small>Test tokens have no monetary value.</small>
<button type="submit" id="review" class="primary full">Review request ${icon("arrow")}</button></form><div id="result" role="status"></div></section>
<section><div class="head"><h2>Request history</h2><button id="clear" class="tiny">Clear</button></div><small>Saved in this browser only</small><div id="history"></div></section></div>
<div class="stack"><section><div class="head"><h2 class="line">${icon("network")} Network details</h2></div>${network()}</section>
<section><div class="head"><h2>Common questions</h2></div>
<details><summary>Which address should I use?</summary><p>Open Receive in your wallet. Copy your public Arxon Testnet address beginning with 0x. Never enter a recovery phrase.</p></details>
<details><summary>Where are my tokens?</summary><p>Select Arxon Testnet in your wallet. Open your request in History to check its status in Explorer.</p></details>
<details><summary>What can I test?</summary><p>Pay gas, send tokens or try a shielded transfer.</p><a href="${dapp}">Open Arxon app</a></details></section></div></div>`;
const coin = document.querySelector(".faucetHero .coin");
const showCoin = () => { coin.hidden = !coin.naturalWidth; };
coin.addEventListener("load", showCoin);
if (coin.complete) showCoin();

const input = $("#addr"),
  msg = (t) => {
    $("#msg").textContent = t;
    $("#msg").className = "error";
  };
function historyList() {
  $("#clear").hidden = !historyRows.length;
  $("#history").innerHTML =
    historyRows
      .map(
        (x) =>
          `<a class="item" href="${scan}#/tx/${x.hash}"><span class="tile">${icon("drop")}</span><div>${short(x.address)}<small>${date(x.time)}</small></div><div>1 tARX<small>View transaction</small></div></a>`,
      )
      .join("") || "<p>No requests yet</p>";
}
historyList();
$("#clear").onclick = () => {
  modal(
    "Clear history?",
    '<p>This removes records from this browser only.</p><button class="full" id="yes">Clear history</button>',
  );
  $("#yes").onclick = () => {
    historyRows = [];
    try {
      localStorage.removeItem(key);
    } catch {}
    historyList();
    dialog.close();
  };
};
input.oninput = () => {
  msg("");
  $("#result").innerHTML = "";
};
$("#paste").onclick = async () => {
  try {
    const text = (await navigator.clipboard.readText()).trim();
    if (!address(text)) {
      input.focus();
      return msg("Copy a public 0x wallet address first.");
    }
    input.value = text;
    input.oninput();
  } catch {
    msg("Press and hold the address field, then choose Paste.");
    input.focus();
  }
};
if (!window.ethereum?.request) $("#connect").textContent = "How to receive";
$("#connect").onclick = async () => {
  if (!window.ethereum?.request) {
    input.focus();
    return msg("Copy your public address from Wallet → Testnet → Receive, then paste it here.");
  }
  try {
    const [a] = await ethereum.request({ method: "eth_requestAccounts" });
    if (!address(a)) throw Error();
    input.value = a;
    input.oninput();
  } catch {
    msg("Wallet connection cancelled. Paste your address instead.");
  }
};
let busy = false;
$("#claim").onsubmit = (e) => {
  e.preventDefault();
  if (busy) return;
  input.blur();
  const a = input.value.trim();
  if (!address(a) || !EVM.isAddress(a) || /^0x0+$/.test(a))
    return msg("Enter a valid 0x wallet address with 40 hex characters.");
  msg("");
  modal(
    "Review request",
    row("Network", "Arxon Testnet") +
      row("Amount", "1 tARX") +
      "<p>Send to</p><code>" +
      a +
      '</code><p>Check the full address before you continue.</p><button id="send" class="primary full">Request 1 tARX</button>',
  );
  $("#send").onclick = async () => {
    if (busy) return;
    busy = true;
    dialog.close();
    $("#review").disabled = true;
    $("#review").textContent = "Requesting tokens…";
    $("#result").innerHTML = "";
    try {
      const r = await fetch("/faucet", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ address: a }),
        signal: AbortSignal.timeout(30000),
      });
      const j = await r.json().catch(() => ({}));
      const cooldown = /already dripped, wait (\d+) hours/i.exec(j.error || "");
      if (cooldown)
        return msg(
          "Claim limit reached. Try again in about " +
            cooldown[1] +
            (cooldown[1] === "1" ? " hour." : " hours."),
        );
      if (/too many faucet requests/i.test(j.error))
        return msg(
          "This network has reached its hourly limit. Try again later.",
        );
      if (/faucet busy/i.test(j.error))
        return msg("The faucet is busy. Try again later.");
      if (
        r.status === 429 ||
        /limit|daily|24 hours|already|cooldown/i.test(String(j.error))
      ) {
        const wait = r.headers.get("Retry-After");
        return msg(
          "Claim limit reached. " +
            (wait && /^\d+$/.test(wait)
              ? "Try again after " + date(Date.now() / 1000 + Number(wait))
              : "Please try again later."),
        );
      }
      if (!r.ok || j.error || !hash(j.hash)) throw Error();
      historyRows.unshift({
        address: a,
        hash: j.hash,
        time: Date.now() / 1000,
      });
      historyRows = historyRows.slice(0, 25);
      try {
        localStorage.setItem(key, JSON.stringify(historyRows));
      } catch {}
      historyList();
      const result =
        '<p class="good">Request submitted</p><code class="break">' +
        j.hash +
        "</code>" +
        copy(j.hash) +
        '<a class="btn full" href="' +
        scan +
        "#/tx/" +
        j.hash +
        '">View in explorer</a>';
      $("#result").innerHTML = result;
      modal("Track your tokens", result);
    } catch {
      msg(
        "Request could not be confirmed. Check your wallet activity before trying again.",
      );
    } finally {
      busy = false;
      $("#review").disabled = false;
      $("#review").innerHTML = "Review request " + icon("arrow");
    }
  };
};

// Some Android keyboards deliver Enter without a native form submission.
document.addEventListener("keydown", event => {
  if (event.key !== "Enter" || event.isComposing || event.keyCode === 229 ||
      event.defaultPrevented || !event.target.matches?.("#claim input")) return;
  event.preventDefault();
  if (event.repeat) return;
  const form = event.target.form;
  if (form.requestSubmit) form.requestSubmit();
  else form.querySelector('button[type="submit"]').click();
});
