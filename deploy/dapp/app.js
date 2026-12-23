import { EthereumProvider } from 'https://cdn.jsdelivr.net/npm/@walletconnect/ethereum-provider@2.21.4/+esm';
import { createPublicClient, formatEther, http, parseEther } from 'https://esm.sh/viem@2.21.54';

const siteOrg = location.hostname === 'app.arxonchain.org';
const domain = siteOrg ? 'arxonchain.org' : 'arxonchain.xyz';
const RPC = 'https://rpc-test.' + domain;
if (siteOrg) {
  document.querySelector('nav a[href="https://scan.arxonchain.xyz/"]').href = 'https://scan.arxonchain.org/';
  document.querySelector('nav a[href="https://app.arxonchain.xyz/"]').href = 'https://app.arxonchain.org/';
  document.querySelector('nav a[href="https://rpc-test.arxonchain.xyz/start/"]').href = 'https://faucet.arxonchain.org/';
}
const CHAIN = 7171;
const KEY = 'arxon-dapp-wc-id';
const root = document.getElementById('app');
const client = createPublicClient({ transport: http(RPC, { timeout: 60_000 }) });

let provider = null;

function esc(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function paint(html) {
  root.innerHTML = html;
}

function projectId() {
  return (localStorage.getItem(KEY) || (siteOrg ? 'ad97f37c7b1d18d86464a0f3d65c5db2' : '')).trim();
}

async function saveId() {
  const id = document.getElementById('pid').value.trim();
  localStorage.setItem(KEY, id);
  await screen();
}

async function makeProvider() {
  const id = projectId();
  if (!id) throw new Error('Save the same WalletConnect Project ID as the wallet (cloud.reown.com).');
  if (provider) {
    try {
      await provider.disconnect();
    } catch {
      /* */
    }
  }
  provider = await EthereumProvider.init({
    projectId: id,
    chains: [CHAIN],
    optionalChains: [CHAIN],
    showQrModal: false,
    rpcMap: { [CHAIN]: RPC },
    metadata: {
      name: 'Arxon App',
      description: 'Arxon testnet dapp · chain 7171',
      url: 'https://app.' + domain,
      icons: [],
    },
  });
  return provider;
}

async function connect() {
  paint('<p class="muted">Opening WalletConnect…</p>');
  try {
    const p = await makeProvider();
    p.on('display_uri', (uri) => {
      paint(`
        <div class="card">
          <div class="kicker">Approve in Arxon Wallet</div>
          ${siteOrg && /^wc:[a-f0-9]{64}@2[?]/i.test(uri) ? `<a id="arxonPair" style="display:block;text-align:center;padding:14px;background:#accafe;color:#080d16;border-radius:16px" href="${esc(uri)}">Connect on this phone</a>` : ''}
          <p class="muted">Or copy the link into Wallet Connect. Review the request before approving.</p>
          <div class="uri mono" id="uri">${esc(uri)}</div>
          <button type="button" id="copy">Copy URI</button>
        </div>
      `);
      document.getElementById('copy').onclick = async () => {
        await navigator.clipboard.writeText(uri);
        document.getElementById('copy').textContent = 'Copied';
      };
    });
    await p.connect();
    await screen();
  } catch (e) {
    paint(`<p class="err">${esc(e instanceof Error ? e.message : String(e))}</p><button type="button" id="back">Back</button>`);
    document.getElementById('back').onclick = () => void screen();
  }
}

async function disconnect() {
  try {
    if (provider) await provider.disconnect();
  } catch {
    /* */
  }
  provider = null;
  await screen();
}

async function connectedAddress() {
  if (!provider) return '';
  const accounts = provider.accounts || [];
  return accounts[0] || '';
}

async function signGm(address) {
  const msg = 'gm arxon';
  const sig = await provider.request({
    method: 'personal_sign',
    params: [msg, address],
  });
  return sig;
}

async function sendSelf(address) {
  const value = `0x${parseEther('0.001').toString(16)}`;
  return provider.request({
    method: 'eth_sendTransaction',
    params: [
      {
        from: address,
        to: address,
        value,
        chainId: '0x1c03',
      },
    ],
  });
}

async function screen() {
  const id = projectId();
  let address = '';
  try {
    address = await connectedAddress();
  } catch {
    address = '';
  }
  let bal = '';
  if (address) {
    try {
      bal = formatEther(await client.getBalance({ address }));
    } catch {
      bal = '?';
    }
  }

  paint(`
    <details class="card">
      <summary>Advanced connection settings</summary>
      <p class="muted">Same Reown Cloud id as Settings in the Arxon wallet.</p>
      <input id="pid" class="mono" spellcheck="false" placeholder="xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" value="${esc(id)}" />
      <button type="button" id="save">Save id</button>
    </details>
    ${
      address
        ? `<div class="card">
            <div class="kicker">Connected</div>
            <div class="hash mono">${esc(address)}</div>
            <p class="muted">${esc(bal)} tARX</p>
            <button type="button" id="sign">Sign gm arxon</button>
            <button type="button" id="send">Send 0.001 tARX to self</button>
            <button type="button" class="ghost" id="disc">Disconnect</button>
            <p class="ok" id="out"></p>
          </div>`
        : `<div class="card">
            <div class="kicker">Connect</div>
            <p class="muted">Connect in a regular Arxon browser tab. Review permissions in your wallet.</p>
            <button type="button" id="go" ${id ? '' : 'disabled'}>Connect Arxon wallet</button>
          </div>`
    }
    <p class="err" id="err"></p>
  `);

  document.getElementById('save').onclick = () => void saveId();
  const go = document.getElementById('go');
  if (go) go.onclick = () => void connect();
  const disc = document.getElementById('disc');
  if (disc) disc.onclick = () => void disconnect();
  const sign = document.getElementById('sign');
  const send = document.getElementById('send');
  const out = document.getElementById('out');
  const err = document.getElementById('err');
  if (sign) {
    sign.onclick = async () => {
      err.textContent = '';
      out.textContent = '';
      try {
        const sig = await signGm(address);
        out.textContent = `signed ${sig.slice(0, 20)}…`;
      } catch (e) {
        err.textContent = e instanceof Error ? e.message : String(e);
      }
    };
  }
  if (send) {
    send.onclick = async () => {
      err.textContent = '';
      out.textContent = '';
      try {
        const hash = await sendSelf(address);
        out.innerHTML = `sent <a href="https://scan.${domain}/#/tx/${hash}">${hash.slice(0, 18)}…</a>`;
      } catch (e) {
        err.textContent = e instanceof Error ? e.message : String(e);
      }
    };
  }
}

void screen();

