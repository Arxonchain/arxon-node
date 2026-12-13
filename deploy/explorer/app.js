import {
  createPublicClient,
  decodeFunctionData,
  formatEther,
  http,
} from 'https://esm.sh/viem@2.21.54';

const RELAYER = '0xf55260F227cb6A1b5a4CafB4DD365A0531B41fa7';
const SEL = {
  shield: '0x10dd48ec',
  private: '0xcda7b865',
  unshield: '0x6148385b',
};
const ZERO = /^0x0+$/i;

const OUTPUT = {
  type: 'tuple[]',
  components: [
    { type: 'bytes32', name: 'cm' },
    { type: 'bytes32', name: 'cv' },
    { type: 'bytes32', name: 'revealedReceiver' },
    { type: 'bytes32', name: 'revealedAmount' },
    { type: 'bytes', name: 'encryptedNote' },
  ],
};
const INPUT = {
  type: 'tuple[]',
  components: [
    { type: 'bytes32', name: 'nullifier' },
    { type: 'bytes32', name: 'cv' },
    { type: 'bytes32', name: 'revealedSender' },
  ],
};
const PROOFS = {
  type: 'tuple',
  components: [
    { type: 'bytes', name: 'spend' },
    { type: 'bytes', name: 'output' },
    { type: 'bytes', name: 'balance' },
    { type: 'bytes', name: 'receipt' },
    { type: 'bytes', name: 'compliance' },
  ],
};
const PTR = {
  type: 'tuple',
  components: [
    { type: 'bool', name: 'present' },
    { type: 'uint8', name: 'outputIndex' },
    { type: 'bytes32', name: 'id' },
  ],
};

const SUBMIT_ABI = [
  {
    name: 'shield',
    type: 'function',
    inputs: [OUTPUT, { type: 'uint8' }, { type: 'uint256' }, PROOFS],
  },
  {
    name: 'unshield',
    type: 'function',
    inputs: [
      { type: 'address' },
      { type: 'uint256' },
      { type: 'bytes32' },
      INPUT,
      OUTPUT,
      { type: 'uint8' },
      { type: 'uint256' },
      PROOFS,
    ],
  },
  {
    name: 'submitPrivateTransfer',
    type: 'function',
    inputs: [
      { type: 'bytes32' },
      INPUT,
      OUTPUT,
      { type: 'uint8' },
      { type: 'uint256' },
      PTR,
      { ...PTR },
      PROOFS,
    ],
  },
];

function rpcUrl() {
  const host = location.hostname.toLowerCase();
  if (host.startsWith('scan.') || host.startsWith('app.') || host.startsWith('dapp.')) {
    return 'https://rpc-test.arxonchain.xyz';
  }
  if (location.protocol === 'https:' && host.endsWith('arxonchain.xyz')) {
    return location.origin;
  }
  return 'https://rpc-test.arxonchain.xyz';
}

function nav() {
  return `<nav class="nav"><a href="https://scan.arxonchain.xyz/">Scan</a><a href="https://app.arxonchain.xyz/">App</a><a href="https://rpc-test.arxonchain.xyz/start/">Start</a><a href="https://rpc-test.arxonchain.xyz/explorer/">RPC explorer</a></nav>`;
}

const client = createPublicClient({
  transport: http(rpcUrl(), { timeout: 60_000 }),
});

function short(h) {
  if (!h || h.length < 16) return h || '—';
  return `${h.slice(0, 10)}…${h.slice(-6)}`;
}

function kindOfInput(input) {
  const sel = (input || '0x').slice(0, 10).toLowerCase();
  if (sel === SEL.shield) return 'shield';
  if (sel === SEL.private) return 'private';
  if (sel === SEL.unshield) return 'unshield';
  if (!input || input === '0x') return 'transfer';
  return 'other';
}

function kindLabel(kind) {
  if (kind === 'shield') return 'Shield';
  if (kind === 'private') return 'Private';
  if (kind === 'unshield') return 'Unshield';
  if (kind === 'transfer') return 'Transfer';
  return 'Call';
}

function fromBits(bits) {
  return {
    hideSender: (bits & 1) !== 0,
    hideReceiver: (bits & 2) !== 0,
    hideAmount: (bits & 4) !== 0,
  };
}

function isZero(h) {
  return !h || ZERO.test(h);
}

function route() {
  const raw = decodeURIComponent((location.hash || '#/').replace(/^#/, ''));
  const m = raw.match(/^\/tx\/(0x[a-fA-F0-9]{64})$/i);
  if (m) return { name: 'tx', hash: m[1] };
  return { name: 'home' };
}

function go(hash) {
  location.hash = `#/tx/${hash}`;
}

function homeHash(h) {
  const x = h.trim();
  if (!/^0x[a-fA-F0-9]{64}$/.test(x)) throw new Error('Need a 32-byte hash');
  go(x);
}

const app = document.getElementById('app');

function el(html) {
  app.innerHTML = html;
}

function badge(state) {
  if (state === 'hidden') return '<span class="badge hidden">HIDDEN</span>';
  if (state === 'public') return '<span class="badge public">PUBLIC</span>';
  return '';
}

function cardRow(label, value, state) {
  return `<div class="card">
    <div class="top"><span class="label">${label}</span>${badge(state)}</div>
    <div class="value mono">${value}</div>
  </div>`;
}

async function recentTxs(look = 256, cap = 32) {
  const latest = await client.getBlockNumber();
  const out = [];
  const batch = 4n;
  const n = BigInt(look);
  for (let done = 0n; done < n && out.length < cap; done += batch) {
    const nums = [];
    for (let j = 0n; j < batch; j++) {
      const b = latest - done - j;
      if (b < 0n) break;
      nums.push(b);
    }
    const blks = await Promise.all(
      nums.map(async (b) => {
        try {
          return await client.getBlock({ blockNumber: b, includeTransactions: true });
        } catch {
          return null;
        }
      })
    );
    for (const block of blks) {
      if (!block) continue;
      for (const tx of block.transactions) {
        if (out.length >= cap) break;
        if (typeof tx === 'string') {
          const full = await client.getTransaction({ hash: tx });
          out.push({
            hash: full.hash,
            block: block.number.toString(),
            from: full.from,
            kind: kindOfInput(full.input),
          });
          continue;
        }
        if (!tx.hash) continue;
        out.push({
          hash: tx.hash,
          block: block.number.toString(),
          from: tx.from,
          kind: kindOfInput(tx.input),
        });
      }
    }
  }
  return { head: latest.toString(), rows: out };
}

function gasRow(from) {
  const relayed = from.toLowerCase() === RELAYER.toLowerCase();
  return {
    label: 'Gas',
    value: relayed ? `${from} · relayer` : from,
    state: 'public',
  };
}

function flagRows(flags, opts) {
  return [
    {
      label: 'Amount',
      value: opts.amountHidden ? '0' : opts.amountCalldata ?? 'set',
      state: opts.amountHidden ? 'hidden' : 'public',
    },
    {
      label: 'Receiver',
      value: opts.receiverHidden ? '0' : 'set',
      state: opts.receiverHidden ? 'hidden' : 'public',
    },
    ...(opts.omitSender
      ? []
      : [
          {
            label: 'Sender',
            value: opts.senderHidden ? '0' : 'set',
            state: opts.senderHidden ? 'hidden' : 'public',
          },
        ]),
  ];
}

async function inspectTx(hash) {
  const tx = await client.getTransaction({ hash });
  let status = 'pending';
  let blockNumber = tx.blockNumber != null ? tx.blockNumber.toString() : null;
  try {
    const receipt = await client.getTransactionReceipt({ hash });
    status = receipt.status === 'success' ? 'success' : 'reverted';
    blockNumber = receipt.blockNumber.toString();
  } catch {
    /* mempool */
  }
  const statusRow = {
    label: 'Status',
    value: status === 'success' ? 'Included' : status === 'reverted' ? 'Reverted (not applied)' : 'Pending',
    state: status === 'reverted' ? 'public' : 'info',
  };
  const base = { hash, status, blockNumber, kind: 'other', rows: [] };

  if (tx.to && tx.input && tx.input !== '0x') {
    try {
      const decoded = decodeFunctionData({ abi: SUBMIT_ABI, data: tx.input });
      if (decoded.functionName === 'shield') {
        const [outputs, maskBits] = decoded.args;
        const flags = fromBits(Number(maskBits));
        const out = outputs[0];
        return {
          ...base,
          kind: 'shield',
          rows: [
            statusRow,
            { label: 'To', value: tx.to, state: 'info' },
            { label: 'Depositor', value: tx.from, state: 'public' },
            ...flagRows(flags, {
              amountHidden: out ? isZero(out.revealedAmount) : false,
              receiverHidden: out ? isZero(out.revealedReceiver) : false,
              amountCalldata: `${formatEther(tx.value)} tARX`,
              omitSender: true,
            }),
            { label: 'cm', value: out?.cm ?? '—', state: 'info' },
          ],
        };
      }
      if (decoded.functionName === 'submitPrivateTransfer') {
        const [anchor, inputs, outputs, maskBits] = decoded.args;
        const flags = fromBits(Number(maskBits));
        const out = outputs[0];
        const inp = inputs[0];
        return {
          ...base,
          kind: 'private',
          rows: [
            statusRow,
            { label: 'To', value: tx.to, state: 'info' },
            gasRow(tx.from),
            { label: 'Anchor', value: anchor, state: 'info' },
            ...flagRows(flags, {
              amountHidden: out ? isZero(out.revealedAmount) : false,
              receiverHidden: out ? isZero(out.revealedReceiver) : false,
              senderHidden: inp ? isZero(inp.revealedSender) : false,
            }),
            { label: 'nf', value: inp?.nullifier ?? '—', state: 'info' },
            { label: 'cm', value: out?.cm ?? '—', state: 'info' },
          ],
        };
      }
      if (decoded.functionName === 'unshield') {
        const [recipient, amount, anchor, inputs, outputs, maskBits] = decoded.args;
        const flags = fromBits(Number(maskBits));
        const out = outputs[0];
        const inp = inputs[0];
        return {
          ...base,
          kind: 'unshield',
          rows: [
            statusRow,
            { label: 'Payout', value: recipient, state: 'public' },
            { label: 'Exit', value: `${formatEther(amount)} tARX`, state: 'public' },
            gasRow(tx.from),
            { label: 'Anchor', value: anchor, state: 'info' },
            ...flagRows(flags, {
              amountHidden: out ? isZero(out.revealedAmount) : !out,
              receiverHidden: out ? isZero(out.revealedReceiver) : !out,
              senderHidden: inp ? isZero(inp.revealedSender) : false,
            }),
            { label: 'nf', value: inp?.nullifier ?? '—', state: 'info' },
          ],
        };
      }
    } catch {
      /* not 0x801 */
    }
  }

  return {
    ...base,
    kind: !tx.input || tx.input === '0x' ? 'transfer' : 'other',
    rows: [
      statusRow,
      { label: 'To', value: tx.to ?? 'contract create', state: 'public' },
      { label: 'From', value: tx.from, state: 'public' },
      { label: 'Amount', value: `${formatEther(tx.value)} tARX`, state: 'public' },
    ],
  };
}

function renderHome(state) {
  const rows = (state.rows || [])
    .map(
      (tx) => `<a class="card" href="#/tx/${tx.hash}">
        <div class="top"><span class="kind">${kindLabel(tx.kind)}</span><span class="block mono">#${tx.block}</span></div>
        <div class="hash mono">${short(tx.hash)}</div>
        <div class="addr mono">${short(tx.from)}</div>
      </a>`
    )
    .join('');
  el(`
    ${nav()}
    <div class="meta">7171 · ${rpcUrl().replace('https://', '')}</div>
    <div class="head mono">${state.head ? '#' + state.head : '—'}</div>
    <h1>Explorer</h1>
    <p class="muted">Hash lookup. Chain 7171 · tARX. Recent is 256 blocks.</p>
    <form class="row-form" id="lookup">
      <input name="hash" placeholder="Hash" autocomplete="off" spellcheck="false" />
      <button type="submit">Lookup</button>
    </form>
    ${state.err ? `<p class="err">${state.err}</p>` : ''}
    <p class="muted">Recent</p>
    ${state.busy ? '<p class="muted">Scanning…</p>' : ''}
    <div class="list">${rows || (!state.busy ? '<p class="muted">No txs in the last 256 blocks.</p>' : '')}</div>
  `);
  document.getElementById('lookup').onsubmit = (e) => {
    e.preventDefault();
    try {
      homeHash(e.target.hash.value);
    } catch (err) {
      renderHome({ ...state, err: err.message });
    }
  };
}

function renderTx(state) {
  const data = state.data;
  const rows = (data?.rows || [])
    .map((row) => cardRow(row.label, row.value, row.state))
    .join('');
  el(`
    ${nav()}
    <a class="back" href="#/">Close</a>
    <h1>Tx</h1>
    <div class="card">
      <div class="hash mono">${state.hash}</div>
    </div>
    ${state.err ? `<p class="err">${state.err}</p>` : ''}
    ${!data && !state.err ? '<p class="muted">Loading from RPC…</p>' : ''}
    ${
      data
        ? `<div class="card">
            <div class="kicker">${
              data.status === 'success'
                ? 'Included'
                : data.status === 'reverted'
                  ? 'Reverted — not applied'
                  : 'Pending'
            }</div>
            <div class="muted">${kindLabel(data.kind)}</div>
            ${data.blockNumber ? `<div class="muted">#${data.blockNumber}</div>` : ''}
          </div>${rows}`
        : ''
    }
  `);
}

async function paint() {
  const r = route();
  if (r.name === 'tx') {
    renderTx({ hash: r.hash, data: null, err: null });
    try {
      const data = await inspectTx(r.hash);
      if (route().hash !== r.hash) return;
      renderTx({ hash: r.hash, data, err: null });
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Could not load tx';
      const err = /could not be found/i.test(msg) ? 'Not in this node history' : msg;
      renderTx({ hash: r.hash, data: null, err });
    }
    return;
  }
  renderHome({ head: null, rows: [], busy: true, err: null });
  try {
    const next = await recentTxs();
    if (route().name !== 'home') return;
    renderHome({ ...next, busy: false, err: null });
  } catch (e) {
    renderHome({
      head: null,
      rows: [],
      busy: false,
      err: e instanceof Error ? e.message : 'RPC failed',
    });
  }
}

window.addEventListener('hashchange', () => void paint());
void paint();
