const RPC = 'https://rpc-test.arxonchain.xyz';
const CHAIN = 7171;
const CHAIN_HEX = '0x1c03';

function $(id) {
  return document.getElementById(id);
}

$('copy').onclick = async () => {
  await navigator.clipboard.writeText(RPC);
  $('copy').textContent = 'Copied';
};

$('add').onclick = async () => {
  $('err').textContent = '';
  const eth = window.ethereum;
  if (!eth || !eth.request) {
    $('err').textContent = 'No injected wallet. Copy RPC and add chain 7171 manually, or use the Arxon app.';
    return;
  }
  try {
    await eth.request({
      method: 'wallet_addEthereumChain',
      params: [
        {
          chainId: CHAIN_HEX,
          chainName: 'Arxon Testnet',
          nativeCurrency: { name: 'tARX', symbol: 'tARX', decimals: 18 },
          rpcUrls: [RPC],
          blockExplorerUrls: ['https://scan.arxonchain.xyz'],
        },
      ],
    });
  } catch (e) {
    $('err').textContent = e && e.message ? e.message : String(e);
  }
};

$('drip').onclick = async () => {
  $('err').textContent = '';
  $('out').textContent = '';
  const address = $('addr').value.trim();
  try {
    const res = await fetch(`${location.origin}/faucet`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address }),
    });
    const json = await res.json();
    if (!res.ok || json.error) {
      throw new Error(json.error || `HTTP ${res.status}`);
    }
    const hash = json.hash;
    $('out').innerHTML = `sent <a href="https://scan.arxonchain.xyz/#/tx/${hash}">${hash.slice(0, 18)}…</a>`;
  } catch (e) {
    $('err').textContent = e instanceof Error ? e.message : String(e);
  }
};
