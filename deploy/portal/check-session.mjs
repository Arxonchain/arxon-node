import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {EventEmitter} from 'node:events';
const src=readFileSync(new URL('portal.js',import.meta.url),'utf8');
assert.doesNotMatch(src.slice(0,src.indexOf("const item =")),/restoreSession|resumePortal|\.click\(\)|localStorage/);
const a='0x'+'a'.repeat(40), b='0x'+'b'.repeat(40);
function boot(direct=false,expired=false) {
  const calls=[], ui={}, events=new EventEmitter();
  const session=addr=>({expiry:Date.now()/1000+60,namespaces:{eip155:{accounts:['eip155:7171:'+addr]}}});
  const p=Object.assign(new EventEmitter(),{
    accounts:[a],session:direct?null:session(a),isArxon:direct,
    async request({method}) {
      calls.push(method);
      if(method==='eth_chainId') return '0x1c03';
      if(method==='eth_requestAccounts') this.accounts=[b];
      if(method==='eth_accounts'||method==='eth_requestAccounts')return this.accounts;
      assert.fail(method);
    },
    async disconnect(){calls.push('drop');this.session=null;this.accounts=[]},
    async connect(){calls.push('pair');this.session=session(b);this.accounts=[b];if(expired)this.session.expiry=1}
  });
  const dialog={open:false,close(){this.open=false}};
  const win={addEventListener:events.on.bind(events),ethereum:direct?p:undefined,'@walletconnect/ethereum-provider':{EthereumProvider:{init:async()=>{calls.push('init');return p}}}};
  const body=src.slice(src.indexOf('let kitTask'),src.indexOf('$("#connect").onclick'))+
    src.slice(src.indexOf('window.addEventListener("pagehide"'),src.lastIndexOf('setInterval(() => {'));
  const api=Function('window','dialog',`
    const chain=7171, rpc='test', valid=a=>/^0x[a-f0-9]{40}$/i.test(a);
    let epoch=0,account='',provider;
    const $=()=>({}), setTimeout=()=>{},setInterval=()=>{};
    function bind(id,callback){ui[id]=callback}
    const ui={};
    function show(){dialog.open=true}
    function walletButton(){}
    function render(){}
    ${body}
    return {connect,ui,read:()=>account};
  `)(win,dialog);
  return {...api,p,calls,events};
}
for(const direct of [false,true]){
  const app=boot(direct);
  app.connect();
  assert.deepEqual(app.calls,[]);
  await app.ui[direct?'browser':'wc']();
  assert.equal(app.read(),b);
  assert.deepEqual(app.calls.slice(0,direct?2:3),direct?['drop','eth_requestAccounts']:['init','drop','pair']);
  app.events.emit('arxon-account-changed');
  assert.equal(app.read(),'');
  app.connect();
  await app.ui[direct?'browser':'wc']();
  app.p.emit('accountsChanged',[a]);
  assert.equal(app.read(),'');
  app.connect();
  await app.ui[direct?'browser':'wc']();
  app.connect();await app.ui.disconnect();
  assert.equal(app.read(),'');
  assert.equal(app.calls.at(-1),'drop');
}
const expired=boot(false,true);
expired.connect();
await assert.rejects(expired.ui.wc());
assert.equal(expired.read(),'');
const blocked=boot();
blocked.p.disconnect=async()=>{};
blocked.connect();
await assert.rejects(blocked.ui.wc());
assert.equal(blocked.read(),'');
console.log('PASS manual connection only, replace Account 01, switch, disconnect, expiry and failed session removal');
