import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {EventEmitter} from 'node:events';
const src=readFileSync(new URL('./portal.js',import.meta.url),'utf8');
const addr='0x'+'a'.repeat(40);
function boot(choice='wc') {
  const p=Object.assign(new EventEmitter(),{
    isArxon:choice==='direct',
    accounts:[addr],session:{expiry:Date.now()/1000+60,namespaces:{eip155:{accounts:['eip155:7171:'+addr]}}},
    async request({method}) {
      if(method==='eth_chainId') return '0x1c03';
      if(method==='eth_accounts') return this.accounts;
      assert.fail('Unexpected request '+method);
    },
    async disconnect(){this.closed=true}
  });
  const storage={getItem:()=>choice,setItem:(_,value)=>{choice=value}};
  const dialog={open:false,close(){this.open=false}};
  const win={ethereum:choice==='direct'?p:undefined,'@walletconnect/ethereum-provider':{EthereumProvider:{init:async()=>p}}};
  const body=src.slice(src.indexOf('const choiceKey'),src.indexOf('$("#connect").onclick'));
  const api=Function('window','localStorage','dialog','document','p',`
    const chain=7171, rpc='test', valid=a=>/^0x[a-f0-9]{40}$/i.test(a);
    let epoch=0,account='',provider,disconnect;
    function bind(id,callback){if(id==='disconnect')disconnect=callback}
    function show(){dialog.open=true}
    function walletButton(){}
    function render(){}
    ${body}
    return {restoreSession,connect,disconnect:()=>disconnect(),read:()=>account};
  `)(win,storage,dialog,{hidden:false},p);
  return {...api,p,choice:()=>choice};
}
for(const mode of ['wc','direct','']) {
  const app=boot(mode);
  await app.restoreSession();
  assert.equal(app.read(),addr);
  app.p.emit('accountsChanged',[addr]);
  app.p.emit('chainChanged','0x1c03');
  assert.equal(app.read(),addr);
  app.connect(); await app.disconnect();
  assert.equal(app.p.closed,true);
  assert.equal(app.choice(),'off');
  const fresh=boot(app.choice());
  await fresh.restoreSession();
  assert.equal(fresh.read(),'');
}
for(const invalidate of [p=>p.session=null,p=>p.session.expiry=1,p=>p.accounts=['0x'+'b'.repeat(40)],p=>p.request=async()=>1]){
  const app=boot();
  invalidate(app.p);
  await app.restoreSession();
  assert.equal(app.read(),'');
}
const app=boot();
await app.restoreSession();
app.p.emit('accountsChanged',[]);
assert.equal(app.read(),'');
await app.restoreSession();
assert.equal(app.read(),addr);
app.p.emit('chainChanged',1);
assert.equal(app.read(),'');
console.log('PASS desktop and direct restore, same account events, expiry, chain, scope and explicit disconnect');
