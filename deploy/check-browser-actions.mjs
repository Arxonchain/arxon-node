import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import vm from 'node:vm';
const read = key => readFileSync(new URL('./'+key+'/app.js',import.meta.url),'utf8');
for(const [name,id] of [['start','claim'],['explorer','search']]) {
  const src=read(name);
  let listener,submits=0;
  vm.runInNewContext(src.slice(src.lastIndexOf('document.addEventListener("keydown"')),{
    document:{addEventListener:(k,fn)=>listener=fn}
  });
  const event={key:'Enter',preventDefault(){},target:{matches:s=>s==='#'+id+' input',form:{requestSubmit(){submits++}}}};
  listener(event);
  listener({...event,repeat:true});
  listener({...event,isComposing:true});
  assert.equal(submits,1);
}
const app={addEventListener(){}},location={hash:''},input={value:'',blur(){}},hint={isConnected:true};
let renders=0;
const src=read('explorer');
vm.runInNewContext(src.slice(src.indexOf('function showResult('),src.indexOf('window.onhashchange')),{
  app,location,window:{scrollTo(){}},render(){renders++},$:q=>q==='#hint'?hint:input,
  address:x=>/^0x[a-f0-9]{40}$/.test(x),hash:x=>/^0x[a-f0-9]{64}$/.test(x),call:async()=>({})
});
const submit=async value=>{input.value=value; await app.onsubmit({target:{id:'search'},preventDefault(){}})};
await submit(''); assert.match(hint.textContent,/Enter/);
await submit('7171'); assert.equal(location.hash,'#/block/7171');
await submit('7171'); assert.equal(renders,1);
await submit('0x'+'1'.repeat(40)); assert.match(location.hash,/^#\/address/);
await submit('0x'+'a'.repeat(64)); assert.match(location.hash,/^#\/tx/);
const claim={},send={};let reviews=0;
const faucet=read('start');
vm.runInNewContext(faucet.slice(faucet.indexOf('let busy = false;'),faucet.indexOf('// Some Android keyboards')),{
  input,$:s=>s==='#claim'?claim:send,address:x=>/^0x[a-f0-9]{40}$/.test(x),
  EVM:{isAddress:()=>true},msg(){},row(){return ''},modal(){reviews++}
});
for(const value of ['','0x'+'0'.repeat(40),'0x'+'a'.repeat(40)]) {
  input.value=value;
  claim.onsubmit({preventDefault(){}});
}
assert.equal(reviews,1);
assert.equal(typeof send.onclick,'function');
console.log('PASS Enter, repeat and composition guards, Explorer lookup and repeat navigation, Faucet review without sending');

for(const target of ['explorer','start']) {
  const scan=target==='explorer';
  const code=scan?src.slice(src.indexOf('app.onclick = (e) => {'),src.indexOf('  const tab = e.target.closest("[data-tab]")',src.indexOf('app.onclick = (e) => {')))+'};':
    faucet.slice(faucet.indexOf('$("#paste").onclick'),faucet.indexOf('};',faucet.indexOf('$("#paste").onclick'))+2);
  for(const text of ['0x'+'b'.repeat(40),'7171','0x'+'a'.repeat(64),'','invalid',null]) {
    const field={isConnected:true,value:'original',focus(){},dispatchEvent(){},oninput(){}};
    const button={}, hint={}, app={};
    vm.runInNewContext(code,{
      app, Event,input:field,msg(){},$:q=>q==='#hint'?hint:q==='#paste'?button:field,
      address:x=>/^0x[a-f0-9]{40}$/.test(x),hash:x=>/^0x[a-f0-9]{64}$/.test(x),
      navigator:{clipboard:{readText:async()=>{if(text===null)throw Error('denied');return text}}}
    });
    if(scan) app.onclick({target:{closest:()=>true}});
    else await button.onclick();
    await new Promise(resolve=>setImmediate(resolve));
    const valid=text && (text.length===42 || (scan && (text==='7171'||text.length===66)));
    assert.equal(field.value,valid?text:'original');
  }
}
console.log('PASS Explorer and Faucet paste, invalid clipboard and denied access');
