import assert from 'node:assert/strict';
import worker from './worker.mjs';
let last;
globalThis.fetch=async r=>{last=r;return new Response('origin')};
for(const [method,path,headers={},page=false] of [
 ['GET','/',{},true],['HEAD','/',{},true],['OPTIONS','/'],['POST','/'],['GET','/relay'],['GET','/relay-b'],['GET','/start/'],['GET','/',{upgrade:'websocket'}],['GET','/',{accept:'application/json'}]
]){
 const r=new Request('https://rpc-test.arxonchain.org'+path,{method,headers:{accept:'text/html',...headers}})
 const res=await worker.fetch(r);
 assert.equal(last,page?'https://app.arxonchain.org/rpc.html':r);
 if(page)assert.match(res.headers.get('content-type'),/text\/html/)
}
console.log('Route checks passed')
