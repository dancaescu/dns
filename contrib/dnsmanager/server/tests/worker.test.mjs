import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
async function worker(query,signZone,getPool){
 const context=vm.createContext({console,setTimeout,clearTimeout,setInterval,clearInterval,AbortController});
 const module=(exports)=>new vm.SyntheticModule(Object.keys(exports),function(){for(const [k,v] of Object.entries(exports))this.setExport(k,v);},{context});
 const db=module({query,getPool});const signer=module({signZone});const coordinator=module({Coordinator:class{}});
 const mod=new vm.SourceTextModule(readFileSync(new URL('../dist/dnssec/runner.js',import.meta.url),'utf8'),{context});
 await mod.link(s=>s==='../db.js'?db:s==='./signer.js'?signer:coordinator);await mod.evaluate();return mod.namespace.runWorker;
}
test('losing lease cancels the signer and prevents publication',async()=>{
 const stopping=new AbortController();let published=0,cancelled=0,released=0,ended=0;
 const run=await worker(async sql=>sql==='SELECT 1'?[[{}]]:[[{id:1,zone_id:1}]],async (_id,signal)=>new Promise((resolve,reject)=>signal.addEventListener('abort',()=>{cancelled++;reject(Error('stopped'));},{once:true})),async()=>({end:async()=>ended++}));
 const coordinator={options:{ttl:.03},acquire:async()=>({id:'1'}),hasResult:async()=>false,renew:async()=>{stopping.abort();throw Error('lost');},publish:async()=>{published++;return true;},release:async()=>released++};
 await run(coordinator,stopping.signal);assert.equal(cancelled,1);assert.equal(published,0);assert.equal(released,1);assert.equal(ended,1);
});
test('worker serializes jobs and releases ownership on shutdown',async()=>{
 const stopping=new AbortController();let active=0,maximum=0,finished=0,released=0;
 const run=await worker(async sql=>sql==='SELECT 1'?[[{}]]:[[{id:1,zone_id:1},{id:2,zone_id:2}]],async()=>{active++;maximum=Math.max(maximum,active);await new Promise(r=>setTimeout(r,10));active--;return {};},async()=>({end:async()=>{}}));
 const coordinator={options:{ttl:30},acquire:async()=>({id:'1'}),hasResult:async()=>false,renew:async()=>{},publish:async()=>{if(++finished===2)stopping.abort();return true;},release:async()=>released++};
 await run(coordinator,stopping.signal);assert.equal(maximum,1);assert.equal(finished,2);assert.equal(released,1);
});

test('automatic refresh uses the fenced journal without writing a SQL queue item',async()=>{
 const stopping=new AbortController();let identity;
 const run=await worker(async sql=>{assert.match(sql,/^SELECT/);return [sql.includes('SELECT c.zone_id')?[{zone_id:7}]:[]];},async()=>({}),async()=>({end:async()=>{}}));
 const coordinator={options:{ttl:30},acquire:async()=>({id:'1'}),hasResult:async()=>false,renew:async()=>{},publish:async(_lease,r)=>{identity=r.jobId;stopping.abort();return true;},release:async()=>{}};
 await run(coordinator,stopping.signal);assert.match(identity,/^auto:7:[0-9]+$/);
});
