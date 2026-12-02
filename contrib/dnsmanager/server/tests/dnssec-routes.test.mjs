import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFileSync} from 'node:fs';
import {Router} from 'express';
import {z} from 'zod';

async function fixture({allowed=true,query=async()=>[[]]}={}) {
 let queries=0,helpers=0;
 const context=vm.createContext({Buffer,console:{error(){},log(){}}});
 const module=exports=>new vm.SyntheticModule(Object.keys(exports),function(){for(const[k,v]of Object.entries(exports))this.setExport(k,v);},{context});
 const imports={express:module({Router}),zod:module({z}),
  '../middleware.js':module({authenticate(){}}),
  '../db.js':module({query:async(...args)=>{queries++;return query(...args);},execute:async()=>({})}),
  '../auth.js':module({logAction:async()=>{}}),
  '../dnssec-keygen.js':module({generateAndImportKey:async()=>({}),isDnssecKeygenAvailable:async()=>true}),
  '../zoneAccess.js':module({buildInClause:()=>null,getZoneAccess:async()=>({allowAll:false,soaAll:false,soaIds:[],accountIds:[]}),canAccessSoaZone:async()=>{if(allowed instanceof Error)throw allowed;return allowed;}}),
  '../dnssec/helper.js':module({runHelper:async()=>{helpers++;return {digest:'synthetic'};}})};
 const m=new vm.SourceTextModule(readFileSync(new URL('../dist/routes/dnssec.js',import.meta.url),'utf8'),{context});
 await m.link(s=>imports[s]);await m.evaluate();
 return {counts:()=>({queries,helpers}),async call(path,method='get',params={},body={}){
  const handler=m.namespace.default.stack.find(l=>l.route?.path===path && l.route.methods[method]).route.stack[0].handle;
  const response={statusCode:200,status(n){this.statusCode=n;return this;},json(body){this.body=body;return this;}};
  await handler({user:{id:7,role:'user'},params,query:{},body,socket:{},headers:{}},response);return response;
 }};
}
test('zone-scoped reads and mutations deny users without access',async()=>{
 const f=await fixture({allowed:false});
 for(const [path,method]of [['/keys/:zoneId','get'],['/ds-records/:zoneId','get'],['/logs/:zoneId','get'],['/zones/:zoneId/enable','post'],['/zones/:zoneId/disable','post'],['/zones/:zoneId/sign','post'],['/keys/:zoneId/generate','post']])assert.equal((await f.call(path,method,{zoneId:'1'})).statusCode,403);
 assert.equal(f.counts().queries,0);
});
test('permission database failure fails closed',async()=>{
 const f=await fixture({allowed:Error('database unavailable')});assert.equal((await f.call('/keys/:zoneId','get',{zoneId:'1'})).statusCode,503);assert.equal(f.counts().queries,0);
});
test('DS is unavailable until the matching DNSKEY was actually published',async()=>{
 let published=false;
 const f=await fixture({query:async sql=>[sql.includes('FROM dnssec_keys')?[{key_tag:1,flags:257,algorithm:13,public_key:'AQ==',origin:'example.test.'}]:published?[{rdata:Buffer.from([1,1,3,13,1]).toString('base64')}]:[]]});
 assert.equal((await f.call('/ds-records/:zoneId','get',{zoneId:'1'})).statusCode,404);assert.equal(f.counts().helpers,0);
 published=true;assert.equal((await f.call('/ds-records/:zoneId','get',{zoneId:'1'})).statusCode,200);assert.equal(f.counts().helpers,1);
});
test('queue rows for inaccessible zones are never returned',async()=>{
 const f=await fixture({allowed:false,query:async()=>[[{id:1,zone_id:99,origin:'private.test.'}]]});const result=await f.call('/queue');assert.equal(result.statusCode,200);assert.equal(result.body.length,0);
});
