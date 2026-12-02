import http from "node:http";
import https from "node:https";
import { readFileSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { gzipSync, gunzipSync } from "node:zlib";
import type { JobResult } from "./types.js";

const encode=(v:string)=>Buffer.from(v).toString("base64");
const decode=(v:string)=>Buffer.from(v,"base64").toString();
export interface Lease { id:string; value:string; revision:string; }
interface Options { endpoints:string[]; namespace:string; nodeId:string; ttl:number; caFile?:string; certFile?:string; keyFile?:string; authFile?:string; testOnlyHttp?:boolean; }
export class Coordinator {
  private next=0;
  private tls:Record<string,unknown>={};
  private credentials?:{name:string;password:string};
  private token='';
  private tokenUntil=0;
  private unavailableUntil=new Map<string,number>();
  readonly leaderKey:string;
  constructor(readonly options:Options) {
    if(!options.endpoints.length || !options.namespace.startsWith("/multitel/nsadmin/"))throw Error("Invalid coordinator options");
    if(options.endpoints.some(v=>new URL(v).protocol!=="https:") && !(options.testOnlyHttp && process.env.NODE_ENV==="test"))throw Error("Coordinator requires TLS");
    if(!options.testOnlyHttp) {
      if(!options.caFile||!options.certFile||!options.keyFile)throw Error("Coordinator client identity is missing");
      this.tls={ca:readFileSync(options.caFile),cert:readFileSync(options.certFile),key:readFileSync(options.keyFile),rejectUnauthorized:true,minVersion:"TLSv1.2"};
      if(!options.authFile)throw Error('Coordinator role credentials are missing');
    }
    if(options.authFile) {
      this.credentials=JSON.parse(readFileSync(options.authFile,'utf8'));
      if(!this.credentials?.name || !this.credentials.password)throw Error('Coordinator role credentials are invalid');
    }
    this.leaderKey=options.namespace+"leader";
  }
  async request(path:string,body:unknown, readOnly=false):Promise<any> {
    if(this.credentials && path!=='auth/authenticate' && Date.now()>=this.tokenUntil) {
      const authenticated=await this.request('auth/authenticate',this.credentials,true);
      if(!authenticated.token)throw Error('Coordinator authentication failed');
      this.token=authenticated.token;this.tokenUntil=Date.now()+60000;
    }
    const available=this.options.endpoints.filter(e=>(this.unavailableUntil.get(e)||0)<Date.now());
    const endpoints=available.length?available:this.options.endpoints;
    const attempts=readOnly?endpoints.length:1;
    let last:unknown;
    for(let i=0;i<attempts;i++) {
      const endpoint=endpoints[this.next++%endpoints.length];
      try {
        return await new Promise((resolve,reject)=>{
          const url=new URL("/v3/"+path,endpoint);const data=JSON.stringify(body);
          const transport=url.protocol==="https:"?https:http;
          const req=transport.request(url,{method:"POST",...this.tls,headers:{"Content-Type":"application/json","Content-Length":Buffer.byteLength(data),...(path!=='auth/authenticate'&&this.token?{Authorization:this.token}:{})},timeout:5000},res=>{
            let text="";
            res.setEncoding("utf8");res.on("data",chunk=>{
              text+=chunk;
              // lease keepalive is a streaming gateway endpoint. One acknowledged response is enough.
              if(path==="lease/keepalive" && text.includes("\n")) {
                try{const value=JSON.parse(text.split("\n")[0]);resolve(value.result||value);res.destroy();}catch{}
              }
              if(text.length>32*1024*1024){res.destroy();reject(Error("Coordinator response exceeds limit"));}
            });
            res.on("end",()=>{try{const result=JSON.parse(text);if(!res.statusCode||res.statusCode>=300||result.error){if(res.statusCode===401 || result.code===16)this.tokenUntil=0;throw Error("Coordinator rejected request");}resolve(result.result||result);}catch(error){reject(error);}});
            res.on("error",reject);
          });
          req.on("timeout",()=>req.destroy(Error("Coordinator request timed out")));
          req.on("error",reject);req.end(data);
        });
      } catch(error) { last=error;this.unavailableUntil.set(endpoint,Date.now()+15000); }
    }
    // Mutations are not blindly retried after an ambiguous transport outcome.
    throw last || Error("Coordinator unavailable");
  }
  async get(key:string):Promise<any|null> {
    const result=await this.request("kv/range",{key:encode(key)},true);
    const row=result.kvs?.[0];return row?{value:JSON.parse(decode(row.value)),revision:row.mod_revision}:null;
  }
  async acquire():Promise<Lease|null> {
    const grant=await this.request("lease/grant",{TTL:String(this.options.ttl)});
    const value=JSON.stringify({node:this.options.nodeId,instance:randomUUID()});
    const result=await this.request("kv/txn",{compare:[{target:"VERSION",key:encode(this.leaderKey),version:"0"}],success:[{request_put:{key:encode(this.leaderKey),value:encode(value),lease:grant.ID}}],failure:[]});
    if(!result.succeeded){await this.request("lease/revoke",{ID:grant.ID});return null;}
    return {id:grant.ID,value,revision:result.header.revision};
  }
  async renew(lease:Lease):Promise<void> {
    // Repeating keepalive for the same globally unique lease cannot commit work
    // or change its owner, so retrying it on another endpoint is safe.
    const result=await this.request("lease/keepalive",{ID:lease.id},true);
    if(!(Number(result.TTL)>0) || result.ID!==lease.id)throw Error("Worker lease expired");
    const current=await this.get(this.leaderKey);
    if(!current || JSON.stringify(current.value)!==lease.value)throw Error("Worker ownership changed");
  }
  async release(lease:Lease):Promise<void> {
    const result=await this.request("kv/txn",{compare:[{target:"VALUE",key:encode(this.leaderKey),value:encode(lease.value)}],success:[{request_delete_range:{key:encode(this.leaderKey)}}],failure:[]});
    if(result.succeeded)await this.request("lease/revoke",{ID:lease.id});
  }
  resultKey(jobId:number|string):string {return this.options.namespace+"results/"+jobId;}
  async hasResult(jobId:number|string):Promise<boolean> {return Boolean(await this.get(this.resultKey(jobId)));}
  private putIfOwner(lease:Lease,key:string,value:unknown) {
    return this.request("kv/txn",{compare:[{target:"VALUE",key:encode(this.leaderKey),value:encode(lease.value)}],success:[{request_put:{key:encode(key),value:encode(JSON.stringify(value))}}],failure:[]});
  }
  async publish(lease:Lease,result:JobResult):Promise<boolean> {
    const json=Buffer.from(JSON.stringify(result));
    if(json.length>64*1024*1024)throw Error('Signed result exceeds publication limit');
    const bytes=gzipSync(json);
    if(bytes.length>64*1024*1024)throw Error("Signed result exceeds publication limit");
    const hash=createHash("sha256").update(bytes).digest("hex");
    const prefix=this.options.namespace+"blobs/"+result.jobId+"/"+randomUUID()+"/";
    const chunks=Math.ceil(bytes.length/(192*1024));
    for(let i=0;i<chunks;i++) {
      const response=await this.putIfOwner(lease,prefix+i,{data:bytes.subarray(i*192*1024,(i+1)*192*1024).toString("base64")});
      if(!response.succeeded)return false;
    }
    const key=this.resultKey(result.jobId);const descriptor={version:1,prefix,chunks,hash,jobId:result.jobId,zoneId:result.zoneId};
    try {
      const response=await this.request("kv/txn",{compare:[{target:"VALUE",key:encode(this.leaderKey),value:encode(lease.value)},{target:"VERSION",key:encode(key),version:"0"}],success:[{request_put:{key:encode(key),value:encode(JSON.stringify(descriptor))}}],failure:[]});
      return Boolean(response.succeeded);
    } catch(error) {
      // A timed-out commit may have succeeded. Reconcile its immutable digest.
      const stored=await this.get(key);
      if(stored?.value?.hash===hash)return true;
      throw error;
    }
  }
  async results():Promise<Array<{result:JobResult;revision:string}>> {
    const prefix=this.options.namespace+"results/";const end=prefix.slice(0,-1)+String.fromCharCode(prefix.charCodeAt(prefix.length-1)+1);
    let start=prefix;const output:Array<{result:JobResult;revision:string}>=[];
    for(;;) {
      const page=await this.request("kv/range",{key:encode(start),range_end:encode(end),limit:"100",sort_order:"ASCEND",sort_target:"KEY"},true);
      for(const item of page.kvs||[]) {
        const descriptor=JSON.parse(decode(item.value));
        if(descriptor.version!==1 || !String(descriptor.prefix).startsWith(this.options.namespace+"blobs/") || descriptor.chunks<1 || descriptor.chunks>342)throw Error("Invalid signed result descriptor");
        const chunks=[];
        for(let i=0;i<descriptor.chunks;i++) {const chunk=await this.get(descriptor.prefix+i);if(!chunk)throw Error("Committed result chunk missing");chunks.push(Buffer.from(chunk.value.data,"base64"));}
        const bytes=Buffer.concat(chunks);
        if(createHash("sha256").update(bytes).digest("hex")!==descriptor.hash)throw Error("Committed result digest mismatch");
        const result=JSON.parse(gunzipSync(bytes,{maxOutputLength:128*1024*1024}).toString()) as JobResult;
        if(result.jobId!==descriptor.jobId || result.zoneId!==descriptor.zoneId)throw Error("Committed result identity mismatch");
        output.push({result,revision:item.mod_revision});
      }
      if(!page.more)break;
      start=decode(page.kvs.at(-1).key)+"\0";
    }
    return output.sort((a,b)=>BigInt(a.revision)<BigInt(b.revision)?-1:1);
  }
}
