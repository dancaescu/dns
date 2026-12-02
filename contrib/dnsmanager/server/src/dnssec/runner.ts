import { query, getPool } from "../db.js";
import { Coordinator, Lease } from "./coordinator.js";
import { signZone } from "./signer.js";
import type { JobResult } from "./types.js";

const sleep=(ms:number)=>new Promise(resolve=>setTimeout(resolve,ms));
export async function runWorker(coordinator:Coordinator, stopping:AbortSignal) {
  while(!stopping.aborted) {
    let lease:Lease|null=null;
    const ownership=new AbortController();
    const stop=()=>ownership.abort();stopping.addEventListener("abort",stop,{once:true});
    let heartbeat:NodeJS.Timeout|undefined;let renewing=false;
    try {
      await query("SELECT 1");
      lease=await coordinator.acquire();
      if(!lease){await sleep(1500);continue;}
      heartbeat=setInterval(async()=>{
        if(renewing || ownership.signal.aborted)return;
        renewing=true;
        try{await coordinator.renew(lease!);}catch{ownership.abort();}finally{renewing=false;}
      },Math.floor(coordinator.options.ttl*1000/3));
      while(!ownership.signal.aborted && !stopping.aborted) {
        const [queued]=await query<any>("SELECT id,zone_id FROM dnssec_signing_queue WHERE status IN ('pending','processing') ORDER BY priority DESC,created_at,id LIMIT 100");
        const [refresh]=await query<any>(`SELECT c.zone_id FROM dnssec_config c
          JOIN soa z ON z.id=c.zone_id AND z.active='Y' AND z.deleted_at IS NULL
          LEFT JOIN (SELECT zone_id,MIN(signature_expiration) expires FROM dnssec_signatures GROUP BY zone_id) s ON s.zone_id=c.zone_id
          WHERE c.dnssec_enabled=1 AND c.auto_sign=1 AND (s.expires IS NULL OR s.expires<=UNIX_TIMESTAMP()+c.signature_refresh)
          AND EXISTS (SELECT 1 FROM dnssec_keys k WHERE k.zone_id=c.zone_id AND k.status='active' AND k.key_type IN ('KSK','CSK'))
          AND EXISTS (SELECT 1 FROM dnssec_keys k WHERE k.zone_id=c.zone_id AND k.status='active' AND k.key_type IN ('ZSK','CSK'))`);
        const bucket=Math.floor(Date.now()/300000);
        const jobs=[...queued,...refresh.map((z:any)=>({id:`auto:${z.zone_id}:${bucket}`,zone_id:z.zone_id}))];
        let worked=false;
        for(const job of jobs) {
          if(ownership.signal.aborted)break;
          if(await coordinator.hasResult(job.id))continue;
          worked=true;
          const result:JobResult={version:1,jobId:job.id,zoneId:Number(job.zone_id),status:"failed",completedAt:new Date().toISOString()};
          try{Object.assign(result,await signZone(result.zoneId,ownership.signal),{status:"completed",completedAt:new Date().toISOString()});}
          catch(error){
            if(ownership.signal.aborted)break;
            result.error=error instanceof Error?error.message.slice(0,250):"DNSSEC signing failed";
          }
          if(ownership.signal.aborted)break;
          if(!await coordinator.publish(lease,result)){ownership.abort();break;}
        }
        if(!worked)await sleep(1500);
      }
    } catch { ownership.abort();await sleep(1500); }
    finally {
      if(heartbeat)clearInterval(heartbeat);
      stopping.removeEventListener("abort",stop);ownership.abort();
      if(lease){try{await coordinator.release(lease);}catch{}}
    }
  }
  await (await getPool()).end();
}
