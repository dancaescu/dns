import { loadCoordinationConfig } from "./config.js";
import { Coordinator } from "./coordinator.js";
import { runWorker } from "./runner.js";
import { publishResult } from "./publisher.js";
import { getPool } from "../db.js";
import type { Pool } from "mysql2/promise";

const sleep=(ms:number)=>new Promise(resolve=>setTimeout(resolve,ms));
export async function main(role:"worker"|"publisher") {
  const config=loadCoordinationConfig();
  const coordinator=new Coordinator({endpoints:config.endpoints,namespace:config.namespace,nodeId:config.nodeId,ttl:config.leaseSeconds,caFile:config.caFile,certFile:config.certFile,keyFile:config.keyFile,authFile:config.authFile});
  const controller=new AbortController();
  process.on("SIGINT",()=>controller.abort());process.on("SIGTERM",()=>controller.abort());
  if(role==="worker")return runWorker(coordinator,controller.signal);
  const pool=await getPool();
  try {
    while(!controller.signal.aborted) {
      try {
        for(const item of await coordinator.results()) {
          if(controller.signal.aborted)break;
          try {await publishResult(pool as Pick<Pool,"getConnection">,item.result,item.revision);}
          catch {console.error("DNSSEC result could not yet be verified and applied",item.result.jobId);}
        }
      } catch { console.error("DNSSEC publisher is waiting for its coordinator or database"); }
      await sleep(2000);
    }
  } finally {await pool.end();}
}
