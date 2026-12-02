import { getPool } from "../db.js";
import { readSnapshot } from "./snapshot.js";
import { runHelper } from "./helper.js";
import type { SignedZone } from "./types.js";

export async function signZone(zoneId:number, signal:AbortSignal) {
  const connection=await (await getPool()).getConnection();
  let input;let sourceGtid="";
  const read=(sql:string,values?:unknown[])=>connection.query({sql,timeout:15000},values);
  let failed=false;
  try {
    await read("SET TRANSACTION READ ONLY");await read("START TRANSACTION");
    input=await readSnapshot(read,zoneId,{privateKeys:true});
    const [[version]]:any=await read("SELECT @@GLOBAL.gtid_executed AS executed");sourceGtid=version.executed;
    await read("COMMIT");
  } catch(error) {failed=true;throw error;} finally {if(failed)connection.destroy();else connection.release();}
  if(!input.keys.some((k:any)=>k.privateKey))throw Error("No active signing key is available");
  const signed=await runHelper<SignedZone>({operation:"sign",...input},signal);
  if(!signed.signatures.length || signed.signatures.some(s=>!s.wire || s.wire.includes("PLACEHOLDER")))throw Error("Signer produced invalid output");
  return {signed,inputHash:input.inputHash,sourceGtid};
}
