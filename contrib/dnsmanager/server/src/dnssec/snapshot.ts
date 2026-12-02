import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { openPrivateKey } from "./keys.js";

type Query=(sql:string,values?:unknown[])=>Promise<any>;
export async function readSnapshot(query:Query, zoneId:number, options:{privateKeys?:boolean;lock?:boolean}={}) {
  const lock=options.lock?" FOR UPDATE":"";
  const [zones]=await query("SELECT id,origin,ns,mbox,serial,refresh,retry,expire,minimum,ttl,active,deleted_at FROM soa WHERE id=?"+lock,[zoneId]);
  const [configs]=await query("SELECT dnssec_enabled,nsec_mode,nsec3_iterations,nsec3_salt_length,nsec3_salt,signature_validity,signature_refresh,auto_sign,auto_nsec FROM dnssec_config WHERE zone_id=?"+lock,[zoneId]);
  if(!zones.length || zones[0].deleted_at || zones[0].active!=="Y" || !configs.length || !configs[0].dnssec_enabled)throw Error("Zone is not enabled for DNSSEC signing");
  const [records]=await query("SELECT id,name,type,data,aux,ttl FROM rr WHERE zone=? AND deleted_at IS NULL ORDER BY name,type,id"+lock,[zoneId]);
  const [keys]=await query("SELECT id,key_tag,flags,protocol,algorithm,public_key,key_type,status"+(options.privateKeys?",private_key_encrypted,private_key_file":"")+" FROM dnssec_keys WHERE zone_id=? AND status IN ('active','published') ORDER BY id"+lock,[zoneId]);
  const publicKeys=keys.map((k:any)=>({id:k.id,key_tag:k.key_tag,flags:k.flags,protocol:k.protocol,algorithm:k.algorithm,public_key:k.public_key,key_type:k.key_type,status:k.status}));
  const inputHash=createHash("sha256").update(JSON.stringify({soa:zones[0],config:configs[0],records,keys:publicKeys})).digest("hex");
  const signingKeys=keys.map((k:any)=>{
    if(!options.privateKeys || k.status!=="active")return {...k,privateKey:undefined};
    let privateKey:string;
    if(k.private_key_encrypted)privateKey=openPrivateKey(k.private_key_encrypted,zoneId,k.algorithm,k.key_type);
    else if(typeof k.private_key_file==="string" && k.private_key_file.startsWith("/etc/mydns/keys/") && !k.private_key_file.includes(".."))privateKey=readFileSync(k.private_key_file,"utf8");
    else throw Error("An active DNSSEC key has no available private material");
    return {...k,privateKey};
  });
  if(!publicKeys.length)throw Error("No DNSSEC keys are configured for this zone");
  return {soa:zones[0],config:configs[0],records,keys:signingKeys,inputHash};
}
