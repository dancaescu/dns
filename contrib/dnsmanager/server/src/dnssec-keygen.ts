import { runHelper } from "./dnssec/helper.js";
import { sealPrivateKey } from "./dnssec/keys.js";

interface GeneratedKey { keyTag: number; flags: number; algorithm: number; publicKey: string; privateKey: string; }
export async function isDnssecKeygenAvailable(): Promise<boolean> {
  try { return (await runHelper<{keygen:boolean}>({operation:"capabilities"})).keygen; }
  catch { return false; }
}
export async function generateAndImportKey(
  db: any, zoneId: number, zoneName: string, algorithm: number,
  keySize: number | null, isKSK: boolean, _legacyKeysDir?: string,
): Promise<{keyId:number;keyTag:number}> {
  const key=await runHelper<GeneratedKey>({operation:"keygen",origin:zoneName,algorithm,keySize,isKsk:isKSK});
  const kind=isKSK?"KSK":"ZSK";
  const sealed=sealPrivateKey(key.privateKey,zoneId,algorithm,kind);
  const result=await db.execute(`INSERT INTO dnssec_keys
    (zone_id,key_tag,flags,protocol,algorithm,public_key,private_key_encrypted,key_type,status,publish_at,activate_at)
    VALUES (?,?,?,3,?,?,?,?,'active',NOW(),NOW())`,
    [zoneId,key.keyTag,key.flags,algorithm,key.publicKey,sealed,kind]);
  await db.execute(`INSERT INTO dnssec_log(zone_id,operation,key_tag,success,details)
    VALUES (?,'key_generated',?,1,?)`,[zoneId,key.keyTag,`Generated ${kind} key using algorithm ${algorithm}`]);
  await db.execute('CALL queue_zone_signing(?,?,?)',[zoneId,'key_rollover',3]);
  return {keyId:result.insertId,keyTag:key.keyTag};
}
