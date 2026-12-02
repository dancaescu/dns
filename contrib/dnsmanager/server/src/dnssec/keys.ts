import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

function key(): Buffer {
  const path=process.env.DNSMANAGER_DNSSEC_KEY || "/etc/multitel/dnsmanager-dnssec.key";
  const value=readFileSync(path);
  if(value.length!==32)throw new Error("DNSSEC encryption key must contain exactly 32 bytes");
  return value;
}
function context(zone: number, algorithm: number, kind: string): Buffer {
  return Buffer.from(`dnsmanager-dnssec:v1:${zone}:${algorithm}:${kind}`);
}
export function sealPrivateKey(text: string, zone: number, algorithm: number, kind: string): string {
  const iv=randomBytes(12);const cipher=createCipheriv("aes-256-gcm",key(),iv);
  cipher.setAAD(context(zone,algorithm,kind));
  const data=Buffer.concat([cipher.update(text,"utf8"),cipher.final()]);
  return JSON.stringify({version:1,iv:iv.toString("base64"),tag:cipher.getAuthTag().toString("base64"),data:data.toString("base64")});
}
export function openPrivateKey(sealed: string, zone: number, algorithm: number, kind: string): string {
  const v=JSON.parse(sealed);
  if(v.version!==1)throw new Error("Unsupported DNSSEC encrypted key version");
  const decipher=createDecipheriv("aes-256-gcm",key(),Buffer.from(v.iv,"base64"));
  decipher.setAAD(context(zone,algorithm,kind));decipher.setAuthTag(Buffer.from(v.tag,"base64"));
  return Buffer.concat([decipher.update(Buffer.from(v.data,"base64")),decipher.final()]).toString("utf8");
}
