import { readFileSync } from "node:fs";

export interface CoordinationConfig {
  version: 1;
  nodeId: string;
  endpoints: string[];
  caFile: string;
  certFile: string;
  keyFile: string;
  authFile: string;
  namespace: string;
  leaseSeconds: number;
}

export function loadCoordinationConfig(): CoordinationConfig {
  const file=process.env.DNSMANAGER_COORDINATION_CONFIG || "/etc/multitel/dnsmanager-coordination.json";
  const c=JSON.parse(readFileSync(file,"utf8")) as CoordinationConfig;
  if(c.version!==1 || !/^[a-zA-Z0-9_-]{1,64}$/.test(c.nodeId) ||
    !Array.isArray(c.endpoints) || c.endpoints.length!==3 ||
    !c.endpoints.every(x=>new URL(x).protocol==="https:") ||
    c.namespace!=="/multitel/nsadmin/dnssec/v1/" ||
    !Number.isInteger(c.leaseSeconds) || c.leaseSeconds<15 || c.leaseSeconds>120) {
    throw new Error("Invalid DNSSEC coordination configuration");
  }
  for(const p of [c.caFile,c.certFile,c.keyFile,c.authFile]) {
    if(typeof p!=="string" || !p.startsWith("/") || p.includes(".."))throw new Error("Invalid DNSSEC runtime path");
  }
  return c;
}
