import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";

export async function runHelper<T>(request: unknown, signal?: AbortSignal): Promise<T> {
  const configPath=process.env.DNSMANAGER_SIGNER_CONFIG || "/etc/multitel/dnsmanager-signer.json";
  const config=JSON.parse(readFileSync(configPath,"utf8"));
  if(!config.python?.startsWith("/") || !config.helper?.startsWith("/"))throw new Error("DNSSEC signer runtime is not configured");
  return new Promise<T>((resolve,reject)=>{
    const child=spawn(config.python,[config.helper],{stdio:["pipe","pipe","pipe"],signal,env:{...process.env,DNSMANAGER_BIND_BIN:config.bindBin || "/usr/bin"}});
    const chunks:Buffer[]=[];let bytes=0;
    const timer=setTimeout(()=>{child.kill("SIGTERM");reject(new Error("DNSSEC signer timed out"));},120000);
    child.stdout.on("data",chunk=>{bytes+=chunk.length;if(bytes>64*1024*1024)child.kill("SIGTERM");else chunks.push(chunk);});
    // The helper must never return private input or child-tool diagnostics on failure.
    child.stderr.resume();
    child.stdin.on("error",()=>{}); // A lease-loss abort may close the input pipe.
    child.on("error",()=>{clearTimeout(timer);reject(new Error("DNSSEC signer unavailable"));});
    child.on("close",code=>{
      clearTimeout(timer);
      if(code!==0)return reject(new Error("DNSSEC signing or validation failed"));
      try{const result=JSON.parse(Buffer.concat(chunks).toString());if(result.error)throw new Error(result.error);resolve(result as T);}catch{reject(new Error("DNSSEC signer returned an invalid result"));}
    });
    child.stdin.end(JSON.stringify(request));
  });
}
