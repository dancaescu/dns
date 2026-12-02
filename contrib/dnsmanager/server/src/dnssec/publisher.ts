import type { Pool } from "mysql2/promise";
import { readSnapshot } from "./snapshot.js";
import type { JobResult } from "./types.js";
import { runHelper } from "./helper.js";
import type { SignedZone } from "./types.js";

const types=new Set(['A','AAAA','CAA','CERT','CNAME','DNAME','DNSKEY','DS','HINFO','HTTPS','LOC','MX','NAPTR','NS','PTR','RP','SRV','SSHFP','SVCB','TLSA','TXT','URI','SOA','NSEC','NSEC3','NSEC3PARAM','SMIMEA','OPENPGPKEY']);
function validate(r:JobResult,revision:string) {
  const auto=typeof r.jobId==='string'?/^auto:([1-9][0-9]*):[0-9]{1,14}$/.exec(r.jobId):null;
  const validJob=typeof r.jobId==='number'?(Number.isSafeInteger(r.jobId)&&r.jobId>0):Boolean(auto && Number(auto[1])===r.zoneId);
  if(r.version!==1 || !validJob || !Number.isSafeInteger(r.zoneId) || r.zoneId<1 || !/^[1-9][0-9]*$/.test(revision) || !['completed','failed'].includes(r.status) || !Number.isFinite(Date.parse(r.completedAt)))throw Error('Invalid signed result identity');
  if(r.status==='completed') {
    if(!r.signed?.signatures.length || !/^[a-f0-9]{64}$/.test(r.inputHash||''))throw Error('Invalid signed result');
    for(const s of r.signed.signatures) {
      const wire=Buffer.from(s.wire,'base64');
      if(!types.has(s.type) || wire.length<20 || wire.length>8192 || wire.readUInt8(2)!==s.algorithm || wire.readUInt16BE(16)!==s.keyTag || wire.readUInt32BE(8)!==s.expiration || wire.readUInt32BE(12)!==s.inception || s.expiration<=s.inception)throw Error('Invalid RRSIG data');
    }
  }
}

export async function publishResult(pool:Pick<Pool,'getConnection'>,result:JobResult,revision:string):Promise<'applied'|'already-applied'|'wait-for-replica'> {
  validate(result,revision);
  const automatic=typeof result.jobId==='string';
  const conn=await pool.getConnection();const lock='nsadmin-dnssec-zone:'+result.zoneId;
  let locked=false,transaction=false;
  try {
    const [projected]:any=await conn.query('SELECT revision FROM dnssec_projection_jobs WHERE job_id=?',[result.jobId]);
    if(projected.length && BigInt(projected[0].revision)>=BigInt(revision))return 'already-applied';
    if(result.sourceGtid) {
      const [[barrier]]:any=await conn.query('SELECT GTID_SUBSET(?,@@GLOBAL.gtid_executed) AS ready',[result.sourceGtid]);
      if(Number(barrier.ready)!==1)return 'wait-for-replica';
    }
    // Independently reconstruct and verify the public zone on each publisher.
    // No database write (including queue state) precedes this verification.
    let verified: SignedZone | undefined;
    if(result.status==='completed') {
      const current=await readSnapshot((s,v)=>conn.query(s,v),result.zoneId);
      if(current.inputHash===result.inputHash) {
        verified=await runHelper<SignedZone>({operation:'verify',...current,signed:result.signed});
      }
    }
    await conn.query('SET SESSION sql_log_bin=0');
    const [[logging]]:any=await conn.query('SELECT @@SESSION.sql_log_bin AS enabled');
    if(Number(logging.enabled)!==0)throw Error('DNSSEC publication must be local to its database');
    const [[held]]:any=await conn.query('SELECT GET_LOCK(?,5) AS acquired',[lock]);
    if(Number(held.acquired)!==1)throw Error('DNSSEC publication lock unavailable');locked=true;
    await conn.beginTransaction();transaction=true;
    if(!automatic) {
      const [jobs]:any=await conn.query('SELECT id FROM dnssec_signing_queue WHERE id=? AND zone_id=? FOR UPDATE',[result.jobId,result.zoneId]);
      if(!jobs.length){await conn.rollback();transaction=false;return 'wait-for-replica';}
    }
    await conn.query('INSERT IGNORE INTO dnssec_projection_jobs(job_id,revision) VALUES (?,0)',[result.jobId]);
    const [[jobState]]:any=await conn.query('SELECT revision FROM dnssec_projection_jobs WHERE job_id=? FOR UPDATE',[result.jobId]);
    if(BigInt(jobState.revision)>=BigInt(revision)){await conn.rollback();transaction=false;return 'already-applied';}
    await conn.query('INSERT IGNORE INTO dnssec_projection_zones(zone_id,revision) VALUES (?,0)',[result.zoneId]);
    const [[zoneState]]:any=await conn.query('SELECT revision FROM dnssec_projection_zones WHERE zone_id=? FOR UPDATE',[result.zoneId]);
    let status=result.status;let error=result.error?.slice(0,250)||null;
    if(status==='completed' && BigInt(zoneState.revision)<BigInt(revision)) {
      try {
        const current=await readSnapshot((s,v)=>conn.query(s,v),result.zoneId,{lock:true});
        if(current.inputHash!==result.inputHash || !verified){status='failed';error='Zone or keys changed while signing; queue the current version again';}
      } catch {status='failed';error='Zone is no longer enabled for DNSSEC signing';}
      if(status==='completed') {
        await conn.execute('DELETE FROM dnssec_signatures WHERE zone_id=?',[result.zoneId]);
        await conn.execute('DELETE FROM dnssec_nsec3 WHERE zone_id=?',[result.zoneId]);
        await conn.execute('DELETE FROM dnssec_nsec WHERE zone_id=?',[result.zoneId]);
        await conn.execute('DELETE FROM dnssec_wire_records WHERE zone_id=?',[result.zoneId]);
        for(const r of verified!.wireRecords)await conn.execute(`INSERT INTO dnssec_wire_records
          (zone_id,owner_name,rrtype,original_ttl,rdata,owner_key,valid_until) VALUES(?,?,?,?,?,UNHEX(?),FROM_UNIXTIME(?))`,
          [result.zoneId,r.name,r.type,r.ttl,r.wire,r.key,verified!.expires]);
        for(const s of verified!.signatures)await conn.execute(`INSERT INTO dnssec_signatures
          (zone_id,rrset_name,rrset_type,rrsig_data,key_tag,algorithm,labels,original_ttl,signature_expiration,signature_inception,expires_at,rrset_hash)
          VALUES (?,?,?,?,?,?,?,?,?,?,FROM_UNIXTIME(?),?)`,[result.zoneId,s.name,s.type,s.wire,s.keyTag,s.algorithm,s.labels,s.ttl,s.expiration,s.inception,s.expiration,s.rrsetHash]);
        for(const n of verified!.nsec3)await conn.execute(`INSERT INTO dnssec_nsec3
          (zone_id,hash_name,next_hash,types_bitmap,hash_algorithm,flags,iterations,salt,valid_until)
          VALUES (?,?,?,?,?,?,?,?,FROM_UNIXTIME(?))`,[result.zoneId,n.name,n.next,Buffer.from(n.bitmap,'base64'),n.algorithm,n.flags,n.iterations,n.salt,verified!.expires]);
        for(const n of verified!.nsec)await conn.execute(`INSERT INTO dnssec_nsec
          (zone_id,owner_name,next_name,types_bitmap,original_ttl,valid_until)
          VALUES (?,?,?,?,?,FROM_UNIXTIME(?))`,[result.zoneId,n.name,n.next,Buffer.from(n.bitmap,'base64'),n.ttl,verified!.expires]);
        await conn.execute('UPDATE dnssec_projection_zones SET revision=? WHERE zone_id=?',[revision,result.zoneId]);
        await conn.execute('UPDATE dnssec_config SET signature_count=?,last_signed=?,last_nsec_generated=? WHERE zone_id=?',[verified!.signatures.length,new Date(result.completedAt),new Date(result.completedAt),result.zoneId]);
      }
    }
    if(!automatic)await conn.execute('UPDATE dnssec_signing_queue SET status=?,error_message=?,last_attempt=COALESCE(last_attempt,?),completed_at=? WHERE id=?',[status,error,new Date(result.completedAt),new Date(result.completedAt),result.jobId]);
    await conn.execute('INSERT INTO dnssec_log(zone_id,operation,success,details,error_message) VALUES (?,?,?,?,?)',[result.zoneId,status==='completed'?'zone_signed':'signature_failed',status==='completed'?1:0,status==='completed'?'Published cryptographically verified DNSSEC result':null,error]);
    await conn.execute('UPDATE dnssec_projection_jobs SET revision=? WHERE job_id=?',[revision,result.jobId]);
    await conn.commit();transaction=false;return 'applied';
  } catch(error){if(transaction)await conn.rollback();throw error;}
  finally {
    if(locked){try{await conn.query('SELECT RELEASE_LOCK(?)',[lock]);}catch{}}
    conn.destroy();
  }
}
