import fs from 'node:fs';
import mysql from '/app/server/node_modules/mysql2/promise.js';
import {randomBytes} from 'node:crypto';
import {readSnapshot} from '/app/server/dist/dnssec/snapshot.js';
import {runHelper} from '/app/server/dist/dnssec/helper.js';
import {sealPrivateKey} from '/app/server/dist/dnssec/keys.js';
import {publishResult} from '/app/server/dist/dnssec/publisher.js';
fs.writeFileSync('/fixtures/signer.json',JSON.stringify({python:'/usr/bin/python3',helper:'/app/server/native/dnssec_helper.py',bindBin:'/usr/bin'}));
fs.writeFileSync('/fixtures/encryption.key',randomBytes(32),{mode:0o600});
process.env.DNSMANAGER_SIGNER_CONFIG='/fixtures/signer.json';process.env.DNSMANAGER_DNSSEC_KEY='/fixtures/encryption.key';
let pool=mysql.createPool({host:'nsadmin-dns-wire-db',user:'root',password:'fixture',multipleStatements:true});
await pool.query('CREATE DATABASE did');await pool.end();pool=mysql.createPool({host:'nsadmin-dns-wire-db',user:'root',password:'fixture',database:'did',multipleStatements:true});
await pool.query(fs.readFileSync('/fixtures/native-production-schema.sql','utf8'));
const ddl=fs.readFileSync('/source/contrib/dnssec-schema.sql','utf8');
await pool.query([...ddl.matchAll(/CREATE TABLE IF NOT EXISTS [\s\S]*?ENGINE=InnoDB[^;]*;/g)].map(x=>x[0]).join('\n'));
await pool.query(fs.readFileSync('/app/deploy/dnssec-projection.sql','utf8'));
for(const [id,origin,mode] of [[1,'signed.test.','NSEC'],[2,'hashed.test.','NSEC3'],[3,'plain.test.',null]]){
 await pool.execute("INSERT INTO soa(id,sys_userid,sys_groupid,sys_perm_user,sys_perm_group,sys_perm_other,origin,ns,mbox,serial,refresh,retry,expire,minimum,ttl,active,xfer) VALUES(?,0,0,'','','',?,?,?,1,3600,600,86400,300,300,'Y','')",[id,origin,'ns1.'+origin,'hostmaster.'+origin]);
 const records=[['','NS','ns1.'+origin,0],['ns1','A','192.0.2.53',0],['www','A','192.0.2.80',0],['www','AAAA','2001:db8::80',0],['','MX','ns1.'+origin,10],['txt','TXT','fixture text',0],['alias','CNAME','www.'+origin,0],['badalias','CNAME','absent.'+origin,0],['chain','CNAME','alias.'+origin,0],['*.wild','A','192.0.2.81',0],['child.empty','A','192.0.2.82',0],['no-a','TXT','type absent',0]];
 for(let n=1;n<=25;n++)records.push(['large','A','198.51.100.'+n,0]);
 for(const [name,type,data,aux] of records)await pool.execute("INSERT INTO rr(sys_userid,sys_groupid,sys_perm_user,sys_perm_group,sys_perm_other,zone,name,type,data,aux,ttl) VALUES(0,0,'','','',?,?,?,?,?,300)",[id,name,type,data,aux]);
 if(mode){
  await pool.execute('INSERT INTO dnssec_config(zone_id,dnssec_enabled,nsec_mode,nsec3_iterations,signature_validity) VALUES(?,1,?,0,86400)',[id,mode]);
  console.log('keygen',origin);const k=await runHelper({operation:'keygen',origin,algorithm:13,isKsk:true});
  await pool.execute("INSERT INTO dnssec_keys(zone_id,key_tag,flags,protocol,algorithm,public_key,private_key_encrypted,key_type,status) VALUES(?,?,257,3,13,?,?,'CSK','active')",[id,k.keyTag,k.publicKey,sealPrivateKey(k.privateKey,id,13,'CSK')]);
  await pool.execute("INSERT INTO dnssec_signing_queue(id,zone_id,reason) VALUES(?,?,'manual')",[id,id]);
  const snapshot=await readSnapshot((s,v)=>pool.query(s,v),id,{privateKeys:true});
  console.log('sign',origin);const signed=await runHelper({operation:'sign',...snapshot});
  console.log('verify/publish',origin);await publishResult(pool,{version:1,jobId:id,zoneId:id,status:'completed',completedAt:new Date().toISOString(),signed,inputHash:snapshot.inputHash},String(id));
  fs.writeFileSync('/fixtures/'+origin+'zone',signed.zoneText);
 }
}
await pool.end();console.log('Synthetic production-schema DNSSEC zones published');
