import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {randomBytes} from 'node:crypto';
import {sealPrivateKey,openPrivateKey} from '../dist/dnssec/keys.js';

test('private keys are authenticated and bound to zone, algorithm and key role',()=>{
 const dir=mkdtempSync(tmpdir()+'/nsadmin-key-test-');
 try {
  process.env.DNSMANAGER_DNSSEC_KEY=dir+'/key';writeFileSync(process.env.DNSMANAGER_DNSSEC_KEY,randomBytes(32),{mode:0o600});
  const plain='synthetic private key';const a=sealPrivateKey(plain,10,13,'KSK');const b=sealPrivateKey(plain,10,13,'KSK');
  assert.notEqual(a,b);assert.ok(!a.includes(plain));assert.equal(openPrivateKey(a,10,13,'KSK'),plain);
  for(const tuple of [[11,13,'KSK'],[10,15,'KSK'],[10,13,'ZSK']])assert.throws(()=>openPrivateKey(a,...tuple));
  const corrupt=JSON.parse(a);corrupt.data=Buffer.from('tampered').toString('base64');assert.throws(()=>openPrivateKey(JSON.stringify(corrupt),10,13,'KSK'));
  writeFileSync(process.env.DNSMANAGER_DNSSEC_KEY,randomBytes(32));assert.throws(()=>openPrivateKey(a,10,13,'KSK'));
 } finally {rmSync(dir,{recursive:true,force:true});delete process.env.DNSMANAGER_DNSSEC_KEY;}
});
