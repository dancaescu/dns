import base64,json,os,pathlib,subprocess,tempfile,time
HELPER='/app/server/native/dnssec_helper.py'
def invoke(data,ok=True):
 p=subprocess.run(['/usr/bin/python3',HELPER],input=json.dumps(data),capture_output=True,text=True,timeout=120)
 if ok and p.returncode:raise RuntimeError('helper failed: '+p.stdout)
 if not ok:
  assert p.returncode!=0
  assert 'Private-key-format' not in p.stdout+p.stderr
  return
 return json.loads(p.stdout)
checks=[]
soa={'id':1,'origin':'example.test.','ns':'ns1.example.test.','mbox':'hostmaster.example.test.','serial':1,'refresh':3600,'retry':600,'expire':86400,'minimum':300,'ttl':300}
records=[{'name':'@','type':'NS','data':'ns1.example.test.','ttl':300},{'name':'ns1','type':'A','data':'192.0.2.53','ttl':300},{'name':'www','type':'A','data':'192.0.2.80','ttl':300},{'name':'@','type':'TXT','data':'synthetic fixture','ttl':300}]
for algorithm in [8,10,13,14,15,16]:
 keys=[]
 for isKsk in [True,False]:
  k=invoke({'operation':'keygen','origin':soa['origin'],'algorithm':algorithm,'keySize':2048,'isKsk':isKsk})
  keys.append({'algorithm':algorithm,'flags':k['flags'],'public_key':k['publicKey'],'privateKey':k['privateKey'],'key_type':'KSK' if isKsk else 'ZSK'})
 checks.append('keygen-'+str(algorithm))
 ds=invoke({'operation':'ds','origin':soa['origin'],**keys[0]})
 with tempfile.TemporaryDirectory() as d:
  p=pathlib.Path(d)/'key.key';p.write_text(f"example.test. 300 IN DNSKEY {keys[0]['flags']} 3 {algorithm} {keys[0]['public_key']}\n")
  independent=subprocess.run(['/usr/bin/dnssec-dsfromkey','-2',str(p)],capture_output=True,text=True,check=True).stdout.split()
  assert independent[-1].upper()==ds['digest']
 checks.append('ds-'+str(algorithm))
 for mode in ['NSEC','NSEC3']:
  result=invoke({'operation':'sign','soa':soa,'records':records,'keys':keys,'config':{'signature_validity':86400,'nsec_mode':mode,'nsec3_iterations':0}})
  assert result['signatures'] and result['expires']>time.time()+80000
  assert result['nsec' if mode=='NSEC' else 'nsec3']
  assert all(len(base64.b64decode(s['wire']))>20 for s in result['signatures'])
  assert any(s['type']=='SOA' for s in result['signatures'])
  checks.append('sign-and-independent-verify-'+str(algorithm)+'-'+mode)
  public=[{k:v for k,v in row.items() if k!='privateKey'} for row in keys]
  verification={'operation':'verify','soa':soa,'records':records,'keys':public,'config':{'nsec_mode':mode,'nsec3_iterations':0},'signed':result}
  verified=invoke(verification)
  assert verified==result
  checks.append('publisher-independent-verification-'+str(algorithm)+'-'+mode)
  changed=[dict(row) for row in records];changed[2]['data']='192.0.2.81'
  invoke({**verification,'records':changed},ok=False)
  checks.append('changed-zone-rejected-'+str(algorithm)+'-'+mode)
  import hashlib
  corrupt_result=dict(result);corrupt_result['zoneText']=result['zoneText'].replace('192.0.2.80','192.0.2.81');corrupt_result['signedZoneSha256']=hashlib.sha256(corrupt_result['zoneText'].encode()).hexdigest()
  invoke({**verification,'signed':corrupt_result},ok=False)
  checks.append('tampered-signed-zone-rejected-'+str(algorithm)+'-'+mode)
 corrupt=[dict(x) for x in keys];corrupt[0]['privateKey']='invalid private key'
 invoke({'operation':'sign','soa':soa,'records':records,'keys':corrupt,'config':{'signature_validity':86400,'nsec_mode':'NSEC'}},ok=False)
 checks.append('invalid-key-rejected-'+str(algorithm))
invoke({'operation':'keygen','origin':'example.test.;touch /tmp/unsafe','algorithm':13,'isKsk':False},ok=False)
checks.append('invalid-origin-rejected')
with tempfile.TemporaryDirectory() as parent:
 env={**os.environ,'TMPDIR':parent}
 proc=subprocess.Popen(['/usr/bin/python3',HELPER],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env)
 proc.stdin.write(json.dumps({'operation':'keygen','origin':'cancelled.test.','algorithm':8,'keySize':4096,'isKsk':True}));proc.stdin.close();proc.stdin=None
 for _ in range(100):
  if list(pathlib.Path(parent).glob('dnsmanager-sign-*')):break
  time.sleep(.01)
 proc.terminate();out,err=proc.communicate(timeout=10)
 assert proc.returncode!=0 and 'Private-key-format' not in out+err
 assert not list(pathlib.Path(parent).iterdir())
checks.append('lease-loss-removes-private-temporary-directory')
print(json.dumps({'passed':len(checks),'checks':checks}))
