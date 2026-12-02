import base64,json,os,pathlib,re,ssl,subprocess,tempfile,time,urllib.request
ROOT=pathlib.Path(__file__).resolve().parent
PREFIX='nsadmin-integrated-proof'
IMAGE='gcr.io/etcd-development/etcd:v3.6.5'
NAMES=[PREFIX+'-'+str(i) for i in range(1,4)]
PORTS=[14379,24379,34379]
checks=[]
def run(*args):return subprocess.run(args,check=True,capture_output=True,text=True).stdout.strip()
def enc(v):return base64.b64encode(v.encode()).decode()
with tempfile.TemporaryDirectory(prefix='nsadmin-coordination-tls-',dir=ROOT) as d:
 p=pathlib.Path(d)
 (p/'ca.conf').write_text('[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=nsadmin-test-ca\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n')
 run('openssl','req','-config',str(p/'ca.conf'),'-x509','-newkey','rsa:2048','-nodes','-keyout',str(p/'ca.key'),'-out',str(p/'ca.crt'),'-subj','/CN=nsadmin-test-ca','-days','1')
 for name in ['server','client','peer']:
  run('openssl','req','-newkey','rsa:2048','-nodes','-keyout',str(p/(name+'.key')),'-out',str(p/(name+'.csr')),'-subj',('/O=nsadmin-fixture' if name=='client' else '/CN='+('dnsmanager-etcd-peer' if name=='peer' else name)))
  ext=p/(name+'.ext');ext.write_text('subjectAltName=IP:127.0.0.1,'+','.join('DNS:'+n for n in NAMES)+'\nextendedKeyUsage=serverAuth,clientAuth\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
  run('openssl','x509','-req','-in',str(p/(name+'.csr')),'-CA',str(p/'ca.crt'),'-CAkey',str(p/'ca.key'),'-CAcreateserial','-out',str(p/(name+'.crt')),'-days','1','-extfile',str(ext))
 for role in ['worker','publisher']:(p/(role+'.json')).write_text(json.dumps({'name':role,'password':'fixture-'+role}))
 context=ssl.create_default_context(cafile=str(p/'ca.crt'));context.load_cert_chain(str(p/'client.crt'),str(p/'client.key'))
 def post(path,body,token=None):
  headers={'Content-Type':'application/json'}
  if token:headers['Authorization']=token
  req=urllib.request.Request('https://127.0.0.1:'+str(PORTS[0])+'/v3/'+path,data=json.dumps(body).encode(),headers=headers)
  with urllib.request.urlopen(req,context=context,timeout=5) as res:return json.load(res)
 run('docker','network','create',PREFIX)
 try:
  initial=','.join(n+'=https://'+n+':2380' for n in NAMES)
  for name,port in zip(NAMES,PORTS):
   repo=ROOT.parent/'repository' if (ROOT.parent/'repository').exists() else ROOT.parents[3]
   config=(repo/'contrib/dnsmanager/deploy/etcd.yaml.template').read_text().replace('<inventory-id>',name).replace('<local-address>',name).replace('/var/lib/dnsmanager-etcd','/data').replace('/etc/multitel/nsadmin-coordination/','/tls/').replace('client-ca.crt','ca.crt').replace('peer-ca.crt','ca.crt')
   config=re.sub(r"^listen-client-urls:.*$","listen-client-urls: 'https://0.0.0.0:2379'",config,flags=re.M)
   config=re.sub(r"^listen-peer-urls:.*$","listen-peer-urls: 'https://0.0.0.0:2380'",config,flags=re.M)
   config=re.sub(r"^initial-cluster:.*$","initial-cluster: '"+initial+"'",config,flags=re.M)
   (p/(name+'.yaml')).write_text(config)
   run('docker','run','-d','--name',name,'--user','0','--network',PREFIX,'-p',f'127.0.0.1:{port}:2379','-v',d+':/tls:ro',IMAGE,'/usr/local/bin/etcd','--config-file','/tls/'+name+'.yaml')
  for i in range(60):
   try:post('kv/range',{'key':enc('test')});break
   except Exception:
    if i==59:raise
    time.sleep(.3)
  post('auth/user/add',{'name':'root','password':'fixture-root'});post('auth/role/add',{'name':'root'});post('auth/user/grant',{'user':'root','role':'root'})
  prefix='/multitel/nsadmin/dnssec/v1/'
  for role,perm in [('worker','READWRITE'),('publisher','READ')]:
   post('auth/user/add',{'name':role,'password':'fixture-'+role});post('auth/role/add',{'name':role});post('auth/role/grant',{'name':role,'perm':{'permType':perm,'key':enc(prefix),'range_end':enc(prefix[:-1]+chr(ord(prefix[-1])+1))}});post('auth/user/grant',{'user':role,'role':role})
  post('auth/enable',{})
  config={'endpoints':['https://127.0.0.1:'+str(v) for v in PORTS],'namespace':prefix,'caFile':str(p/'ca.crt'),'certFile':str(p/'client.crt'),'keyFile':str(p/'client.key'),'authFile':str(p/'worker.json'),'nodeId':'fixture','ttl':3,'names':NAMES,'publisherAuth':str(p/'publisher.json')}
  env={**os.environ,'NSADMIN_FIXTURE':json.dumps(config)}
  result=subprocess.run(['node',str(ROOT/'coordinator.integration.mjs')],env=env,text=True,capture_output=True,timeout=180)
  (ROOT/'coordinator-results.log').write_text(result.stdout+result.stderr)
  if result.returncode:raise RuntimeError(result.stdout+result.stderr)
  print(result.stdout,flush=True)
 finally:
  for name in NAMES:
   log=subprocess.run(['docker','logs',name],capture_output=True,text=True)
   (ROOT/(name+'.log')).write_text(log.stdout+log.stderr)
   subprocess.run(['docker','rm','-f',name],capture_output=True)
  subprocess.run(['docker','network','rm',PREFIX],capture_output=True)
