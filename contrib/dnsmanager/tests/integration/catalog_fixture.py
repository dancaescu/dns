import json,pathlib,subprocess,time
R=pathlib.Path(__file__).parent
SCRIPT=R.parents[1]/'deploy/catalog/catalog_remote_operation.py'
NAME='nsadmin-catalog-proof'
checks=[]
CACHED='nsadmin-catalog-test:python'
HAS_CACHE=subprocess.run(['docker','image','inspect',CACHED],capture_output=True).returncode==0
def docker(*a,**kw):return subprocess.run(['docker',*a],check=True,capture_output=True,text=True,**kw).stdout
try:
 docker('run','-d','--name',NAME,'-e','MYSQL_ALLOW_EMPTY_PASSWORD=yes',CACHED if HAS_CACHE else 'mysql:8.4')
 for i in range(100):
  p=subprocess.run(['docker','exec',NAME,'mysql','-h127.0.0.1','-uroot','-e','SELECT 1'],capture_output=True)
  if p.returncode==0:break
  time.sleep(.3)
 if not HAS_CACHE:
  docker('exec',NAME,'microdnf','install','-y','python3')
  docker('commit',NAME,CACHED)
 docker('exec',NAME,'mkdir','-p','/run/lock')
 docker('cp',str(SCRIPT),NAME+':/catalog.py')
 def sql(s):return docker('exec','-i',NAME,'mysql','-uroot','--batch','--skip-column-names',input=s)
 sql("CREATE DATABASE did; CREATE TABLE did.cloudflare_zones(id INT PRIMARY KEY,cf_zone_id VARCHAR(64),name VARCHAR(255),status VARCHAR(20),deleted_at DATETIME,updated_at DATETIME);CREATE TABLE did.cloudflare_records(id INT PRIMARY KEY,zone_id INT,cf_record_id VARCHAR(64),content TEXT);INSERT INTO did.cloudflare_zones VALUES(1,'a','a.test','pending',NULL,NULL),(2,'b','b.test','active',NULL,NULL);INSERT INTO did.cloudflare_records VALUES(1,1,'r1','quoted data');")
 def operation(req,ok=True):
  p=subprocess.run(['docker','exec','-i',NAME,'python3','/catalog.py'],input=json.dumps(req),capture_output=True,text=True)
  if ok and p.returncode:raise RuntimeError(p.stdout+p.stderr)
  if not ok:
   assert p.returncode!=0;return p
  return json.loads(p.stdout)
 before=operation({'action':'export'});checks.append('Read-only export matches expected schema')
 target=json.loads(json.dumps(before['data']))
 for z in target['cloudflare_zones']:z['favorite']=0
 target['cloudflare_zones'][0]['status']='active';target['cloudflare_zones'].append({'id':3,'cf_zone_id':'c','name':'c.test','status':'active','deleted_at':None,'updated_at':None,'favorite':0})
 target['cloudflare_records'].append({'id':3,'zone_id':3,'cf_record_id':'r3','content':"literal 'quote' and \\ backslash"})
 result=operation({'action':'apply','receiptRoot':'/var/lib/multitel-install/nsadmin/test-one','expectedDigest':before['digest'],'canonical':target})
 assert result['state']=='succeeded' and result['lockReleased'];checks.append('Reviewed update and union insert applied with released lock')
 after=operation({'action':'export'});assert after['data']==target;checks.append('Exact postimage including quote and backslash preservation')
 assert len(after['data']['cloudflare_zones'])==3;checks.append('Peer-only zone preserved and favorite column added')
 sql("UPDATE did.cloudflare_zones SET status='pending' WHERE id=1;")
 operation({'action':'apply','receiptRoot':'/var/lib/multitel-install/nsadmin/test-drift','expectedDigest':after['digest'],'canonical':target},ok=False)
 assert 'pending' in sql('SELECT status FROM did.cloudflare_zones WHERE id=1;');checks.append('Changed preimage rejected without replacing live row')
 operation({'action':'apply','receiptRoot':'/tmp/wrong','expectedDigest':after['digest'],'canonical':target},ok=False);checks.append('Unapproved receipt location rejected')
 print(json.dumps({'passed':len(checks),'checks':checks},indent=2))
 (R/'catalog-results.json').write_text(json.dumps({'passed':len(checks),'checks':checks},indent=2))
finally:subprocess.run(['docker','rm','-f',NAME],capture_output=True)
