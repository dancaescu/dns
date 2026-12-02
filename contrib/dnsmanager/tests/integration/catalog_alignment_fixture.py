import pathlib,sys,json,subprocess,time
sys.path.insert(0,str(pathlib.Path(__file__).parents[2]/'deploy/catalog'))
from catalog_alignment import prepare,sql
from test_catalog_alignment import fixtures
NAME='nsadmin-id-alignment-proof'
def run(*args,input=None,check=True):
 result=subprocess.run(args,input=input,capture_output=True,text=True)
 if check and result.returncode:
  print(result.stderr,flush=True);result.check_returncode()
 return result
def query(text,check=True):return run('docker','exec','-i',NAME,'mysql','-uroot','-pfixture','-N','--raw',input=text,check=check)
p,q=fixtures()
for dataset in [p,q]:
 for rows in dataset.values():
  for row in rows:row['updated_at']='2020-01-01 00:00:00.000000'
plan=prepare(p,q);checks=[]
def reset():
 query('''DROP DATABASE IF EXISTS did;CREATE DATABASE did;USE did;
 CREATE TABLE cloudflare_zones(id INT PRIMARY KEY,cf_zone_id VARCHAR(50) UNIQUE,name VARCHAR(50),status VARCHAR(20),favorite INT,created_at VARCHAR(50),updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP);
 CREATE TABLE cloudflare_records(id INT PRIMARY KEY,zone_id INT,cf_record_id VARCHAR(50),content VARCHAR(50),created_at VARCHAR(50),updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,UNIQUE(zone_id,cf_record_id),FOREIGN KEY(zone_id) REFERENCES cloudflare_zones(id));
 CREATE TABLE cloudflare_load_balancers(id INT PRIMARY KEY,zone_id INT,description VARCHAR(50),updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,FOREIGN KEY(zone_id) REFERENCES cloudflare_zones(id));''')
 from catalog_alignment import literal
 for table,rows in q.items():
  for row in rows:query('INSERT INTO did.'+table+' ('+','.join(row)+') VALUES ('+','.join(literal(v) for v in row.values())+');')
def rows():
 result={}
 for table in q:
  keys=list(q[table][0]);fields=','.join("'"+k+"',"+k for k in keys)
  result[table]=[json.loads(x) for x in query('SELECT JSON_OBJECT('+fields+') FROM did.'+table+' ORDER BY id;').stdout.splitlines()]
 return result
try:
 run('docker','run','-d','--name',NAME,'-e','MYSQL_ROOT_PASSWORD=fixture','-v',str(pathlib.Path(__file__).parents[2]/'deploy/catalog')+':/app:ro','nsadmin-catalog-test:python','--server-id=9191','--log-bin=binlog','--gtid-mode=ON','--enforce-gtid-consistency=ON')
 for _ in range(100):
  if query('SELECT 1;',check=False).returncode==0:break
  time.sleep(.5)
 reset();before=query('SELECT @@GLOBAL.gtid_executed;').stdout
 query(sql(plan));after=rows();assert after==plan['desired'];checks.append('IDs, references and history preserved with canonical content')
 assert query('SELECT @@GLOBAL.gtid_executed;').stdout==before;checks.append('Local ID alignment does not enter the replication binlog')
 assert 'DELETE FROM' not in sql(plan).upper();checks.append('No physical record deletions')
 reset();query("UPDATE did.cloudflare_records SET content='drift' WHERE id=2;");before=rows()
 assert query(sql(plan),check=False).returncode!=0;assert rows()==before;checks.append('Concurrent content change rejected before ID changes')
 reset();before=rows();broken=sql(plan).replace('COMMIT;',"INSERT INTO did.cloudflare_zones(id,cf_zone_id) VALUES(999,'zone-a'); COMMIT;")
 assert query(broken,check=False).returncode!=0;assert rows()==before;checks.append('Failure after ID updates rolls the complete transaction back')
 run('docker','exec',NAME,'mkdir','-p','/run/lock')
 run('docker','exec','-i',NAME,'sh','-c','umask 077; cat > /root/.my.cnf',input='[client]\nuser=root\npassword=fixture\n')
 request={'receiptRoot':'/var/lib/multitel-install/nsadmin/fixture','approval':'Dan: corrected local-ID alignment and serial rollout','plan':plan}
 result=run('docker','exec','-i',NAME,'python3','/app/catalog_alignment_remote.py',input=json.dumps(request))
 assert json.loads(result.stdout)['state']=='succeeded';assert rows()==plan['desired'];checks.append('Full guarded production wrapper applies and verifies the intended postimage')
 print(json.dumps({'passed':len(checks),'checks':checks},indent=2))
finally:run('docker','rm','-f',NAME,check=False)
