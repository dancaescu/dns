import pathlib,subprocess,time
R=pathlib.Path(__file__).parent
P=R.parents[3]
def run(*a):return subprocess.run(a,check=True,capture_output=True,text=True).stdout
run('docker','network','create','nsadmin-mysql-proof')
try:
 run('docker','run','-d','--name','nsadmin-mysql-proof','--network','nsadmin-mysql-proof','-e','MYSQL_ROOT_PASSWORD=fixture','mysql:8.4','--log-bin=binlog','--server-id=9001','--gtid-mode=ON','--enforce-gtid-consistency=ON','--restrict-fk-on-non-standard-key=OFF')
 for i in range(80):
  p=subprocess.run(['docker','exec','nsadmin-mysql-proof','mysql','--host=127.0.0.1','-uroot','-pfixture','-e','SELECT @@GLOBAL.gtid_executed'],capture_output=True)
  if p.returncode==0:break
  time.sleep(.5)
 result=subprocess.run(['docker','run','--rm','--network','nsadmin-mysql-proof','--platform','linux/amd64','-v',str(P)+'/contrib/dnsmanager:/app:ro','-v',str(P)+':/source:ro','-v',str(R)+':/validation', 'nsadmin-native:qualification','node','/validation/publisher.integration.mjs'],capture_output=True,text=True,timeout=300)
 (R/'publisher-results.log').write_text(result.stdout+result.stderr)
 print(result.stdout+result.stderr,flush=True)
 if result.returncode:raise RuntimeError('Publisher integration failed')
finally:
 subprocess.run(['docker','rm','-f','nsadmin-mysql-proof'],capture_output=True)
 subprocess.run(['docker','network','rm','nsadmin-mysql-proof'],capture_output=True)
