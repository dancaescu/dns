"""Run only on production hosts; emits data only for the protected controller.

Actions are explicitly selected. The default/read action never changes rows.
"""
import fcntl, hashlib, json, pathlib, re, subprocess, sys, time

TABLES=('cloudflare_zones','cloudflare_records')
request=json.load(sys.stdin)
def mysql(sql):
    p=subprocess.run(['mysql','--binary-mode','--batch','--raw','--skip-column-names',"--init-command=SET time_zone='+00:00'"],input=sql,capture_output=True,text=True,timeout=120)
    if p.returncode:
        code=re.search(r'ERROR (\d+)',p.stderr)
        raise RuntimeError('MySQL operation failed'+(' (error '+code.group(1)+')' if code else ''))
    return p.stdout.splitlines()
def schema(table):
    return mysql("SELECT COLUMN_NAME FROM information_schema.columns WHERE TABLE_SCHEMA='did' AND TABLE_NAME='"+table+"' ORDER BY ORDINAL_POSITION;")
def export():
    statements=['SET TRANSACTION READ ONLY; START TRANSACTION WITH CONSISTENT SNAPSHOT;']
    for table in TABLES:
        cols=schema(table)
        if any(not re.fullmatch('[A-Za-z0-9_]+',c) for c in cols):raise RuntimeError('Unexpected column name')
        fields=','.join("'"+c+"',`"+c+'`' for c in cols)
        statements.append("SELECT JSON_OBJECT('table','"+table+"','row',JSON_OBJECT("+fields+")) FROM did.`"+table+"` ORDER BY id;")
    statements.append('COMMIT;');out={t:[] for t in TABLES}
    for line in mysql('\n'.join(statements)):
        value=json.loads(line);out[value['table']].append(value['row'])
    return out
def normalize(data):
    out=json.loads(json.dumps(data))
    for row in out['cloudflare_zones']:row.setdefault('favorite',0)
    return out
def digest(data):return hashlib.sha256(json.dumps(normalize(data),sort_keys=True,separators=(',',':')).encode()).hexdigest()
def literal(value):
    if value is None:return 'NULL'
    if isinstance(value,bool):return '1' if value else '0'
    if isinstance(value,int):return str(value)
    if isinstance(value,float):raise RuntimeError('Unexpected floating-point catalog field')
    if not isinstance(value,str):raise RuntimeError('Unexpected structured catalog field')
    return "CONVERT(UNHEX('"+value.encode().hex()+"') USING utf8mb4)"
if request.get('action')=='export':
    data=export();print(json.dumps({'data':data,'digest':digest(data)}));sys.exit(0)
if request.get('action')!='apply':raise RuntimeError('Explicit action required')
root=pathlib.Path(request['receiptRoot']).resolve()
base=pathlib.Path('/var/lib/multitel-install/nsadmin')
if root==base or not root.is_relative_to(base):raise RuntimeError('Invalid receipt root')
root.mkdir(parents=True,exist_ok=True,mode=0o700)
receipt=root/'catalog-receipt.json'
if receipt.exists():raise RuntimeError('Existing reconciliation receipt requires inspection')
lock=open('/var/lock/my-multi-tel-deploy.lock','a+');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
state={'state':'running','startedAt':time.time(),'lockReleased':False}
try:
    before=export()
    if digest(before)!=request['expectedDigest']:raise RuntimeError('Catalog changed since reviewed snapshot')
    backup=root/'catalog-before.json';backup.write_text(json.dumps(before,separators=(',',':')));backup.chmod(0o600)
    state.update(beforeDigest=digest(before),backup=str(backup))
    for table in TABLES:
        existing={str(row['id']):row for row in normalize(before)[table]}
        desired={str(row['id']):row for row in request['canonical'][table]}
        if len(desired)!=len(request['canonical'][table]) or not existing.keys()<=desired.keys():
            raise RuntimeError('Canonical catalog would lose or duplicate an existing row')
        identity='cf_zone_id' if table=='cloudflare_zones' else 'cf_record_id'
        allowed={'status','deleted_at','updated_at','last_synced','favorite'} if table=='cloudflare_zones' else set()
        for key,old in existing.items():
            new=desired[key]
            if old.get(identity)!=new.get(identity):raise RuntimeError('Provider identity changed')
            changed={k for k in old.keys()|new.keys() if old.get(k)!=new.get(k)}
            if not changed<=allowed:raise RuntimeError('Unreviewed catalog field changed')
    if 'favorite' not in schema('cloudflare_zones'):
        mysql('SET SESSION sql_log_bin=0; ALTER TABLE did.cloudflare_zones ADD COLUMN favorite TINYINT(1) NOT NULL DEFAULT 0;')
    # Explicit LOCK TABLES makes the full preimage check and conditional changes
    # atomic with respect to concurrent application/replication writes on this host.
    # Table contents are small and the generated transaction is bounded.
    statements=['SET SESSION sql_log_bin=0; SET autocommit=0; LOCK TABLES did.cloudflare_zones WRITE, did.cloudflare_records WRITE;']
    # Recheck under the exclusive local table locks in the same mysql session.
    # Build SQL guards from every reviewed current row rather than trusting an
    # earlier unlocked read. A mismatch deliberately raises an SQL error before DML.
    statements.append('SET @nsadmin_ok=1;')
    for table in TABLES:
        current={str(r['id']):r for r in normalize(before)[table]}
        target=request['canonical'][table]
        for row in target:
            key=str(row['id']);old=current.get(key)
            cols=list(row)
            if any(not re.fullmatch('[A-Za-z0-9_]+',c) for c in cols):raise RuntimeError('Unexpected column')
            if old is None:
                statements.append(f"SET @nsadmin_ok=@nsadmin_ok AND NOT EXISTS(SELECT 1 FROM did.`{table}` WHERE id={int(key)});")
            else:
                tests=' AND '.join('`'+c+'` <=> '+literal(v) for c,v in old.items())
                statements.append(f"SET @nsadmin_ok=@nsadmin_ok AND EXISTS(SELECT 1 FROM did.`{table}` WHERE id={int(key)} AND {tests});")
        statements.append(f'SET @nsadmin_ok=@nsadmin_ok AND ((SELECT COUNT(*) FROM did.`{table}`)={len(current)});')
    statements.append("SET @nsadmin_guard=IF(@nsadmin_ok,'SELECT 1','SELECT nsadmin_catalog_preimage_changed FROM did.cloudflare_zones'); PREPARE nsadmin_guard FROM @nsadmin_guard; EXECUTE nsadmin_guard; DEALLOCATE PREPARE nsadmin_guard;")
    changes={'insert':0,'update':0}
    for table in TABLES:
        current={str(r['id']):r for r in normalize(before)[table]}
        for row in request['canonical'][table]:
            old=current.get(str(row['id']))
            if old==row:continue
            if old is None:
                statements.append('INSERT INTO did.`'+table+'` ('+','.join('`'+c+'`' for c in row)+') VALUES ('+','.join(literal(v) for v in row.values())+');');changes['insert']+=1
            else:
                statements.append('UPDATE did.`'+table+'` SET '+','.join('`'+c+'`='+literal(v) for c,v in row.items() if c!='id')+' WHERE id='+str(int(row['id']))+';');changes['update']+=1
    statements.extend(['COMMIT; UNLOCK TABLES;'])
    mysql('\n'.join(statements))
    after=export()
    if digest(after)!=digest(request['canonical']):raise RuntimeError('Catalog postimage differs')
    state.update(state='succeeded',endedAt=time.time(),afterDigest=digest(after),changes=changes)
except Exception as error:
    state.update(state='failed',endedAt=time.time(),error=str(error));raise
finally:
    fcntl.flock(lock,fcntl.LOCK_UN);state['lockReleased']=True
    receipt.write_text(json.dumps(state,indent=2)+'\n');receipt.chmod(0o600)
print(json.dumps(state))
