"""Apply one explicitly approved ID-alignment plan on its production host."""
import fcntl
import json
import pathlib
import re
import subprocess
import sys
import time
from catalog_alignment import TABLES, digest, sql


def mysql(statement):
    result = subprocess.run(['mysql', '--batch', '--raw', '--skip-column-names', "--init-command=SET time_zone='+00:00'"],
                            input=statement, capture_output=True, text=True, timeout=180)
    if result.returncode:
        number = re.search(r'ERROR (\d+)', result.stderr)
        raise RuntimeError('MySQL alignment failed' + (' (error ' + number[1] + ')' if number else ''))
    return result.stdout.splitlines()


def export():
    query = ['SET TRANSACTION READ ONLY; START TRANSACTION WITH CONSISTENT SNAPSHOT;']
    for table in TABLES:
        columns = mysql("SELECT COLUMN_NAME FROM information_schema.columns WHERE TABLE_SCHEMA='did' AND TABLE_NAME='" + table + "' ORDER BY ORDINAL_POSITION")
        if not columns or any(not re.fullmatch('[A-Za-z0-9_]+', column) for column in columns):
            raise RuntimeError('Unexpected catalog schema')
        fields = ','.join("'" + column + "',`" + column + '`' for column in columns)
        query.append("SELECT JSON_OBJECT('table','" + table + "','row',JSON_OBJECT(" + fields + ")) FROM did." + table + ' ORDER BY id;')
    query.append('COMMIT;')
    out = {table: [] for table in TABLES}
    for line in mysql('\n'.join(query)):
        row = json.loads(line)
        out[row['table']].append(row['row'])
    for row in out['cloudflare_zones']:
        row.setdefault('favorite', 0)
    return out


def main():
    request = json.load(sys.stdin)
    root = pathlib.Path(request['receiptRoot']).resolve()
    if not root.is_relative_to('/var/lib/multitel-install/nsadmin'):
        raise RuntimeError('Invalid receipt location')
    if request.get('approval') != 'Dan: corrected local-ID alignment and serial rollout':
        raise RuntimeError('Explicit migration approval required')
    plan = request['plan']
    if digest(plan['before']) != plan['beforeDigest'] or digest(plan['desired']) != plan['afterDigest']:
        raise RuntimeError('Alignment plan checksum differs')
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    receipt = root / 'catalog-alignment-receipt.json'
    if receipt.exists():
        raise RuntimeError('Existing alignment receipt requires reconciliation')
    lock = open('/var/lock/my-multi-tel-deploy.lock', 'a+')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    state = {'state': 'running', 'startedAt': time.time(), 'lockReleased': False, 'summary': plan['summary']}
    try:
        current = export()
        if digest(current) != plan['beforeDigest']:
            raise RuntimeError('Catalog changed after approval; no migration performed')
        backup = root / 'catalog-alignment-before.json'
        backup.write_text(json.dumps(current))
        backup.chmod(0o600)
        state.update(backup=str(backup), beforeDigest=digest(current))
        if current != plan['desired']:
            columns = mysql("SELECT COLUMN_NAME FROM information_schema.columns WHERE TABLE_SCHEMA='did' AND TABLE_NAME='cloudflare_zones'")
            if 'favorite' not in columns:
                mysql('SET SESSION sql_log_bin=0; ALTER TABLE did.cloudflare_zones ADD COLUMN favorite TINYINT(1) NOT NULL DEFAULT 0;')
            mysql(sql(plan))
        after = export()
        if digest(after) != plan['afterDigest']:
            raise RuntimeError('Alignment postimage differs; preserve receipt for reconciliation')
        state.update(state='succeeded', afterDigest=digest(after), endedAt=time.time())
    except Exception as error:
        state.update(state='failed', error=str(error), endedAt=time.time())
        raise
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        state['lockReleased'] = True
        receipt.write_text(json.dumps(state, indent=2) + '\n')
        receipt.chmod(0o600)
    print(json.dumps(state))


if __name__ == '__main__':
    main()
