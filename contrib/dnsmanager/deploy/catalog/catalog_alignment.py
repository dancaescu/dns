"""Prepare an explicit, non-deleting alignment of local Cloudflare IDs.

This module never connects to production. Applying its SQL is a separate,
reviewed migration because local API identifiers can change on a peer.
"""
import copy
import hashlib
import json

TABLES = ('cloudflare_zones', 'cloudflare_records', 'cloudflare_load_balancers')


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def unique(rows, key):
    out = {}
    for row in rows:
        value = key(row)
        if value in out:
            raise ValueError('Duplicate logical identity')
        out[value] = row
    return out


def prepare(primary, peer):
    primary = copy.deepcopy(primary)
    peer = copy.deepcopy(peer)
    for data in [primary, peer]:
        for row in data['cloudflare_zones']:
            row.setdefault('favorite', 0)
    zones = unique(primary['cloudflare_zones'], lambda r: r['cf_zone_id'])
    old_zones = unique(peer['cloudflare_zones'], lambda r: r['cf_zone_id'])
    if not old_zones.keys() <= zones.keys():
        raise ValueError('Peer has a logical zone missing from the reviewed primary')
    zone_map = {r['id']: zones[key]['id'] for key, r in old_zones.items() if r['id'] != zones[key]['id']}
    occupied = {r['id']: key for key, r in old_zones.items()}
    for key, row in zones.items():
        if row['id'] in occupied and occupied[row['id']] != key:
            raise ValueError('Canonical zone ID is occupied by another logical zone')
    primary_zone_ids = {r['id']: r['cf_zone_id'] for r in zones.values()}
    peer_zone_ids = {r['id']: r['cf_zone_id'] for r in old_zones.values()}
    def key(row, zone_ids):
        if not row['cf_record_id']:
            raise ValueError('Pending records require a separate review')
        return zone_ids[row['zone_id']], row['cf_record_id']
    records = unique(primary['cloudflare_records'], lambda r: key(r, primary_zone_ids))
    old_records = unique(peer['cloudflare_records'], lambda r: key(r, peer_zone_ids))
    if not old_records.keys() <= records.keys():
        raise ValueError('Peer has a logical record missing from the reviewed primary')
    record_map = {r['id']: records[k]['id'] for k, r in old_records.items() if r['id'] != records[k]['id']}
    occupied_records = {r['id']: k for k, r in old_records.items()}
    for k, row in records.items():
        if row['id'] in occupied_records and occupied_records[row['id']] != k:
            raise ValueError('Canonical record ID is occupied by another logical record')
    desired = {table: [] for table in TABLES}
    for k, row in zones.items():
        target = copy.deepcopy(row)
        if k in old_zones:
            old = old_zones[k]
            changed = {field for field in old.keys() | row.keys() if old.get(field) != row.get(field)}
            allowed = {'id', 'status', 'deleted_at', 'updated_at', 'last_synced', 'favorite', 'created_at', 'date_created'}
            if not changed <= allowed:
                raise ValueError('Unreviewed zone content differs')
            for field in ['created_at', 'date_created']:
                if field in old:
                    target[field] = old[field]
        desired['cloudflare_zones'].append(target)
    for k, row in records.items():
        if k in old_records:
            target = copy.deepcopy(old_records[k])
            fields = row.keys() | target.keys()
            ignored = {'id', 'zone_id', 'created_at', 'updated_at', 'date_created'}
            if any(row.get(field) != target.get(field) for field in fields - ignored):
                raise ValueError('DNS record content differs; automatic alignment is forbidden')
            target.update(id=row['id'], zone_id=row['zone_id'])
        else:
            target = copy.deepcopy(row)
        desired['cloudflare_records'].append(target)
    for row in peer.get('cloudflare_load_balancers', []):
        target = copy.deepcopy(row)
        target['zone_id'] = zone_map.get(row['zone_id'], row['zone_id'])
        desired['cloudflare_load_balancers'].append(target)
    for table in TABLES:
        desired[table].sort(key=lambda r: r['id'])
        peer.setdefault(table, [])
        peer[table].sort(key=lambda r: r['id'])
    return {'before': peer, 'desired': desired, 'zoneMap': zone_map, 'recordMap': record_map,
            'beforeDigest': digest(peer), 'afterDigest': digest(desired),
            'summary': {'zoneIdsChanged': len(zone_map), 'recordIdsChanged': len(record_map),
                        'zonesInserted': len(zones) - len(old_zones),
                        'recordsInserted': len(records) - len(old_records),
                        'loadBalancerReferencesChanged': sum(r['zone_id'] in zone_map for r in peer['cloudflare_load_balancers']),
                        'physicalDeletes': 0, 'dnsRecordContentChanges': 0}}


def literal(value):
    if value is None:
        return 'NULL'
    if isinstance(value, (int, bool)):
        return str(int(value))
    if not isinstance(value, str):
        raise ValueError('Unexpected catalog field type')
    return "CONVERT(UNHEX('" + value.encode().hex() + "') USING utf8mb4)"


def sql(plan):
    """Caller must back up, compare current digest, and add favorite first."""
    plan = copy.deepcopy(plan)
    for name in ['zoneMap', 'recordMap']:
        plan[name] = {int(old): int(new) for old, new in plan[name].items()}
    statements = ['SET SESSION sql_log_bin=0;', 'SET SESSION foreign_key_checks=0;',
                  'SET autocommit=0;', 'LOCK TABLES ' + ','.join('did.' + t + ' WRITE' for t in TABLES) + ';',
                  'SET @nsadmin_ok=1;']
    for table in TABLES:
        rows = plan['before'][table]
        statements.append(f'SET @nsadmin_ok=@nsadmin_ok AND ((SELECT COUNT(*) FROM did.{table})={len(rows)});')
        for row in rows:
            fields = ' AND '.join('`' + k + '` <=> ' + literal(v) for k, v in row.items())
            statements.append(f'SET @nsadmin_ok=@nsadmin_ok AND EXISTS(SELECT 1 FROM did.{table} WHERE {fields});')
    def guard(name):
        statements.append("SET @guard=IF(@nsadmin_ok,'SELECT 1','SELECT " + name + " FROM did.cloudflare_zones'); PREPARE ng FROM @guard; EXECUTE ng; DEALLOCATE PREPARE ng;")
    guard('nsadmin_preimage_changed')
    def keep_timestamp(table):
        rows = plan['before'][table]
        return ',updated_at=updated_at' if rows and 'updated_at' in rows[0] else ''
    # Updating the child and parent identifiers is one local transaction. The
    # caller retains exclusive table locks; foreign-key integrity is checked
    # explicitly before COMMIT because these legacy FKs lack ON UPDATE CASCADE.
    for old, new in plan['zoneMap'].items():
        for table in ['cloudflare_records', 'cloudflare_load_balancers']:
            statements.append(f'UPDATE did.{table} SET zone_id={new}{keep_timestamp(table)} WHERE zone_id={old};')
        statements.append(f'UPDATE did.cloudflare_zones SET id={new}{keep_timestamp("cloudflare_zones")} WHERE id={old};')
    for old, new in plan['recordMap'].items():
        statements.append(f'UPDATE did.cloudflare_records SET id={new}{keep_timestamp("cloudflare_records")} WHERE id={old};')
    for table in TABLES:
        current = {}
        for original in plan['before'][table]:
            row = copy.deepcopy(original)
            if table == 'cloudflare_zones':
                row['id'] = plan['zoneMap'].get(row['id'], row['id'])
            else:
                row['zone_id'] = plan['zoneMap'].get(row['zone_id'], row['zone_id'])
                if table == 'cloudflare_records':
                    row['id'] = plan['recordMap'].get(row['id'], row['id'])
            current[row['id']] = row
        for row in plan['desired'][table]:
            if row['id'] not in current:
                statements.append(f'INSERT INTO did.{table} (' + ','.join('`' + c + '`' for c in row) + ') VALUES (' + ','.join(literal(v) for v in row.values()) + ');')
            elif row != current[row['id']]:
                statements.append(f'UPDATE did.{table} SET ' + ','.join('`' + c + '`=' + literal(v) for c, v in row.items() if c != 'id') + ' WHERE id=' + str(row['id']) + ';')
    for table in ['cloudflare_records', 'cloudflare_load_balancers']:
        statements.append(f'SET @nsadmin_ok=@nsadmin_ok AND NOT EXISTS(SELECT 1 FROM did.{table} LEFT JOIN did.cloudflare_zones ON did.{table}.zone_id=did.cloudflare_zones.id WHERE did.cloudflare_zones.id IS NULL);')
    guard('nsadmin_foreign_key_failure')
    statements.extend(['COMMIT;', 'UNLOCK TABLES;', 'SET SESSION foreign_key_checks=1;'])
    return '\n'.join(statements)
