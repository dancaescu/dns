"""Pure reconciliation planner. Full production rows stay on production hosts.

This module produces operations; it does not connect to a database or apply them.
"""
import copy, hashlib, json

def digest(row):
    return hashlib.sha256(json.dumps(row,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def plan(primary, peer, table):
    if table not in {'cloudflare_zones','cloudflare_records'}:
        raise ValueError('Unapproved table')
    a={str(r['id']):copy.deepcopy(r) for r in primary}
    b={str(r['id']):copy.deepcopy(r) for r in peer}
    if len(a)!=len(primary) or len(b)!=len(peer):raise ValueError('Duplicate primary key')
    identity='cf_zone_id' if table=='cloudflare_zones' else 'cf_record_id'
    if table=='cloudflare_zones':
        left_identity={row[identity]:key for key,row in a.items()}
        right_identity={row[identity]:key for key,row in b.items()}
        if len(left_identity)!=len(a) or len(right_identity)!=len(b):
            raise ValueError('Duplicate provider identity')
        if any(left_identity[value]!=right_identity[value] for value in left_identity.keys()&right_identity.keys()):
            raise ValueError('Provider identity has different local IDs; explicit ID alignment is required')
    operations={'primary':[],'peer':[]}
    for key in sorted(a.keys()|b.keys(),key=int):
        left,right=a.get(key),b.get(key)
        if left is None:
            row=copy.deepcopy(right)
            if table=='cloudflare_zones':row.setdefault('favorite',0)
            operations['primary'].append({'action':'insert','id':key,'before':None,'after':row})
        elif right is None:
            operations['peer'].append({'action':'insert','id':key,'before':None,'after':left})
        else:
            if left.get(identity)!=right.get(identity):raise ValueError('Conflicting provider identity: '+key)
            desired=copy.deepcopy(left)
            current=copy.deepcopy(right)
            if table=='cloudflare_zones':current.setdefault('favorite',0)
            if table=='cloudflare_records' and desired!=current:
                raise ValueError('Unreviewed overlapping record difference: '+key)
            if desired!=current:
                # Zone changes must be restricted to the reviewed state/metadata.
                allowed={'status','deleted_at','updated_at','last_synced','favorite'}
                differences={k for k in desired.keys()|current.keys() if desired.get(k)!=current.get(k)}
                if not differences<=allowed:raise ValueError('Unreviewed zone-field difference: '+key)
                operations['peer'].append({'action':'update','id':key,'before':digest(right),'after':desired})
    return operations

def verify_preimage(operation, current):
    if operation['action']=='insert':
        if current is not None:raise ValueError('Insert preimage changed')
    elif current is None or digest(current)!=operation['before']:
        raise ValueError('Update preimage changed')
