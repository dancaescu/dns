#!/usr/bin/env python3
"""BIND-backed key generation and zone signing. Input is private JSON on stdin.

Private key files exist only in a mode-0700 temporary directory. No input or
private-key material is printed on failures. Successful signing output is public.
"""
import base64, datetime, hashlib, json, os, pathlib, re, secrets, signal, subprocess, sys, tempfile
import dns.dnssec, dns.name, dns.rdata, dns.rdatatype, dns.zone

ALGORITHMS={8:'RSASHA256',10:'RSASHA512',13:'ECDSAP256SHA256',14:'ECDSAP384SHA384',15:'ED25519',16:'ED448'}
BIND=pathlib.Path(os.environ.get('DNSMANAGER_BIND_BIN','/usr/bin'))
active_child=None

def interrupted(signum, frame):
    # Unwind subprocess.run and TemporaryDirectory on worker lease loss too.
    if active_child is not None and active_child.poll() is None:
        active_child.kill()
    raise InterruptedError('Signing stopped')

signal.signal(signal.SIGTERM,interrupted)
signal.signal(signal.SIGINT,interrupted)

def origin_name(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,253}\.?',value):raise ValueError('Invalid origin')
    name=dns.name.from_text(value)
    if name==dns.name.root:raise ValueError('Root signing is unsupported')
    return name

def run(tool,args,cwd):
    global active_child
    p=subprocess.Popen([str(BIND/tool),*args],cwd=cwd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    active_child=p
    try:
        stdout,stderr=p.communicate(timeout=100)
        if p.returncode:raise RuntimeError(tool+' rejected the zone or keys')
        return stdout.decode()
    finally:
        if p.poll() is None:p.kill()
        p.wait()
        active_child=None

def key_rdata(key):
    return dns.rdata.from_text('IN','DNSKEY',f"{int(key['flags'])} 3 {int(key['algorithm'])} {key['public_key']}")

def keygen(request,work):
    origin=origin_name(request['origin']);algorithm=int(request['algorithm'])
    if algorithm not in ALGORITHMS:raise ValueError('Unsupported algorithm')
    args=['-q','-a',ALGORITHMS[algorithm],'-n','ZONE','-K',str(work)]
    if algorithm in (8,10):
        size=int(request.get('keySize') or 2048)
        if size<2048 or size>4096:raise ValueError('RSA key size is outside supported limits')
        args+=['-b',str(size)]
    if request['isKsk']:args+=['-f','KSK']
    args.append(origin.to_text())
    stem=run('dnssec-keygen',args,work).strip()
    if not re.fullmatch(r'K[A-Za-z0-9_.+-]+',stem):raise ValueError('Invalid key output')
    keyfile=work/(stem+'.key');private=work/(stem+'.private')
    zone=dns.zone.from_text('$TTL 3600\n'+keyfile.read_text(),origin=origin,relativize=False,check_origin=False)
    data=zone.get_rdataset(origin,'DNSKEY')[0]
    return {'keyTag':dns.dnssec.key_id(data),'flags':data.flags,'algorithm':data.algorithm,
            'publicKey':base64.b64encode(data.key).decode(),'privateKey':private.read_text()}

def owner_name(value,origin):
    text=str(value or '@')
    if text in ('@','',origin.to_text(),origin.to_text().rstrip('.')):return origin
    if text.endswith('.'+origin.to_text().rstrip('.')):text+='.'
    name=dns.name.from_text(text,origin)
    if not name.is_subdomain(origin):raise ValueError('Record owner is outside its zone')
    return name

def bitmap(windows):
    return base64.b64encode(b''.join(bytes([w,len(bits)])+bits for w,bits in windows)).decode()

def canonical_key(name):
    return b''.join(label.lower()+b'\0' for label in reversed(name.labels[:-1])).hex()

def unsigned_zone(request,work):
    soa=request['soa'];config=request['config'];origin=origin_name(soa['origin'])
    zone=dns.zone.Zone(origin,relativize=False)
    ttl=int(soa.get('ttl') or 3600)
    ns=dns.name.from_text(soa['ns'],origin).to_text();mbox=dns.name.from_text(soa['mbox'],origin).to_text()
    soa_text=f"{ns} {mbox} {int(soa['serial'])} {int(soa['refresh'])} {int(soa['retry'])} {int(soa['expire'])} {int(soa['minimum'])}"
    with zone.writer() as txn:
        txn.add(origin,ttl,dns.rdata.from_text('IN','SOA',soa_text,origin=origin))
        for row in request['records']:
            kind=str(row['type']).upper()
            if kind in ('SOA','DNSKEY','RRSIG','NSEC','NSEC3','NSEC3PARAM'):continue
            text=str(row['data']);aux=int(row.get('aux') or 0)
            if kind=='MX':text=f'{aux} {text}'
            elif kind=='SRV' and len(text.split())==3:text=f'{aux} {text}'
            elif kind=='TXT' and not text.lstrip().startswith('"'):text=json.dumps(text,ensure_ascii=False)
            elif kind=='CAA' and not text.split()[0].isdigit():text=f'{aux} {text}'
            data=dns.rdata.from_text('IN',kind,text,origin=origin,relativize=False)
            txn.add(owner_name(row['name'],origin),int(row.get('ttl') or ttl),data)
        for key in request['keys']:
            data=key_rdata(key);txn.add(origin,ttl,data)
            if key.get('privateKey'):
                stem='K'+origin.to_text()+f"+{data.algorithm:03d}+{dns.dnssec.key_id(data):05d}"
                (work/(stem+'.key')).write_text(f'{origin} {ttl} IN DNSKEY {data.to_text()}\n')
                private=work/(stem+'.private');private.write_text(key['privateKey']);private.chmod(0o600)
    return zone,origin,config

def sign(request,work):
    zone,origin,config=unsigned_zone(request,work)
    input_file=work/'unsigned.zone';signed_file=work/'signed.zone'
    input_file.write_text(zone.to_text(relativize=False))
    now=datetime.datetime.now(datetime.timezone.utc)
    validity=int(config.get('signature_validity') or 2592000)
    if not 3600<=validity<=31536000:raise ValueError('Invalid signature lifetime')
    start=(now-datetime.timedelta(minutes=5)).strftime('%Y%m%d%H%M%S')
    end=(now+datetime.timedelta(seconds=validity)).strftime('%Y%m%d%H%M%S')
    args=['-S','-n','1','-K',str(work),'-o',origin.to_text(),'-s',start,'-e',end,'-f',str(signed_file)]
    if any(k.get('key_type')=='CSK' for k in request['keys']):args+=['-z']
    if config.get('nsec_mode')=='NSEC3':
        salt=config.get('nsec3_salt') or secrets.token_hex(int(config.get('nsec3_salt_length') or 8))
        if not re.fullmatch(r'[a-fA-F0-9]{0,64}',salt):raise ValueError('Invalid NSEC3 salt')
        iterations=int(config.get('nsec3_iterations') or 0)
        if iterations<0 or iterations>150:raise ValueError('Invalid NSEC3 iteration count')
        args+=['-3',salt or '-','-H',str(iterations)]
    args.append(str(input_file));run('dnssec-signzone',args,work)
    verify_args=['-o',origin.to_text()]
    if any(k.get('key_type')=='CSK' for k in request['keys']):verify_args+=['-z']
    run('dnssec-verify',verify_args+[str(signed_file)],work)
    signed=dns.zone.from_file(str(signed_file),origin=origin,relativize=False)
    return snapshot(signed,origin,signed_file.read_text())

def snapshot(signed,origin,zone_text):
    signatures=[];nsec=[];nsec3=[];wire_records=[]
    for name,node in signed.nodes.items():
        for dataset in node.rdatasets:
            if dataset.rdtype in (dns.rdatatype.DNSKEY,dns.rdatatype.NSEC,dns.rdatatype.NSEC3,dns.rdatatype.NSEC3PARAM):
                for data in dataset:
                    wire_records.append({'name':name.canonicalize().to_text(),'type':dataset.rdtype,'ttl':dataset.ttl,
                      'wire':base64.b64encode(data.to_wire(origin=origin)).decode(),
                      'key':name.labels[0].upper().hex() if dataset.rdtype==dns.rdatatype.NSEC3 else canonical_key(name)})
            if dataset.rdtype==dns.rdatatype.RRSIG:
                for data in dataset:
                    covered=node.get_rdataset(1,data.type_covered)
                    digest=hashlib.sha256(b''.join(sorted(v.to_digestable(origin) for v in covered))).hexdigest()
                    signatures.append({'name':name.to_text(),'type':dns.rdatatype.to_text(data.type_covered),
                      'wire':base64.b64encode(data.to_wire(origin=origin)).decode(),'keyTag':data.key_tag,
                      'algorithm':data.algorithm,'labels':data.labels,'ttl':data.original_ttl,
                      'expiration':data.expiration,'inception':data.inception,'rrsetHash':digest})
            elif dataset.rdtype==dns.rdatatype.NSEC:
                for data in dataset:nsec.append({'name':name.to_text(),'next':data.next.to_text(),'bitmap':bitmap(data.windows),'ttl':dataset.ttl})
            elif dataset.rdtype==dns.rdatatype.NSEC3:
                for data in dataset:nsec3.append({'name':name.labels[0].decode(),'next':base64.b32hexencode(data.next).decode().rstrip('='),
                  'bitmap':bitmap(data.windows),'ttl':dataset.ttl,'algorithm':data.algorithm,'flags':data.flags,
                  'iterations':data.iterations,'salt':data.salt.hex().upper()})
    if not signatures:raise ValueError('No validated signatures generated')
    signatures.sort(key=lambda r:(r['name'],r['type'],r['keyTag']))
    nsec.sort(key=lambda r:r['name']);nsec3.sort(key=lambda r:r['name'])
    wire_records.sort(key=lambda r:(r['name'],r['type'],r['wire']))
    return {'origin':origin.to_text(),'signatures':signatures,'nsec':nsec,'nsec3':nsec3,'wireRecords':wire_records,
      'expires':min(s['expiration'] for s in signatures),'signedZoneSha256':hashlib.sha256(zone_text.encode()).hexdigest(),'zoneText':zone_text}

def verify(request,work):
    expected,origin,config=unsigned_zone(request,work)
    text=request['signed']['zoneText']
    if hashlib.sha256(text.encode()).hexdigest()!=request['signed']['signedZoneSha256']:raise ValueError('Signed zone digest differs')
    signed=dns.zone.from_text(text,origin=origin,relativize=False)
    excluded={dns.rdatatype.RRSIG,dns.rdatatype.NSEC,dns.rdatatype.NSEC3,dns.rdatatype.NSEC3PARAM}
    def ordinary(zone):
        return {(name.to_text(),rd.rdtype):(rd.ttl,tuple(sorted(v.to_digestable(origin) for v in rd))) for name,node in zone.nodes.items() for rd in node.rdatasets if rd.rdtype not in excluded}
    if ordinary(signed)!=ordinary(expected):raise ValueError('Signed records do not match current zone')
    target=work/'verify.zone';target.write_text(text)
    verify_args=['-o',origin.to_text()]
    if any(k.get('key_type')=='CSK' for k in request['keys']):verify_args+=['-z']
    run('dnssec-verify',verify_args+[str(target)],work)
    result=snapshot(signed,origin,text)
    now=int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    if any(s['inception']>now or s['expiration']<=now for s in result['signatures']):raise ValueError('Signatures are outside their validity period')
    if config['nsec_mode']=='NSEC3':
        if not result['nsec3'] or result['nsec']:raise ValueError('Wrong denial-of-existence mode')
        if any(n['iterations']!=int(config.get('nsec3_iterations') or 0) for n in result['nsec3']):raise ValueError('Wrong NSEC3 parameters')
    elif not result['nsec'] or result['nsec3']:raise ValueError('Wrong denial-of-existence mode')
    return result

def ds(request):
    origin=origin_name(request['origin']);data=key_rdata(request)
    record=dns.dnssec.make_ds(origin,data,'SHA256')
    return {'key_tag':record.key_tag,'algorithm':record.algorithm,'digest_type':record.digest_type,'digest':record.digest.hex().upper(),'origin':origin.to_text()}

try:
    request=json.load(sys.stdin)
    with tempfile.TemporaryDirectory(prefix='dnsmanager-sign-') as directory:
        work=pathlib.Path(directory);work.chmod(0o700)
        if request['operation']=='capabilities':result={'keygen':os.access(BIND/'dnssec-keygen',os.X_OK),'sign':os.access(BIND/'dnssec-signzone',os.X_OK) and os.access(BIND/'dnssec-verify',os.X_OK)}
        elif request['operation']=='keygen':result=keygen(request,work)
        elif request['operation']=='sign':result=sign(request,work)
        elif request['operation']=='ds':result=ds(request)
        elif request['operation']=='verify':result=verify(request,work)
        else:raise ValueError('Invalid operation')
        print(json.dumps(result))
except Exception as error:
    print(json.dumps({'error':'DNSSEC operation failed','code':type(error).__name__}))
    sys.exit(1)
