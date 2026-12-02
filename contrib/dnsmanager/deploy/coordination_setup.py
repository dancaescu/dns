"""Production-controller-only TLS and role provisioning; never run on a builder.

Generation and activation are explicit separate actions. This module prints no
credential values. Private material is retained only under /etc/multitel.
"""
import argparse
import base64
import hashlib
import json
import os
import pathlib
import secrets
import shlex
import ssl
import subprocess
import time
import urllib.request

HOSTS = ['169.197.174.16', '169.197.174.17', '66.45.22.16', '66.45.22.17',
         '164.90.130.155', '164.90.130.156', '138.197.135.65', '138.197.135.66']
VOTERS = {'169.197.174.17': 'detroit', '164.90.130.155': 'nyc31', '138.197.135.65': 'tor11'}


def run(argv, **kwargs):
    p = subprocess.run(argv, capture_output=True, **kwargs)
    if p.returncode:
        raise RuntimeError(f'{argv[0]} failed with exit {p.returncode}')
    return p.stdout


def private(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    path.chmod(0o600)


def certificate(folder, name, ca, subject, san, usage):
    run(['openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', str(folder / (name + '.key'))])
    (folder / (name + '.key')).chmod(0o600)
    run(['openssl', 'req', '-new', '-key', str(folder / (name + '.key')), '-out', str(folder / (name + '.csr')), '-subj', subject])
    ext = folder / (name + '.ext')
    private(ext, 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyAgreement\nextendedKeyUsage=' + usage + '\nsubjectAltName=' + san + '\n')
    run(['openssl', 'x509', '-req', '-in', str(folder / (name + '.csr')), '-CA', str(ca.with_suffix('.crt')),
         '-CAkey', str(ca.with_suffix('.key')), '-CAcreateserial', '-days', '730', '-sha256', '-extfile', str(ext), '-out', str(folder / (name + '.crt'))])


def generate(root, templates):
    if root.exists():
        raise RuntimeError('Existing production coordination material requires reconciliation; refusing rotation')
    root.mkdir(parents=True, mode=0o700)
    os.umask(0o077)
    for ca in ['ca', 'peer-ca']:
        run(['openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-x509',
             '-days', '3650', '-sha256', '-keyout', str(root / (ca + '.key')), '-out', str(root / (ca + '.crt')),
             '-subj', '/CN=MultiTEL nsadmin ' + ca, '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign'])
    certificate(root, 'admin', root / 'ca', '/O=MultiTEL nsadmin controller', 'DNS:nsadmin-controller', 'clientAuth')
    for role in ['root', 'worker', 'publisher']:
        private(root / (role + '-auth.json'), json.dumps({'name': role, 'password': secrets.token_hex(32)}))
    key = pathlib.Path('/etc/multitel/dnsmanager-dnssec.key')
    if not key.exists():
        private(key, secrets.token_bytes(32))
    if len(key.read_bytes()) != 32:
        raise RuntimeError('Invalid existing encryption key')
    source = ['ssh', '-p', '22622', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', 'root@169.197.174.16']
    for src, dst in [('/etc/mydns/cloudflare.ini', 'dnsmanager-cloudflare.ini'), ('/etc/mydns/mail.ini', 'dnsmanager-mail.ini')]:
        private(root / dst, run(source + ['cat ' + shlex.quote(src)]))
    for target in HOSTS:
        folder = root / target
        folder.mkdir(mode=0o700)
        for role in ['worker', 'publisher']:
            certificate(folder, role, root / 'ca', '/O=MultiTEL nsadmin ' + role,
                        'DNS:nsadmin-' + target.replace('.', '-') + '-' + role, 'clientAuth')
            private(folder / (role + '-auth.json'), (root / (role + '-auth.json')).read_bytes())
        for name in ['ca.crt', 'peer-ca.crt']:
            private(folder / name, (root / name).read_bytes())
        # The server authenticates all clients against the client CA.
        private(folder / 'client-ca.crt', (root / 'ca.crt').read_bytes())
        if target in VOTERS:
            certificate(folder, 'server', root / 'ca', '/CN=nsadmin-' + VOTERS[target], 'IP:' + target, 'serverAuth')
            certificate(folder, 'peer', root / 'peer-ca', '/CN=dnsmanager-etcd-peer', 'IP:' + target, 'serverAuth,clientAuth')
            yaml = (templates / 'etcd.yaml.template').read_text().replace('<inventory-id>', VOTERS[target]).replace('<local-address>', target)
            private(folder / 'etcd.yaml', yaml)
    private(root / 'generation.json', json.dumps({'targets': HOSTS, 'voters': VOTERS, 'generatedAt': time.time(), 'state': 'generated-inactive'}))


def deliver(root, target):
    if target not in HOSTS:
        raise RuntimeError('Unapproved target')
    base = ['ssh', '-p', '22622', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', 'root@' + target]
    folder = root / target
    # Stream files directly from the production controller into /etc/multitel.
    for name, data in [(p.name, p.read_bytes()) for p in folder.iterdir() if p.suffix in ['.crt', '.key', '.json', '.yaml']]:
        destination = '/etc/multitel/nsadmin-coordination/' + name
        command = 'umask 077; install -d -m 0755 /etc/multitel/nsadmin-coordination; cat > ' + shlex.quote(destination)
        run(base + [command], input=data)
    for name in ['dnsmanager-cloudflare.ini', 'dnsmanager-mail.ini']:
        run(base + ['umask 077; cat > ' + shlex.quote('/etc/multitel/' + name)], input=(root / name).read_bytes())
    run(base + ['umask 077; cat > /etc/multitel/dnsmanager-dnssec.key'], input=pathlib.Path('/etc/multitel/dnsmanager-dnssec.key').read_bytes())


def bootstrap(root):
    context = ssl.create_default_context(cafile=str(root / 'ca.crt'))
    context.load_cert_chain(str(root / 'admin.crt'), str(root / 'admin.key'))
    endpoint = 'https://' + next(iter(VOTERS)) + ':2379/v3/'
    token = ''
    def post(path, data):
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['Authorization'] = token
        req = urllib.request.Request(endpoint + path, json.dumps(data).encode(), headers)
        with urllib.request.urlopen(req, context=context, timeout=15) as response:
            result = json.load(response)
            if result.get('error'):
                raise RuntimeError('Coordinator bootstrap was rejected')
            return result
    # Do not retry a partially executed bootstrap blindly.
    marker = root / 'bootstrap.json'
    if marker.exists():
        raise RuntimeError('Existing bootstrap receipt requires reconciliation')
    private(marker, json.dumps({'state': 'running', 'startedAt': time.time()}))
    for role in ['root', 'worker', 'publisher']:
        credentials = json.loads((root / (role + '-auth.json')).read_text())
        post('auth/user/add', credentials)
        post('auth/role/add', {'name': role})
        post('auth/user/grant', {'user': role, 'role': role})
        if role != 'root':
            prefix = '/multitel/nsadmin/dnssec/v1/'
            encode = lambda text: base64.b64encode(text.encode()).decode()
            post('auth/role/grant', {'name': role, 'perm': {'permType': 'READWRITE' if role == 'worker' else 'READ',
                 'key': encode(prefix), 'range_end': encode(prefix[:-1] + '0')}})
    post('auth/enable', {})
    token = post('auth/authenticate', json.loads((root / 'root-auth.json').read_text()))['token']
    members = post('cluster/member/list', {})['members']
    if len(members) != 3:
        raise RuntimeError('Coordinator membership differs')
    private(marker, json.dumps({'state': 'succeeded', 'members': [m['name'] for m in members], 'endedAt': time.time()}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['generate', 'deliver', 'bootstrap'])
    parser.add_argument('--root', type=pathlib.Path, required=True)
    parser.add_argument('--templates', type=pathlib.Path)
    parser.add_argument('--target')
    args = parser.parse_args()
    if os.geteuid() != 0 or not pathlib.Path('/etc/multitel/portal-release.json').is_file() or not args.root.resolve().is_relative_to('/etc/multitel'):
        raise SystemExit('Run only on the production deployment controller with protected /etc/multitel storage')
    if args.action == 'generate':
        generate(args.root, args.templates)
    elif args.action == 'deliver':
        deliver(args.root, args.target)
    else:
        bootstrap(args.root)
    print(json.dumps({'action': args.action, 'target': args.target, 'state': 'succeeded'}))
