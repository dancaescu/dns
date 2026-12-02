"""Prepare host-local configuration under the approved serial deployment lock.

Secrets are generated on the production host, stay under /etc/multitel, and are
never returned. Shared TLS, encryption, Cloudflare and mail inputs must already
have been transferred from the protected deployment controller.
"""
import configparser
import grp
import json
import os
import pathlib
import pwd
import secrets
import shutil
import subprocess

ETC = pathlib.Path('/etc/multitel')


def execute(argv, data=None):
    p = subprocess.run(argv, input=data, capture_output=True, text=True, timeout=120)
    if p.returncode:
        # MySQL/openssl errors can contain secrets. Retain only the exit code.
        raise RuntimeError(f'{argv[0]} failed with exit {p.returncode}')
    return p.stdout


def protected(path, content, group, mode=0o640):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    temporary = path.with_suffix(path.suffix + '.new')
    temporary.write_bytes(content if isinstance(content, bytes) else content.encode())
    temporary.chmod(mode)
    os.chown(temporary, 0, grp.getgrnam(group).gr_gid)
    temporary.replace(path)


def account(name):
    try:
        pwd.getpwnam(name)
    except KeyError:
        execute(['useradd', '--system', '--user-group', '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', name])


def database_account(role, grants):
    user = 'dnsmanager_' + role
    path = ETC / ('dnsmanager-' + role + '-database.ini')
    if path.exists():
        config = configparser.ConfigParser(interpolation=None)
        config.read(path)
        password = config['dnsmanager']['password']
        if config['dnsmanager']['username'] != user:
            raise RuntimeError('Existing dedicated database account differs')
    else:
        exists = execute(['mysql', '-NBe', "SELECT COUNT(*) FROM mysql.user WHERE User='" + user + "' AND Host='localhost'"])
        if int(exists.strip()):
            raise RuntimeError('Database account already exists without its protected configuration')
        password = secrets.token_hex(32)
        execute(['mysql'], "SET SESSION sql_log_bin=0; CREATE USER '" + user + "'@'localhost' IDENTIFIED BY '" + password + "';")
        protected(path, '[dnsmanager]\nhostname=localhost\nusername=' + user + '\npassword=' + password + '\ndatabase=did\nsocket=/var/run/mysqld/mysqld.sock\n', 'www-data' if role == 'fleet' else 'dnsmanager-' + role)
    execute(['mysql'], 'SET SESSION sql_log_bin=0;\n' + '\n'.join(g.replace('<account>', "'" + user + "'@'localhost'") for g in grants))
    return user, password


def prepare(release, target):
    for user in ['dnsmanager-worker', 'dnsmanager-publisher', 'dnsmanager-etcd']:
        account(user)
    try:
        grp.getgrnam('dnsmanager-signing')
    except KeyError:
        execute(['groupadd', '--system', 'dnsmanager-signing'])
    for user in ['www-data', 'dnsmanager-worker']:
        execute(['usermod', '-a', '-G', 'dnsmanager-signing', user])
    key = ETC / 'dnsmanager-dnssec.key'
    if len(key.read_bytes()) != 32:
        raise RuntimeError('Shared DNSSEC encryption key is invalid')
    os.chown(key, 0, grp.getgrnam('dnsmanager-signing').gr_gid)
    key.chmod(0o640)
    api_user, api_password = database_account('fleet', [
        'GRANT SELECT,INSERT,UPDATE,DELETE,EXECUTE ON did.* TO <account>;',
    ])
    shutil.copyfile(ETC / 'dnsmanager-fleet-database.ini', ETC / 'dnsmanager-database.ini')
    os.chown(ETC / 'dnsmanager-database.ini', 0, grp.getgrnam('www-data').gr_gid)
    (ETC / 'dnsmanager-database.ini').chmod(0o640)
    database_account('worker', ['GRANT SELECT ON did.* TO <account>;'])
    database_account('publisher', [
        'GRANT SELECT ON did.* TO <account>;',
        *['GRANT INSERT,DELETE ON did.' + table + ' TO <account>;' for table in ['dnssec_signatures', 'dnssec_nsec', 'dnssec_nsec3', 'dnssec_wire_records']],
        *['GRANT INSERT,UPDATE ON did.' + table + ' TO <account>;' for table in ['dnssec_projection_jobs', 'dnssec_projection_zones']],
        'GRANT UPDATE (signature_count,last_signed,last_nsec_generated) ON did.dnssec_config TO <account>;',
        'GRANT UPDATE (status,error_message,last_attempt,completed_at) ON did.dnssec_signing_queue TO <account>;',
        'GRANT INSERT ON did.dnssec_log TO <account>;',
        'GRANT SESSION_VARIABLES_ADMIN ON *.* TO <account>;',
    ])
    protected(ETC / 'dnsmanager-notify.conf', 'db-host = localhost\ndb-user = ' + api_user + '\ndb-password = ' + api_password + '\ndatabase = did\n', 'www-data')
    source = pathlib.Path(release)
    protected(ETC / 'dnsmanager-signer.json', (source / 'deploy/signer.json.template').read_text(), 'root', 0o644)
    for name in ['dnsmanager-cloudflare.ini', 'dnsmanager-mail.ini']:
        path = ETC / name
        if not path.is_file() or not path.stat().st_size:
            raise RuntimeError('Missing required production-only configuration: ' + name)
        os.chown(path, 0, grp.getgrnam('www-data').gr_gid)
        path.chmod(0o640)
    folder = ETC / 'nsadmin-coordination'
    for name in ['ca.crt', 'client-ca.crt', 'peer-ca.crt']:
        (folder / name).chmod(0o644)
    for role in ['worker', 'publisher']:
        for suffix in ['key', 'crt']:
            path = folder / (role + '.' + suffix)
            os.chown(path, 0, grp.getgrnam('dnsmanager-' + role).gr_gid)
            path.chmod(0o640)
        path = folder / (role + '-auth.json')
        os.chown(path, 0, grp.getgrnam('dnsmanager-' + role).gr_gid)
        path.chmod(0o640)
        config = json.loads((source / 'deploy/coordination.json.template').read_text().replace('<inventory-id>', target).replace('<role>', role))
        protected(ETC / ('dnsmanager-' + role + '-coordination.json'), json.dumps(config, indent=2) + '\n', 'dnsmanager-' + role)
    if (folder / 'etcd.yaml').exists():
        for name in ['server.key', 'peer.key', 'server.crt', 'peer.crt', 'etcd.yaml']:
            os.chown(folder / name, 0, grp.getgrnam('dnsmanager-etcd').gr_gid)
            (folder / name).chmod(0o640)
        unit = (source / 'deploy/dnsmanager-coordinator.service').read_text().replace('/usr/local/lib/nsadmin/etcd/etcd', str(source / 'runtime/etcd'))
        pathlib.Path('/etc/systemd/system/dnsmanager-coordinator.service').write_text(unit)
    folder.chmod(0o755)


if __name__ == '__main__':
    raise SystemExit('Called only by the guarded fleet installer')
