"""Serial, hash-bound nsadmin/MyDNS installation. No compilation on targets.

The controller supplies a validated artifact and production-only configuration.
The installer holds the existing shared deployment lock through verification.
Workers are admitted only by a separate action after every host is prepared.
"""
import argparse
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import tarfile
import time

from fleet_checks import compare, configuration, database_profile_fingerprint, health_checks, mydns_exec_path, probes, run, same_soa_response
from prepare_host import prepare


def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def save(path, data):
    temporary = path.with_suffix('.new')
    temporary.write_text(json.dumps(data, indent=2) + '\n')
    temporary.chmod(0o600)
    temporary.replace(path)


def backup(path, root):
    path = pathlib.Path(path)
    if path.exists() or path.is_symlink():
        destination = root / str(path).lstrip('/')
        destination.parent.mkdir(parents=True, exist_ok=True)
        if path.is_dir() and not path.is_symlink():
            shutil.copytree(path, destination, symlinks=True)
        else:
            shutil.copy2(path, destination, follow_symlinks=False)


def service_active(name):
    return subprocess.run(['systemctl', 'is-active', '--quiet', name]).returncode == 0


def native_queries(names=None):
    import dns.message
    import dns.query
    if names is None:
        names = run(['mysql', '-NBe', "SELECT origin FROM did.soa WHERE active='Y' AND deleted_at IS NULL ORDER BY id LIMIT 3"], text=True).split()
    results = []
    for name in names:
        for protocol in ['udp', 'tcp']:
            try:
                query = dns.message.make_query(name, 'SOA')
                response = getattr(dns.query, protocol)(query, '127.0.0.1', timeout=5)
                results.append({'name': name, 'protocol': protocol, 'rcode': response.rcode(),
                                'answers': sorted(r.to_text() for rrset in response.answer for r in rrset)})
            except Exception:
                results.append({'name': name, 'protocol': protocol, 'failed': True})
    return results


def extract(root, manifest):
    if digest(root / 'payload.tar.gz') != manifest['archiveSha256']:
        raise RuntimeError('Artifact transport hash differs')
    release = pathlib.Path('/opt/nsadmin/releases') / manifest['sourceCommit']
    if release.exists():
        raise RuntimeError('Existing release requires explicit reconciliation')
    release.mkdir(parents=True, mode=0o755)
    seen = set()
    with tarfile.open(root / 'payload.tar.gz') as archive:
        for member in archive:
            name = pathlib.PurePosixPath(member.name)
            if name.is_absolute() or '..' in name.parts or not member.isfile() or member.name in seen:
                raise RuntimeError('Unsafe or duplicate artifact member')
            metadata = manifest['files'].get(member.name)
            if not metadata:
                raise RuntimeError('Unlisted artifact member')
            data = archive.extractfile(member).read()
            if hashlib.sha256(data).hexdigest() != metadata['sha256']:
                raise RuntimeError('Artifact member hash differs')
            destination = release / str(name)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            destination.chmod(metadata['mode'])
            seen.add(member.name)
    if seen != set(manifest['files']):
        raise RuntimeError('Artifact is incomplete')
    return release


def verify_files(release, manifest):
    for name, meta in manifest['files'].items():
        if digest(release / name) != meta['sha256']:
            raise RuntimeError('Installed release hash differs: ' + name)


def schema(release, root):
    tables = run(['mysql', '-NBe', "SELECT TABLE_NAME FROM information_schema.tables WHERE TABLE_SCHEMA='did' AND TABLE_NAME LIKE 'dnssec%';"], text=True).split()
    data = run(['mysqldump', '--single-transaction', '--skip-lock-tables', '--set-gtid-purged=OFF', '--no-tablespaces', 'did', *tables])
    path = root / 'backups/dnssec-before.sql'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o600)
    run(['mysql', 'did'], input=(release / 'deploy/dnssec-projection.sql').read_bytes())


def install_units(release):
    node = str(release / 'runtime/node')
    for unit in ['dnsmanager.service', 'dnsmanager-worker.service', 'dnsmanager-publisher.service']:
        text = (release / 'deploy' / unit).read_text().replace('/usr/bin/node', node)
        path = pathlib.Path('/etc/systemd/system') / unit
        path.write_text(text)
        path.chmod(0o644)
    run(['systemctl', 'daemon-reload'])


def restore(root, state):
    """Only pre-worker installation can restore the old embedded API worker."""
    if state['action'] == 'start-workers':
        run(['systemctl', 'stop', 'dnsmanager-worker.service', 'dnsmanager-publisher.service'])
        return 'Coordinated services stopped; prepared API and DNS retained'
    if not state.get('activationStarted'):
        return 'No runtime activation occurred'
    run(['systemctl', 'stop', 'dnsmanager.service'])
    live = pathlib.Path('/var/www/nsadmin.multitel.net')
    old = root / 'backups/previous-application'
    if old.exists() or old.is_symlink():
        if live.exists() or live.is_symlink():
            live.rename(root / 'failed-activation-pointer')
        old.rename(live)
    for name in ['dnsmanager.service', 'dnsmanager-worker.service', 'dnsmanager-publisher.service']:
        source = root / 'backups/etc/systemd/system' / name
        target = pathlib.Path('/etc/systemd/system') / name
        if source.exists():
            shutil.copy2(source, target)
        elif target.exists():
            target.rename(root / ('failed-' + name))
    for binary in ['mydns', 'mydns-xfer']:
        source = root / 'backups/usr/local/sbin' / binary
        if source.exists():
            destination = pathlib.Path('/usr/local/sbin') / binary
            temporary = destination.with_name(binary + '.nsadmin-restore')
            shutil.copy2(source, temporary)
            temporary.replace(destination)
    alternate = state.get('nativeExecPath')
    if alternate and alternate != '/usr/local/sbin/mydns':
        source = root / 'backups' / alternate.lstrip('/')
        destination = pathlib.Path(alternate)
        temporary = destination.with_name(destination.name + '.nsadmin-restore')
        shutil.copy2(source, temporary, follow_symlinks=False)
        temporary.replace(destination)
    for name in ['dnsmanager-database.ini', 'dnsmanager-notify.conf', 'dnsmanager-signer.json']:
        source = root / 'backups/etc/multitel' / name
        if source.exists():
            shutil.copy2(source, pathlib.Path('/etc/multitel') / name)
    mydns_config = root / 'backups/etc/mydns/mydns.conf'
    if mydns_config.exists():
        shutil.copy2(mydns_config, '/etc/mydns/mydns.conf')
    run(['systemctl', 'daemon-reload'])
    if state['mydnsWasActive']:
        run(['systemctl', 'restart', 'mydns.service'])
    if state['apiWasActive']:
        run(['systemctl', 'start', 'dnsmanager.service'])
    return 'Previous application, units and native DNS restored; additive schema retained'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=pathlib.Path)
    parser.add_argument('--action', choices=['install', 'start-workers'], required=True)
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_relative_to('/var/lib/multitel-install/nsadmin'):
        raise RuntimeError('Receipt directory is outside the deployment root')
    manifest = json.loads((root / 'manifest.json').read_text())
    if not re.fullmatch('[0-9a-f]{40}', manifest['sourceCommit']):
        raise RuntimeError('Invalid source identity')
    receipt = root / (args.action + '-receipt.json')
    if receipt.exists():
        raise RuntimeError('Existing receipt requires reconciliation before retry')
    lock = open('/var/lock/my-multi-tel-deploy.lock', 'a+')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    state = {'releaseId': manifest['releaseId'], 'sourceCommit': manifest['sourceCommit'],
             'target': manifest['target'], 'action': args.action, 'startedAt': time.time(),
             'state': 'running', 'lockReleased': False}
    try:
        before = configuration(manifest['target'])
        baseline = probes(before['routes'])
        state.update(configurationBefore=before, before=baseline, healthBefore=health_checks(manifest['target']))
        save(receipt, state)
        if args.action == 'start-workers':
            installed = json.loads((root / 'install-receipt.json').read_text())
            if installed['state'] != 'succeeded' or not manifest.get('fleetAndQuorumVerified'):
                raise RuntimeError('Fleet/quorum gate is not satisfied')
            run(['systemctl', 'enable', '--now', 'dnsmanager-publisher.service', 'dnsmanager-worker.service'])
            time.sleep(3)
            if not all(service_active(s) for s in ['dnsmanager-publisher', 'dnsmanager-worker']):
                raise RuntimeError('Coordinated services did not become healthy')
        else:
            state['nativeExecPath'] = mydns_exec_path(run(['systemctl', 'show', 'mydns', '-p', 'ExecStart'], text=True))
            for path in ['/etc/systemd/system/dnsmanager.service', '/etc/systemd/system/dnsmanager-worker.service',
                         '/etc/systemd/system/dnsmanager-publisher.service', '/usr/local/sbin/mydns',
                         '/usr/local/sbin/mydns-xfer', '/etc/multitel/dnsmanager-database.ini',
                         '/etc/multitel/dnsmanager-notify.conf', '/etc/multitel/dnsmanager-signer.json',
                         '/etc/mydns/mydns.conf']:
                backup(path, root / 'backups')
            if state['nativeExecPath'] != '/usr/local/sbin/mydns':
                backup(state['nativeExecPath'], root / 'backups')
            state['mydnsWasActive'] = service_active('mydns')
            state['apiWasActive'] = service_active('dnsmanager')
            if state['mydnsWasActive']:
                state['nativeDnsBefore'] = native_queries()
                if not any(row.get('rcode') == 0 and row.get('answers') for row in state['nativeDnsBefore']):
                    raise RuntimeError('No healthy authoritative DNS baseline; refusing activation')
            state['portalProfileHash'] = digest('/etc/multitel/database.ini')
            state['portalProfileStableHash'] = database_profile_fingerprint(pathlib.Path('/etc/multitel/database.ini').read_bytes().decode())
            save(receipt, state)
            release = extract(root, manifest)
            # Package operations are provision-only; they do not install/start a DNS server.
            run(['apt-get', 'update'], timeout=180)
            policy = run(['apt-cache', 'policy', 'libldns3t64'], text=True)
            ldns = 'libldns3t64' if re.search(r'Candidate: (?!\(none\))\S+', policy) else 'libldns3'
            run(['apt-get', 'install', '-y', '--no-install-recommends', 'bind9-utils', 'python3-dnspython', ldns],
                env={**os.environ, 'DEBIAN_FRONTEND': 'noninteractive'}, timeout=300)
            run([str(release / 'runtime/node'), '--version'], timeout=10)
            linked = run(['ldd', str(release / 'runtime/mydns')], text=True)
            if 'not found' in linked:
                raise RuntimeError('Native DNS dependency is unavailable')
            run([str(release / 'runtime/mydns'), '--version'], timeout=10)
            schema(release, root)
            prepare(release, manifest['target'])
            verify_files(release, manifest)
            live = pathlib.Path('/var/www/nsadmin.multitel.net')
            old = root / 'backups/previous-application'
            state['activationStarted'] = True
            save(receipt, state)
            # Service stop eliminates the old embedded worker before activation.
            run(['systemctl', 'stop', 'dnsmanager.service']) if state['apiWasActive'] else None
            if live.exists() or live.is_symlink():
                live.rename(old)
                state['previousApplication'] = str(old)
            temporary = live.with_name(live.name + '.new')
            temporary.symlink_to(release)
            temporary.replace(live)
            install_units(release)
            run(['systemctl', 'enable', '--now', 'dnsmanager.service'])
            for _ in range(30):
                p = subprocess.run(['curl', '-fsS', '--max-time', '2', 'http://127.0.0.1:4000/api/ready'], capture_output=True)
                if p.returncode == 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError('Local API readiness failed')
            for binary in ['mydns', 'mydns-xfer']:
                destination = pathlib.Path('/usr/local/sbin') / binary
                temporary = destination.with_suffix('.nsadmin-new')
                shutil.copy2(release / 'runtime' / binary, temporary)
                temporary.chmod(0o755)
                temporary.replace(destination)
            if state['nativeExecPath'] != '/usr/local/sbin/mydns':
                alias = pathlib.Path(state['nativeExecPath'])
                temporary = alias.with_name(alias.name + '.nsadmin-new')
                temporary.symlink_to('/usr/local/sbin/mydns')
                temporary.replace(alias)
                state['nativeExecutableAliasNormalized'] = True
            # Enable the qualified response adapter. Per-zone DNSSEC settings
            # and keys still determine whether a zone has signed responses.
            mydns_config = pathlib.Path('/etc/mydns/mydns.conf')
            metadata = mydns_config.stat()
            content, count = re.subn(r'(?im)^\s*dnssec-enabled\s*=.*$', 'dnssec-enabled = yes', mydns_config.read_text())
            if not count:
                content = content.rstrip() + '\ndnssec-enabled = yes\n'
            temporary = mydns_config.with_suffix('.nsadmin-new')
            temporary.write_text(content)
            temporary.chmod(metadata.st_mode & 0o777)
            os.chown(temporary, metadata.st_uid, metadata.st_gid)
            temporary.replace(mydns_config)
            state['dnssecResponseModuleEnabled'] = True
            if state['mydnsWasActive']:
                run(['systemctl', 'restart', 'mydns.service'])
                time.sleep(2)
                if not service_active('mydns'):
                    raise RuntimeError('MyDNS did not return healthy')
                pid = run(['systemctl', 'show', 'mydns', '-p', 'MainPID', '--value'], text=True).strip()
                if digest('/proc/' + pid + '/exe') != manifest['files']['runtime/mydns']['sha256']:
                    raise RuntimeError('Running MyDNS binary differs from the qualified artifact')
                state['nativeDnsAfter'] = native_queries(sorted({r['name'] for r in state['nativeDnsBefore']}))
                old = {(r['name'], r['protocol']): r for r in state['nativeDnsBefore']}
                for row in state['nativeDnsAfter']:
                    previous = old[(row['name'], row['protocol'])]
                    if previous.get('rcode') == 0 and previous.get('answers') and not same_soa_response(previous, row):
                        raise RuntimeError('Authoritative DNS response changed after activation')
            elif service_active('mydns'):
                raise RuntimeError('Previously inactive MyDNS was unexpectedly started')
            state['portalProfileAfterHash'] = digest('/etc/multitel/database.ini')
            if database_profile_fingerprint(pathlib.Path('/etc/multitel/database.ini').read_bytes().decode()) != state['portalProfileStableHash']:
                raise RuntimeError('Shared portal database configuration changed')
            state['installedRelease'] = str(release)
            state['workersRemainInactive'] = not service_active('dnsmanager-worker') and not service_active('dnsmanager-publisher')
            if not state['workersRemainInactive']:
                raise RuntimeError('Worker was admitted before fleet verification')
        after = configuration(manifest['target'])
        current = probes(after['routes'])
        if before['sha256'] != after['sha256']:
            raise RuntimeError('Nginx configuration changed during rollout')
        compare(baseline, current)
        state.update(state='succeeded', configurationAfter=after, after=current, healthAfter=health_checks(manifest['target']),
                     vhostChecks=len(current), endedAt=time.time())
    except Exception as error:
        state.update(state='failed', error=str(error), endedAt=time.time())
        try:
            state['rollback'] = restore(root, state)
        except Exception as recovery_error:
            state['rollbackError'] = str(recovery_error)
        raise
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        state['lockReleased'] = True
        save(receipt, state)
    print(json.dumps({k: state[k] for k in ['target', 'action', 'state', 'sourceCommit', 'vhostChecks', 'lockReleased']}))


if __name__ == '__main__':
    main()
