"""Read-only, host-local acceptance checks shared by the serial rollout."""
import concurrent.futures
import configparser
import hashlib
import json
import re
import subprocess


def database_profile_fingerprint(raw):
    """Bind config bytes except the existing monitor's numeric observations."""
    parser = configparser.RawConfigParser(strict=True, interpolation=None)
    parser.read_string(raw)
    output = []
    for line in raw.splitlines(keepends=True):
        if re.match(r'^\s*(active|priority)\s*=', line, re.I):
            match = re.fullmatch(r'([ \t]*(active|priority)[ \t]*=[ \t]*)([0-9]+)([ \t]*(?:[;#][^\r\n]*)?)(\r?\n)?', line, re.I)
            if not match or (match[2].lower() == 'active' and match[3] not in ['0', '1']):
                raise ValueError('Ambiguous endpoint-monitor observation')
            line = match[1] + '<monitor>' + match[4] + (match[5] or '')
        output.append(line)
    return hashlib.sha256(''.join(output).encode()).hexdigest()


def mydns_exec_path(unit_definition):
    match = re.search(r'\bpath=([^ ;}]+)', unit_definition)
    if not match or match[1] not in ['/usr/local/sbin/mydns', '/usr/local/sbin/mydns.stable']:
        raise ValueError('Unexpected MyDNS executable path')
    return match[1]


def run(argv, **kwargs):
    result = subprocess.run(argv, capture_output=True, **kwargs)
    if result.returncode:
        raise RuntimeError(f'{argv[0]} failed with exit {result.returncode}')
    return result.stdout


def configuration(target):
    text = run(['nginx', '-T'], text=True)
    routes = set()
    unprobed = []
    for match in re.finditer(r'(?m)^\s*server\s*\{', text):
        start, i, depth = match.start(), match.end(), 1
        quote = None
        comment = escape = False
        while i < len(text) and depth:
            char = text[i]
            if comment:
                if char == '\n':
                    comment = False
            elif quote:
                if escape:
                    escape = False
                elif char == '\\':
                    escape = True
                elif char == quote:
                    quote = None
            elif char == '#':
                comment = True
            elif char in "\"'":
                quote = char
            elif char == '{':
                depth += 1
            elif char == '}':
                depth -= 1
            i += 1
        block = text[start:i]
        names = [n.strip('"\'') for row in re.findall(r'(?m)^\s*server_name\s+([^;]+);', block) for n in row.split()]
        for listen in re.findall(r'(?m)^\s*listen\s+([^;]+);', block):
            address = listen.split()[0]
            port = address.split(':')[-1]
            if not port.isdigit():
                unprobed.append({'listen': listen})
                continue
            scheme = 'https' if 'ssl' in listen.split() or port == '443' else 'http'
            for name in names or ['localhost']:
                if not name or re.search(r'[~*${}\\]', name):
                    unprobed.append({'name': name, 'listen': listen})
                    continue
                routes.add((scheme, name, int(port), '/', 'MultiTEL-Nginx-Review'))
    alias = {
        '164.90.130.155': 'nyc3.multitel.net', '164.90.130.156': 'nyc3.multitel.net',
        '138.197.135.65': 'tor1.multitel.net', '138.197.135.66': 'tor1.multitel.net',
    }.get(target, target)
    routes.update([
        ('https', 'api.multi.tel', 443, '/health', 'MultiTEL-Nginx-Review'),
        ('https', 'api.multitel.net', 443, '/swagger/openapi.json', 'MultiTEL-Nginx-Review'),
        ('https', alias, 443, '/health.php', 'Cloudflare-Traffic-Manager'),
        ('https', 'my.multi.tel', 443, '/api/auth/session', 'MultiTEL-Nginx-Review'),
        ('https', 'nsadmin.multitel.net', 443, '/api/health', 'MultiTEL-Nginx-Review'),
        ('https', 'nsadmin.multitel.net', 443, '/api/ready', 'MultiTEL-Nginx-Review'),
        ('https', 'nsadmin.multitel.net', 443, '/api/soa', 'MultiTEL-Nginx-Review'),
    ])
    return {'sha256': hashlib.sha256(text.encode()).hexdigest(), 'routes': sorted(routes), 'unprobed': unprobed}


def probe(route):
    scheme, host, port, path, agent = route
    result = subprocess.run([
        'curl', '--noproxy', '*', '-ksS', '--connect-timeout', '2', '--max-time', '8',
        '--resolve', f'{host}:{port}:127.0.0.1', '-A', agent, '-D', '-',
        f'{scheme}://{host}:{port}{path}',
    ], capture_output=True, timeout=10)
    header, _, body = result.stdout.partition(b'\r\n\r\n')
    lines = header.decode(errors='replace').splitlines()
    fields = {k.lower(): v.strip() for line in lines[1:] if ':' in line for k, v in [line.split(':', 1)]}
    return {
        'route': route, 'curlExit': result.returncode,
        'status': lines[0].split()[1] if lines and len(lines[0].split()) > 1 else None,
        'type': fields.get('content-type'), 'location': fields.get('location'),
        'bodySha256': hashlib.sha256(body).hexdigest(),
    }


def probes(routes):
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(probe, routes))


def compare(before, after):
    if len(before) != len(after):
        raise RuntimeError('Vhost inventory changed')
    for old, new in zip(before, after):
        if old['route'] != new['route']:
            raise RuntimeError('Vhost inventory changed')
        if new['route'][1] == 'nsadmin.multitel.net':
            expected = '401' if new['route'][3] == '/api/soa' else '200'
            if new['curlExit'] or new['status'] != expected:
                raise RuntimeError('nsadmin acceptance check failed: ' + str(new['route']))
        elif any(old[key] != new[key] for key in ['curlExit', 'status', 'type', 'location']):
            raise RuntimeError('Existing vhost response changed: ' + str(new['route']))


def health_checks(target):
    alias = {'164.90.130.155': 'nyc3.multitel.net', '164.90.130.156': 'nyc3.multitel.net',
             '138.197.135.65': 'tor1.multitel.net', '138.197.135.66': 'tor1.multitel.net'}.get(target, target)
    checks = []
    for sni in [True, False]:
        for monitor in [True, False]:
            command = ['curl', '--noproxy', '*', '-ksS', '--connect-timeout', '3', '--max-time', '10', '-D', '-',
                       '-A', 'Cloudflare-Traffic-Manager' if monitor else 'MultiTEL-Nginx-Verification']
            if sni:
                command += ['--resolve', alias + ':443:127.0.0.1', 'https://' + alias + '/health.php']
            else:
                command += ['-H', 'Host: ' + alias, 'https://127.0.0.1/health.php']
            result = subprocess.run(command, capture_output=True, timeout=12)
            header, _, body = result.stdout.partition(b'\r\n\r\n')
            lines = header.decode(errors='replace').splitlines()
            status = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 else None
            real = body.strip().lower() == b'ok'
            passed = result.returncode == 0 and status == (200 if monitor else 404) and real == monitor
            checks.append({'host': alias, 'sni': sni, 'monitor': monitor, 'status': status, 'realHandler': real, 'passed': passed})
    if not all(check['passed'] for check in checks):
        raise RuntimeError('Existing Cloudflare health handler failed validation')
    return checks


def same_soa_response(before, after):
    """Allow legitimate live-zone version advancement, never regression."""
    if any(before.get(k) != after.get(k) for k in ['name', 'protocol', 'rcode']):
        return False
    old, new = before.get('answers', []), after.get('answers', [])
    if not old or len(old) != len(new) or after.get('failed'):
        return False
    for left, right in zip(old, new):
        left, right = left.split(), right.split()
        if len(left) != 7 or len(right) != 7 or left[:2] + left[3:] != right[:2] + right[3:]:
            return False
        try:
            previous, current = int(left[2]), int(right[2])
        except ValueError:
            return False
        if not (0 <= previous < 2**32 and 0 <= current < 2**32):
            return False
        if (current - previous) % 2**32 >= 2**31:
            return False
    return True


if __name__ == '__main__':
    import sys
    config = configuration(sys.argv[1])
    print(json.dumps({'configuration': config, 'probes': probes(config['routes'])}))
