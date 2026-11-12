"""Read-only native benchmark probes, kept outside the timed request loop."""
import json
from pathlib import Path
import re


def network(run):
    result = {}
    for ns in ['g', 'c', 'u']:
        result[ns] = {}
        for filename, group in [('snmp', 'Tcp'), ('netstat', 'TcpExt')]:
            lines = [line.split()[1:] for line in run('cat', '/proc/net/' + filename, ns=ns).splitlines() if line.startswith(group + ':')]
            result[ns][group] = dict(zip(lines[0], map(int, lines[1])))
    return result


def contention(run, pid):
    ids = set()
    for path in (Path('/proc') / str(pid) / 'fdinfo').iterdir():
        try:
            for line in path.read_text().splitlines():
                if line.startswith('map_id:'):
                    ids.add(int(line.split()[1]))
        except (FileNotFoundError, ProcessLookupError):
            pass
    maps = [m for m in json.loads(run('bpftool', '-j', 'map', 'show')) if m['name'] == 'FLOW_CONTENTION' and m['id'] in ids]
    totals = [0, 0]
    raw = []
    for entry in maps:
        rows = json.loads(run('bpftool', '-j', 'map', 'dump', 'id', str(entry['id'])))
        raw.append({'id': entry['id'], 'entries': rows})
        for row in rows:
            key = int.from_bytes(bytes(int(b, 16) for b in row['key']), 'little')
            totals[key] += sum(int.from_bytes(bytes(int(b, 16) for b in v['value']), 'little') for v in row['values'])
    return {'supported': bool(maps), 'ingress_busy': totals[0], 'control_busy': totals[1], 'raw': raw}


def metrics(run):
    # /metrics has its own loopback listener, not the Unix management router.
    script = "import http.client; c=http.client.HTTPConnection('127.0.0.1',9090,timeout=5); c.request('GET','/metrics'); r=c.getresponse(); assert r.status==200, r.status; print(r.read().decode())"
    body = run('python3', '-c', script, ns='g')
    return {name: float(value) for name, value in re.findall(r'^(xgateway_proxy_udp_dropped_total\{[^}]+\}) ([^\s]+)', body, re.M)}


def sockets(processes):
    """Namespace tables plus sampled per-inode ownership/drop/queue counters."""
    owners = {}
    views = {}
    for name, p in processes.items():
        if p is None:
            continue
        root = Path('/proc') / str(p.pid)
        try:
            ns = (root / 'ns/net').readlink().as_posix()
            views.setdefault(ns, (name, root))
            for fd in (root / 'fd').iterdir():
                try:
                    link = fd.readlink().as_posix()
                    if link.startswith('socket:['):
                        owners.setdefault(link[8:-1], set()).add(name)
                except FileNotFoundError:
                    pass
        except (FileNotFoundError, ProcessLookupError):
            pass
    rows = {}
    for ns, (representative, root) in views.items():
        for table in ['udp', 'udp6']:
            try:
                lines = (root / ('net/' + table)).read_text().splitlines()[1:]
            except (FileNotFoundError, ProcessLookupError):
                continue
            for line in lines:
                fields = line.split()
                inode = fields[9]
                rows[ns + '/' + inode] = {'namespace_process': representative, 'inode': inode,
                    'owners': sorted(owners.get(inode, [])), 'table': table,
                    'local_hex': fields[1], 'remote_hex': fields[2],
                    'rx_queue': int(fields[4].split(':')[1], 16), 'drops': int(fields[-1])}
    return rows
