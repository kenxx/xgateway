#!/usr/bin/env python3
"""Native kernel baseline. Run only in a disposable privileged, network-none container.
See scripts/benchmark-gateway.py. No production network namespace is modified.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import resource
import subprocess as sp
import time
import tempfile

P = argparse.ArgumentParser()
P.add_argument('--output', default='/results')
P.add_argument('--daemon', default='/repo/target/release/xgatewayd')
P.add_argument('--ss-single-threaded-implicit', action='store_true', help='Server compiled without multi-threaded feature; omit unsupported CLI option')
P.add_argument('--ss-server', default='/repo/target/gateway-baseline-tools/ssserver')
P.add_argument('--udp-large-rate', default='100M')
P.add_argument('--gateway-cpus', default='0,1')
P.add_argument('--client-cpus', default='2')
P.add_argument('--server-cpus', default='3')
P.add_argument('--bpf-object', default='/repo/target/bpfel-unknown-none/release/xgateway-ebpf')
P.add_argument('--seconds', type=int, default=10)
P.add_argument('--repeats', type=int, default=3)
P.add_argument('--idle', type=int, default=35)
P.add_argument('--settle', type=int, default=35)
P.add_argument('--latency', action='store_true')
P.add_argument('--only-latency', action='store_true')
P.add_argument('--latency-count', type=int, default=500)
P.add_argument('--latency-repeats', type=int, default=3)
P.add_argument('--diagnostics', action='store_true')
P.add_argument('--cases', nargs='+', choices=['tcp-up-1', 'tcp-down-1', 'tcp-up-8', 'tcp-down-20mbps', 'udp-up-1200', 'udp-up-64', 'udp-down-1200', 'udp-down-64'])
P.add_argument('--udp-small-rate', default='10M')
P.add_argument('--steady', action='store_true', help='Add a sustained 20Mbps TCP download for --seconds')
P.add_argument('--without-flowtable', action='store_true', help='Explicit kernel capability exception; changes effective nft rules')
P.add_argument('--modes', nargs='+', choices=['linux', 'direct', 'aes128', 'aes256', 'chacha20'], default=['linux', 'direct', 'aes128', 'aes256', 'chacha20'])
A = P.parse_args()
if A.only_latency:
    A.latency = True
import importlib.util
_spec = importlib.util.spec_from_file_location('gateway_diagnostics', Path(__file__).with_name('gateway-diagnostics.py'))
DIAG = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(DIAG)
OUT = Path(A.output)
OUT.mkdir(parents=True, exist_ok=True)
CHILDREN = []
HZ = os.sysconf('SC_CLK_TCK')
METHODS = {'aes128': '2022-blake3-aes-128-gcm', 'aes256': '2022-blake3-aes-256-gcm', 'chacha20': '2022-blake3-chacha20-poly1305'}


def run(*args, ns=None, **kwargs):
    cmd = (['ip', 'netns', 'exec', ns] if ns else []) + list(args)
    result = sp.run(cmd, text=True, capture_output=True, **kwargs)
    if result.returncode:
        raise RuntimeError(f'{cmd}: {result.stderr}')
    return result.stdout


def start(args, ns, cpus, logfile):
    f = open(logfile, 'w')
    try:
        p = sp.Popen(['ip', 'netns', 'exec', ns, 'taskset', '-c', cpus] + args, stdout=f, stderr=sp.STDOUT)
    finally:
        f.close()
    CHILDREN.append(p)
    return p


def stop(p):
    if p and p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(timeout=15)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()


def snap(pid):
    try:
        root = Path('/proc') / str(pid)
        fields = (root / 'stat').read_text().rsplit(')', 1)[1].split()
        io = dict((k, int(v)) for k, v in (line.split(':') for line in (root / 'io').read_text().splitlines()))
        mem = dict((k, int(v.split()[0])) for k, v in (line.split(':') for line in (root / 'smaps_rollup').read_text().splitlines()[1:]))
        return {'cpu_s': (int(fields[11]) + int(fields[12])) / HZ, 'rss_kib': mem['Rss'], 'pss_kib': mem['Pss'], 'write_bytes': io['write_bytes'], 'wchar': io['wchar'], 'syscw': io['syscw'], 'fds': len(list((root / 'fd').iterdir()))}
    except (FileNotFoundError, ProcessLookupError):
        return None


def cgroup():
    root = Path('/sys/fs/cgroup')
    result = {}
    for name in ['cpu.stat', 'memory.stat']:
        result[name] = {k: int(v) for k, v in (line.split() for line in (root / name).read_text().splitlines())}
    for name in ['memory.current', 'memory.peak']:
        result[name] = int((root / name).read_text())
    result['io.stat'] = (root / 'io.stat').read_text()
    return result


def udp_counters():
    result = {}
    for ns in ['g', 'c', 'u']:
        lines = [line.split()[1:] for line in run('cat', '/proc/net/snmp', ns=ns).splitlines() if line.startswith('Udp:')]
        result[ns] = dict(zip(lines[0], map(int, lines[1])))
    return result


def measure(label, processes, command=None, duration=None):
    udp_before = udp_counters()
    socket_peaks = {}
    socket_before = DIAG.sockets(processes) if A.diagnostics else {}
    diagnostic_before = None
    if A.diagnostics and 'gateway' in processes:
        diagnostic_before = {'contention': DIAG.contention(run, processes['gateway'].pid),
            'metrics': DIAG.metrics(run)}
    before = {name: snap(p.pid) for name, p in processes.items()}
    samples = {name: [] for name in processes}
    cg_before = cgroup()
    cg_memory_peak = cg_before['memory.current']
    t0 = time.monotonic()
    usage_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    client_samples = []
    client = None
    client_out = client_err = None
    if command:
        client_out = tempfile.TemporaryFile(mode='w+')
        client_err = tempfile.TemporaryFile(mode='w+')
        client = sp.Popen(['ip', 'netns', 'exec', 'c', 'taskset', '-c', A.client_cpus] + command, stdout=client_out, stderr=client_err, text=True)
    while (client.poll() is None if client else time.monotonic() - t0 < duration):
        cg_memory_peak = max(cg_memory_peak, cgroup()['memory.current'])
        if client:
            cs = snap(client.pid)
            if cs:
                client_samples.append(cs)
        for name, p in processes.items():
            s = snap(p.pid)
            if s:
                samples[name].append(s)
        if client and time.monotonic() - t0 > A.seconds + 20:
            client.kill()
            client.wait()
            raise RuntimeError(f'{label}: workload timed out')
        if A.diagnostics and command and '-u' in command:
            for key, row in DIAG.sockets(dict(processes, iperf_client=client)).items():
                old = socket_peaks.get(key)
                if old:
                    row['drops'] = max(old['drops'], row['drops'])
                    row['rx_queue'] = max(old['rx_queue'], row['rx_queue'])
                socket_peaks[key] = row
        time.sleep(0.2)
    elapsed = time.monotonic() - t0
    after = {name: snap(p.pid) for name, p in processes.items()}
    cg_after = cgroup()
    result = {'case': label, 'wall_seconds': elapsed, 'resources': {}, 'udp_before': udp_before, 'udp_after': udp_counters(), 'socket_peaks': socket_peaks, 'socket_before': socket_before}
    if diagnostic_before is not None:
        result['diagnostics'] = {'before': diagnostic_before, 'after': {'contention': DIAG.contention(run, processes['gateway'].pid), 'metrics': DIAG.metrics(run)}}
    result['container'] = {'cpu_percent_one_core': (cg_after['cpu.stat']['usage_usec'] - cg_before['cpu.stat']['usage_usec']) / elapsed / 10000, 'user_cpu_percent_one_core': (cg_after['cpu.stat']['user_usec'] - cg_before['cpu.stat']['user_usec']) / elapsed / 10000, 'system_cpu_percent_one_core': (cg_after['cpu.stat']['system_usec'] - cg_before['cpu.stat']['system_usec']) / elapsed / 10000, 'peak_memory_mib': cg_memory_peak / 1048576, 'before': cg_before, 'after': cg_after}
    for name in processes:
        b, e = before[name], after[name]
        if b and e:
            result['resources'][name] = {'cpu_seconds': e['cpu_s'] - b['cpu_s'],
                'cpu_percent_one_core': (e['cpu_s'] - b['cpu_s']) / elapsed * 100,
                'peak_rss_mib': max([b['rss_kib'], e['rss_kib']] + [s['rss_kib'] for s in samples[name]]) / 1024,
                'end_pss_mib': e['pss_kib'] / 1024, 'write_bytes': e['write_bytes'] - b['write_bytes'],
                'write_bytes_per_second': (e['write_bytes'] - b['write_bytes']) / elapsed,
                'wchar': e['wchar'] - b['wchar'], 'write_calls': e['syscw'] - b['syscw'], 'fds': e['fds']}
    if client:
        client.wait(timeout=5)
        client_out.seek(0)
        client_err.seek(0)
        stdout, stderr = client_out.read(), client_err.read()
        client_out.close()
        client_err.close()
        usage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        result['resources']['iperf_client'] = {'cpu_percent_one_core': ((usage_after.ru_utime + usage_after.ru_stime) - (usage_before.ru_utime + usage_before.ru_stime)) / elapsed * 100, 'peak_rss_mib': max((s['rss_kib'] for s in client_samples), default=0) / 1024}
        try:
            raw = json.loads(stdout)
        except json.JSONDecodeError:
            raw = {'error': stderr or stdout}
        result['iperf'] = raw
        if client.returncode or raw.get('error'):
            raise RuntimeError(f'{label}: iperf failed: {raw}')
    with (OUT / 'trials.jsonl').open('a') as f:
        f.write(json.dumps(result) + '\n')
    print(json.dumps({'case': label, 'resources': result['resources'], 'throughput_mbps': result.get('iperf', {}).get('end', {}).get('sum_received', {}).get('bits_per_second', 0) / 1e6}), flush=True)
    return result


def config(mode, directory):
    d = {'lan': {'interface': 'xg-lan', 'address': '10.88.0.1/24'}, 'wan': {'interface': 'xg-wan'},
         'storage': {'path': str(directory / 'state.db')}, 'routing': {'fwmark': 1, 'table': 100},
         'dhcp': {'range': ['10.88.0.100', '10.88.0.200'], 'lease': '12h'},
         'dns': {'listen-port': 53, 'grace': '60s', 'upstreams': [{'name': 'local', 'servers': ['udp://10.99.0.2:53'], 'via': 'DIRECT'}], 'default-upstream': 'local'},
         'nodes': [], 'groups': [], 'rules': ['MATCH,DIRECT']}
    if mode in METHODS:
        key = base64.b64encode(bytes(range(16 if mode == 'aes128' else 32))).decode()
        d['nodes'] = [{'name': 'node', 'type': 'ss2022', 'address': '10.99.0.2:8388', 'method': METHODS[mode], 'password': key}]
        d['groups'] = [{'name': 'proxy', 'type': 'select', 'members': ['node'], 'default': 'node'}]
        d['rules'] = ['MATCH,proxy']
        (directory / 'ss.json').write_text(json.dumps({'server': '10.99.0.2', 'server_port': 8388, 'method': METHODS[mode], 'password': key, 'mode': 'tcp_and_udp'}))
    if A.diagnostics:
        d['api'] = {'unix-socket': str(directory / 'diagnostics.sock'), 'ui-directory': None, 'metrics-auth': False}
    # JSON is a YAML subset; avoids a non-stdlib YAML dependency.
    path = directory / 'config.yaml'
    path.write_text(json.dumps(d, indent=2))
    return path


def setup():
    Path('/bpf').mkdir()
    run('mount', '-t', 'bpf', 'bpf', '/bpf')
    os.environ['XGATEWAY_GUARD_PIN_ROOT'] = '/bpf'
    os.environ['NO_COLOR'] = '1'
    for ns in ['g', 'c', 'u']:
        run('ip', 'netns', 'add', ns)
        run('ip', 'link', 'set', 'lo', 'up', ns=ns)
    for gw, peer, ns, ga, pa in [('xg-lan', 'xg-client', 'c', '10.88.0.1/24', '10.88.0.2/24'), ('xg-wan', 'xg-upstream', 'u', '10.99.0.1/24', '10.99.0.2/24')]:
        run('ip', 'link', 'add', gw, 'type', 'veth', 'peer', 'name', peer)
        run('ip', 'link', 'set', gw, 'netns', 'g')
        run('ip', 'link', 'set', peer, 'netns', ns)
        for n, link, address in [('g', gw, ga), (ns, peer, pa)]:
            run('ip', 'addr', 'add', address, 'dev', link, ns=n)
            run('ip', 'link', 'set', link, 'up', ns=n)
            # Fix offloads: equal packet granularity for all modes, capture exact state below.
            run('ethtool', '-K', link, 'gro', 'off', 'gso', 'off', 'tso', 'off', ns=n)
    run('ip', 'route', 'add', 'default', 'via', '10.88.0.1', ns='c')
    run('ip', 'route', 'add', 'default', 'via', '10.99.0.1', ns='u')
    run('ip', 'route', 'add', 'default', 'via', '10.99.0.2', ns='g')
    run('sysctl', '-w', 'net.ipv4.ip_forward=1', 'net.ipv4.conf.all.rp_filter=0', 'net.ipv4.conf.default.rp_filter=0', ns='g')
    for link in ['xg-lan', 'xg-wan']:
        run('sysctl', '-w', f'net.ipv4.conf.{link}.rp_filter=0', ns='g')


def main():
    setup()
    if A.without_flowtable:
        shim = Path('/tmp/xgateway-benchmark-bin')
        shim.mkdir()
        (shim / 'nft').symlink_to('/repo/scripts/benchmarks/nft-without-flowtable.py')
        os.environ['PATH'] = str(shim) + ':' + os.environ['PATH']
        if A.diagnostics:
            os.environ['XGATEWAY_BENCH_LOOPBACK_METRICS'] = '1'
    meta = {'kernel': run('uname', '-a').strip(), 'cpuinfo': Path('/proc/cpuinfo').read_text(),
        'iperf_version': run('iperf3', '--version'), 'ssserver_version': run(A.ss_server, '--version'),
        'arguments': vars(A), 'diagnostic_loopback_fib_guard': 'unconditional LAN drop for 127.0.0.1:9090' if A.diagnostics and A.without_flowtable else None, 'hashes': {p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in [A.daemon, A.bpf_object, A.ss_server]},
        'offloads': {i: run('ethtool', '-k', i, ns='g') for i in ['xg-lan', 'xg-wan']},
        'filesystem': run('df', '-T', '/results'), 'cpu_affinity': {'gateway': A.gateway_cpus, 'client': A.client_cpus, 'ss_and_iperf_server': A.server_cpus}, 'cgroup_initial': cgroup(), 'host_cpu_stat': Path('/proc/stat').read_text(), 'memory_info': Path('/proc/meminfo').read_text()}
    (OUT / 'environment.json').write_text(json.dumps(meta, indent=2))
    iperf_server = start(['iperf3', '-s'], 'u', A.server_cpus, OUT / 'iperf-server.log')
    echo_server = None
    if A.latency:
        echo_server = start(['python3', '/repo/scripts/benchmarks/gateway-latency.py', 'server'], 'u', A.server_cpus, OUT / 'echo-server.log')
    for mode in A.modes:
        directory = OUT / mode
        directory.mkdir(exist_ok=True)
        daemon = ss = None
        try:
            if mode == 'linux':
                rules = 'table inet baseline {\n'
                if not A.without_flowtable:
                    rules += '    flowtable ft {\n        hook ingress priority 0;\n        devices = { "xg-lan", "xg-wan" };\n    }\n'
                rules += '    chain forward {\n        type filter hook forward priority 0; policy accept;\n'
                if not A.without_flowtable:
                    rules += '        ct state established,related flow add @ft;\n'
                rules += '    }\n    chain postrouting {\n        type nat hook postrouting priority 100; policy accept;\n        oifname "xg-wan" masquerade;\n    }\n}\n'
                run('/usr/sbin/nft', '-f', '-', input=rules, ns='g')
            else:
                path = config(mode, directory)
                if mode in METHODS:
                    ss = start([A.ss_server, '-c', str(directory / 'ss.json')] + ([] if A.ss_single_threaded_implicit else ['--single-threaded']), 'u', A.server_cpus, directory / 'ss.log')
                    time.sleep(1)
                    if ss.poll() is not None:
                        raise RuntimeError((directory / 'ss.log').read_text())
                daemon = start([A.daemon, '-c', str(path), '--bpf-object', A.bpf_object] + (['--metrics-listen', '127.0.0.1:9090'] if A.diagnostics else []), 'g', A.gateway_cpus, directory / 'daemon.log')
                deadline = time.monotonic() + 90
                while True:
                    if daemon.poll() is not None:
                        raise RuntimeError((directory / 'daemon.log').read_text()[-10000:])
                    if 'xgateway' in run('nft', 'list', 'tables', ns='g') and 'listeners ready; tc attached' in (directory / 'daemon.log').read_text():
                        break
                    if time.monotonic() > deadline:
                        raise RuntimeError('daemon readiness timeout: ' + (directory / 'daemon.log').read_text()[-10000:])
                    time.sleep(0.2)
            time.sleep(2)
            processes = {'iperf_server': iperf_server}
            if daemon:
                processes['gateway'] = daemon
            if ss:
                processes['ss_server'] = ss
            mode_start = {name: snap(p.pid) for name, p in processes.items()}
            mode_t0 = time.monotonic()
            measure(f'{mode}/idle', processes, duration=A.idle)
            (directory / 'nft.txt').write_text(run('nft', 'list', 'ruleset', ns='g'))
            (directory / 'bpf-maps.json').write_text(run('bpftool', '-j', 'map', 'show'))
            cases = [('tcp-up-1', []), ('tcp-down-1', ['-R']), ('tcp-up-8', ['-P', '8']), ('tcp-down-20mbps', ['-R', '-b', '20M']), ('udp-up-1200', ['-u', '-b', A.udp_large_rate, '-l', '1200']), ('udp-up-64', ['-u', '-b', A.udp_small_rate, '-l', '64']), ('udp-down-1200', ['-R', '-u', '-b', A.udp_large_rate, '-l', '1200']), ('udp-down-64', ['-R', '-u', '-b', A.udp_small_rate, '-l', '64'])]
            if not A.cases:
                cases = [(name, args) for name, args in cases if not name.startswith('udp-down')]
            if A.cases:
                cases = [(name, args) for name, args in cases if name in A.cases]
            if A.only_latency:
                cases = []
            for trial in range(A.repeats):
                for name, extra in cases:
                    measure(f'{mode}/{name}/{trial + 1}', processes, ['iperf3', '-c', '10.99.0.2', '-t', str(A.seconds), '-J', '--connect-timeout', '5000'] + extra)
                    time.sleep(1)
            if A.steady:
                measure(f'{mode}/steady-down-20mbps/1', processes, ['iperf3', '-c', '10.99.0.2', '-t', str(A.seconds), '-J', '--connect-timeout', '5000', '-R', '-b', '20M'])
            if A.latency:
                samples = []
                diagnostic_samples = []
                for _ in range(A.latency_repeats):
                    network_before = DIAG.network(run) if A.diagnostics else None
                    busy_before = DIAG.contention(run, daemon.pid) if A.diagnostics and daemon else None
                    before = {name: snap(p.pid) for name, p in processes.items()}
                    t0 = time.monotonic()
                    sample = json.loads(run('taskset', '-c', A.client_cpus, 'python3', '/repo/scripts/benchmarks/gateway-latency.py', 'client', '--count', str(A.latency_count), '--samples', ns='c'))
                    samples.append(sample)
                    elapsed = time.monotonic() - t0
                    diagnostic_samples.append({'elapsed': elapsed, 'before': before,
                        'after': {name: snap(p.pid) for name, p in processes.items()},
                        'tcp_before': network_before, 'tcp_after': DIAG.network(run) if A.diagnostics else None,
                        'contention_before': busy_before, 'contention_after': DIAG.contention(run, daemon.pid) if A.diagnostics and daemon else None})
                (directory / 'latency-resources.json').write_text(json.dumps(diagnostic_samples, indent=2))
                (directory / 'latency.json').write_text(json.dumps(samples, indent=2))
                print(json.dumps({'case': f'{mode}/latency', 'trials': samples}), flush=True)
            # Let normal five-second statistics collector finish, then record durable footprint.
            measure(f'{mode}/settle', processes, duration=A.settle)
            (directory / 'resource-window.json').write_text(json.dumps({'elapsed_seconds': time.monotonic() - mode_t0, 'before': mode_start, 'after': {name: snap(p.pid) for name, p in processes.items()}}, indent=2))
            (directory / 'bpf-maps-end.json').write_text(run('bpftool', '-j', 'map', 'show'))
            (directory / 'files.json').write_text(json.dumps({str(p.relative_to(directory)): p.stat().st_size for p in directory.rglob('*') if p.is_file()}, indent=2))
        finally:
            stop(daemon)
            stop(ss)
            if mode == 'linux':
                try:
                    run('nft', 'delete', 'table', 'inet', 'baseline', ns='g')
                except RuntimeError:
                    pass
    stop(iperf_server)
    stop(echo_server)


if __name__ == '__main__':
    try:
        main()
    finally:
        for child in reversed(CHILDREN):
            stop(child)
