#!/usr/bin/env python3
"""Validate and aggregate alternating full-gateway runs, optionally archive them."""
import argparse
import csv
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import statistics

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('directory', type=Path)
p.add_argument('--archive', type=Path)
a = p.parse_args()
root = a.directory
meta = json.loads((root / 'comparison.json').read_text())
rounds = meta['arguments']['rounds']
modes = meta['arguments']['modes']
records, runs, echoes, checks = [], {}, [], {}
images, kernels, peers, harnesses, contexts = set(), set(), set(), set(), set()
workloads = {'round': set(), 'steady': set()}
default_cases = ['tcp-up-1', 'tcp-down-1', 'tcp-up-8', 'tcp-down-20mbps', 'udp-up-1200', 'udp-up-64']


def consume(label, variant, round_no, expected_modes, business_cases):
    d = root / label
    host = json.loads((d / 'host.json').read_text())
    env = json.loads((d / 'environment.json').read_text())
    v = meta['variants'][variant]
    assert host['commit'] == v['commit'], label
    for name, f in v['files'].items():
        assert env['hashes']['/repo/' + f['path']] == f['sha256'], (label, name)
    contexts.add(json.dumps({'cpu_max': host['cpu_max'], 'memory_max': host['memory_max'], 'cpu_identity': host.get('cpu_identity'), 'affinity': env['cpu_affinity'], 'offloads': env['offloads']}, sort_keys=True))
    images.add(host['image'])
    # uname -a includes the disposable container hostname; compare kernel fields.
    parts = env['kernel'].split()
    kernels.add(' '.join([parts[0], *parts[2:]]))
    peer_path = env['arguments']['ss_server']
    peer_hash = env['hashes'][peer_path]
    peers.add(peer_hash)
    if 'peer' in meta:
        assert peer_path == '/repo/' + meta['peer']['path'], label
        assert peer_hash == meta['peer']['sha256'], label
    harnesses.add(hashlib.sha256((d / 'harness/gateway-runner.py').read_bytes()).hexdigest())
    workloads['round' if round_no else 'steady'].add(json.dumps({
        k: v for k, v in env['arguments'].items() if k not in ['output', 'daemon', 'bpf_object']
    }, sort_keys=True))
    rows = [json.loads(line) for line in (d / 'trials.jsonl').read_text().splitlines()]
    assert {r['case'] for r in rows} == {
        f'{mode}/{case}' for mode in expected_modes
        for case in ['idle', 'settle', *[f'{case}/1' for case in business_cases]]
    }, (label, [r['case'] for r in rows])
    assert len({r['case'] for r in rows}) == len(rows), label
    state = {}
    for r in rows:
        assert r['wall_seconds'] > 0
        if 'iperf' in r:
            assert not r['iperf'].get('error'), (label, r['case'])
            recv = r['iperf']['end']['sum_received']
            assert recv['bits_per_second'] > 0
            assert 0 <= recv.get('lost_percent', 0) <= 100
        records.append({'run': label, 'variant': variant, 'round': round_no, **r})
    for mode in expected_modes:
        md = d / mode
        window = json.loads((md / 'resource-window.json').read_text())
        state[mode] = {'resource_window': window}
        for name in ['config.yaml', 'nft.txt', 'bpf-maps.json', 'bpf-maps-end.json', 'files.json']:
            f = md / name
            if f.exists():
                state[mode][name] = json.loads(f.read_text()) if f.suffix == '.json' else f.read_text()
        latency = md / 'latency.json'
        if round_no and not meta['arguments'].get('no_latency', False):
            ls = json.loads(latency.read_text())
            assert len(ls) == meta['arguments'].get('latency_repeats', 3)
            for x in ls:
                expected = meta['arguments'].get('latency_count', 500)
                for workload in ['fresh', 'persistent']:
                    sample = x[workload]
                    # count is successful exchanges, not attempted requests.
                    # Preserve failed/setup-skipped trials and make the failure
                    # visible in validation instead of dropping the whole run.
                    assert sample.get('target_count', expected) == expected
                    successes = sample['count']
                    failures = sample.get('failures', 0)
                    attempts = sample.get('attempts', successes + failures)
                    skipped = sample.get('skipped', expected - attempts)
                    assert min(successes, failures, attempts, skipped) >= 0
                    assert successes + failures == attempts and attempts + skipped == expected
                echoes.append({'run': label, 'variant': variant, 'round': round_no, 'mode': mode, **x})
        database = md / 'state.db'
        if database.exists():
            assert not database.with_name(database.name + '-wal').exists(), database
            with sqlite3.connect(f'file:{database.resolve()}?mode=ro&immutable=1', uri=True) as db:
                check = db.execute('PRAGMA quick_check').fetchone()[0]
                assert check == 'ok', database
                totals = list(db.execute('SELECT client_id,node,user_id,upload,download FROM traffic_totals'))
                assert sum(int(t[3]) + int(t[4]) for t in totals) > 0
                if mode in ['aes128', 'aes256', 'chacha20']:
                    assert any(t[1] == 'node' and int(t[3]) + int(t[4]) > 0 for t in totals)
                checks[label + '/' + mode] = {'quick_check': check, 'traffic_totals': totals}
    runs[label] = {'host': host, 'environment': env, 'modes': state}


for r in range(1, rounds + 1):
    for variant in ['main', 'candidate']:
        consume(f'round-{r}-{variant}', variant, r, modes, meta['arguments'].get('cases') or default_cases)
if meta['arguments']['steady_seconds']:
    for variant in ['main', 'candidate']:
        consume('steady-' + variant, variant, None, ['direct', 'aes128'], ['steady-down-20mbps'])
assert len(images) == len(kernels) == len(peers) == len(harnesses) == len(contexts) == 1
assert all(len(variants) <= 1 for variants in workloads.values()), 'workload parameters differ between variants'


def metrics(r):
    recv = r.get('iperf', {}).get('end', {}).get('sum_received', {})
    udp = r.get('iperf', {}).get('end', {}).get('sum', {})
    mbps = recv.get('bits_per_second', 0) / 1e6
    g = r['resources'].get('gateway', {})
    value = {'mbps': mbps, 'test_cpu_percent': r['container']['cpu_percent_one_core'],
        'gateway_cpu_percent': g.get('cpu_percent_one_core'), 'gateway_rss_mib': g.get('peak_rss_mib'),
        'gateway_write_kib_s': g.get('write_bytes_per_second', 0) / 1024,
        'lost_percent': recv.get('lost_percent', udp.get('lost_percent', 0)), 'jitter_ms': recv.get('jitter_ms', udp.get('jitter_ms', 0)),
        'tcp_retransmits': r.get('iperf', {}).get('end', {}).get('sum_sent', {}).get('retransmits', 0)}
    if mbps:
        value['test_cpu_percent_per_gbps'] = value['test_cpu_percent'] / (mbps / 1000)
        if value['gateway_cpu_percent'] is not None:
            # Process CPU covers the measurement window, including workload
            # startup/teardown. Divide by delivered bytes, not the shorter iperf
            # throughput interval. Reconstruct CPU time for older raw records.
            cpu_seconds = g.get('cpu_seconds', value['gateway_cpu_percent'] / 100 * r['wall_seconds'])
            received_bytes = recv.get('bytes')
            if received_bytes is None and 'seconds' in recv:
                received_bytes = recv['bits_per_second'] * recv['seconds'] / 8
            if received_bytes:
                value['gateway_cpu_seconds_per_gbit'] = cpu_seconds / (received_bytes * 8 / 1e9)
    return {k: v for k, v in value.items() if v is not None}


groups = {}
for r in records:
    case = '/'.join(r['case'].split('/')[:2])
    groups.setdefault((case, r['variant']), []).append(r)
summary = []
for case in sorted({key[0] for key in groups}):
    item = {'case': case}
    for variant in ['main', 'candidate']:
        rows = groups[(case, variant)]
        ms = [metrics(r) for r in rows]
        item[variant] = {k: statistics.median(m[k] for m in ms) for k in ms[0]}
        item[variant]['n'] = len(rows)
        item[variant]['mbps_range'] = [min(m['mbps'] for m in ms), max(m['mbps'] for m in ms)]
    for metric in ['mbps', 'gateway_cpu_percent', 'gateway_cpu_seconds_per_gbit', 'test_cpu_percent_per_gbps']:
        b = item['main'].get(metric, 0)
        c = item['candidate'].get(metric, 0)
        if b and c is not None:
            item[metric + '_change_percent'] = (c / b - 1) * 100
    item['paired_rounds'] = []
    if not case.endswith(('idle', 'settle')) and 'steady-' not in case:
        for round_no in range(1, rounds + 1):
            pair = {variant: metrics(next(r for r in groups[(case, variant)] if r['round'] == round_no)) for variant in ['main', 'candidate']}
            item['paired_rounds'].append({'round': round_no, **pair})
    summary.append(item)
latency_summary = []
for mode in modes:
    for workload in ['fresh', 'persistent']:
        item = {'mode': mode, 'workload': workload}
        for variant in ['main', 'candidate']:
            samples = [row[workload] for row in echoes if row['mode'] == mode and row['variant'] == variant]
            if samples:
                requested = sum(row.get('target_count', meta['arguments'].get('latency_count', 500)) for row in samples)
                successes = sum(row['count'] for row in samples)
                failures = sum(row.get('failures', 0) for row in samples)
                skipped = sum(row.get('skipped', row.get('target_count', meta['arguments'].get('latency_count', 500)) - row.get('attempts', row['count'] + row.get('failures', 0))) for row in samples)
                setup_errors = sum(bool(row.get('setup_errors')) for row in samples)
                metric_values = {metric: [row[metric] for row in samples if row.get(metric) is not None]
                    for metric in ['requests_per_second', 'p50_ms', 'p95_ms', 'p99_ms']}
                item[variant] = {'n': len(samples), 'requested': requested, 'successes': successes,
                    'success_fraction': successes / requested if requested else 0,
                    'failures': failures, 'skipped': skipped, 'setup_error_trials': setup_errors,
                    'all_requests_succeeded': successes == requested and not setup_errors,
                    **{metric: statistics.median(values) if values else None for metric, values in metric_values.items()}}
        if 'main' in item:
            latency_summary.append(item)
echo_summaries = [row[variant] for row in latency_summary for variant in ['main', 'candidate']]
result = {'metadata': meta, 'validation': {'resource_windows': len(records), 'business_samples': sum('iperf' in r for r in records), 'echo_trials': len(echoes), 'database_checks': len(checks), 'identical_image_kernel_peer_harness': True, 'identical_cpu_memory_limits_affinity_offloads': True, 'identical_workload_parameters': True,
    'echo_validation': ('passed' if all(row['all_requests_succeeded'] for row in echo_summaries) else 'failed') if echo_summaries else 'not_run',
    'all_echo_requests_succeeded': all(row['all_requests_succeeded'] for row in echo_summaries) if echo_summaries else None,
    'echo_successes': sum(row['successes'] for row in echo_summaries),
    'echo_failures': sum(row['failures'] for row in echo_summaries),
    'echo_skipped': sum(row['skipped'] for row in echo_summaries),
    'echo_setup_error_trials': sum(row['setup_error_trials'] for row in echo_summaries)},
    'summary': summary, 'latency': latency_summary,
    'latency_note': 'CPS includes failed-attempt time; quantiles describe successful requests and are medians of per-trial quantiles. Consult success counts before comparing latency.'}
(root / 'comparison-summary.json').write_text(json.dumps(result, indent=2) + '\n')
flat = []
for s in summary:
    row = {'case': s['case']}
    for variant in ['main', 'candidate']:
        row.update({variant + '_' + k: v for k, v in s[variant].items() if k != 'mbps_range'})
    row.update({k: v for k, v in s.items() if k.endswith('_change_percent')})
    flat.append(row)
with (root / 'comparison-summary.csv').open('w') as f:
    fields = ['case'] + sorted(set().union(*(r.keys() for r in flat)) - {'case'})
    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()
    writer.writerows(flat)
if a.archive:
    dest = a.archive
    dest.mkdir(parents=True, exist_ok=False)
    for name in ['comparison.json', 'comparison-summary.json', 'comparison-summary.csv']:
        shutil.copyfile(root / name, dest / name)
    for name, data in [('trials.jsonl.gz', records), ('runs.json.gz', runs), ('echo-trials.json.gz', echoes)]:
        with gzip.GzipFile(filename=str(dest / name), mode='wb', mtime=0) as f:
            if isinstance(data, list):
                f.write(('\n'.join(json.dumps(r) for r in data) + '\n').encode())
            else:
                f.write(json.dumps(data).encode())
    (dest / 'sqlite-checks.json').write_text(json.dumps(checks, indent=2) + '\n')
print(json.dumps(result['validation']))
for s in summary:
    if s['main']['mbps']:
        print(s['case'], 'Mbps', round(s['main']['mbps'], 2), '->', round(s['candidate']['mbps'], 2), 'CPU/Gbps delta %', round(s['test_cpu_percent_per_gbps_change_percent'], 2))
