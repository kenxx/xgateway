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


def consume(label, variant, round_no, expected_modes, business_count):
    d = root / label
    host = json.loads((d / 'host.json').read_text())
    env = json.loads((d / 'environment.json').read_text())
    v = meta['variants'][variant]
    assert host['commit'] == v['commit'], label
    for name, f in v['files'].items():
        assert env['hashes']['/repo/' + f['path']] == f['sha256'], (label, name)
    contexts.add(json.dumps({'cpu_max': host['cpu_max'], 'memory_max': host['memory_max'], 'affinity': env['cpu_affinity'], 'offloads': env['offloads']}, sort_keys=True))
    images.add(host['image'])
    # uname -a includes the disposable container hostname; compare kernel fields.
    parts = env['kernel'].split()
    kernels.add(' '.join([parts[0], *parts[2:]]))
    peers.add(env['hashes']['/repo/target/gateway-baseline-tools/ssserver'])
    harnesses.add(hashlib.sha256((d / 'harness/gateway-runner.py').read_bytes()).hexdigest())
    rows = [json.loads(line) for line in (d / 'trials.jsonl').read_text().splitlines()]
    assert len(rows) == len(expected_modes) * (business_count + 2), (label, len(rows))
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
        if round_no:
            ls = json.loads(latency.read_text())
            assert len(ls) == 3
            for x in ls:
                assert x['fresh']['count'] == x['persistent']['count'] == 500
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
        consume(f'round-{r}-{variant}', variant, r, modes, 6)
if meta['arguments']['steady_seconds']:
    for variant in ['main', 'candidate']:
        consume('steady-' + variant, variant, None, ['direct', 'aes128'], 1)
assert len(images) == len(kernels) == len(peers) == len(harnesses) == len(contexts) == 1


def metrics(r):
    recv = r.get('iperf', {}).get('end', {}).get('sum_received', {})
    mbps = recv.get('bits_per_second', 0) / 1e6
    g = r['resources'].get('gateway', {})
    value = {'mbps': mbps, 'test_cpu_percent': r['container']['cpu_percent_one_core'],
        'gateway_cpu_percent': g.get('cpu_percent_one_core'), 'gateway_rss_mib': g.get('peak_rss_mib'),
        'gateway_write_kib_s': g.get('write_bytes_per_second', 0) / 1024,
        'lost_percent': recv.get('lost_percent', 0), 'jitter_ms': recv.get('jitter_ms', 0),
        'tcp_retransmits': r.get('iperf', {}).get('end', {}).get('sum_sent', {}).get('retransmits', 0)}
    if mbps:
        value['test_cpu_percent_per_gbps'] = value['test_cpu_percent'] / (mbps / 1000)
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
    for metric in ['mbps', 'gateway_cpu_percent', 'test_cpu_percent_per_gbps']:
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
result = {'metadata': meta, 'validation': {'resource_windows': len(records), 'business_samples': sum('iperf' in r for r in records), 'echo_trials': len(echoes), 'database_checks': len(checks), 'identical_image_kernel_peer_harness': True, 'identical_cpu_memory_limits_affinity_offloads': True}, 'summary': summary}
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
