#!/usr/bin/env python3
"""Summarize raw, independent samples; retain loss and namespace UDP errors."""
import argparse
import json
from pathlib import Path
import statistics

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('directory', type=Path)
p.add_argument('--kind', choices=['cache', 'buffers', 'comparison'], required=True)
a = p.parse_args()
groups = {}
exclusions = json.loads((a.directory / "exclusions.json").read_text()) if (a.directory / "exclusions.json").exists() else []
excluded_rows = 0
for file in sorted(a.directory.glob('*/trials.jsonl')):
    label = file.parent.name
    parts = label.split('-')
    if a.kind == 'cache':
        dimensions = {'rate': parts[1], 'gateway': parts[2][1:], 'server': parts[3][1:]}
    elif a.kind == 'buffers':
        dimensions = {'buffer': int(parts[1])}
    else:
        dimensions = {'variant': parts[-1], 'window': 'steady' if label.startswith('steady-') else 'business'}
    for line in file.read_text().splitlines():
        row = json.loads(line)
        mode, case = row['case'].split('/')[:2]
        if any(item['directory'] == label and item['mode'] == mode for item in exclusions):
            excluded_rows += 1
            continue
        key = json.dumps(dict(dimensions, mode=mode, case=case), sort_keys=True)
        end = row.get('iperf', {}).get('end', {})
        receiver = end.get('sum_received', end.get('sum', {}))
        udp = end.get('sum', {})
        mbps = receiver.get('bits_per_second', 0) / 1e6
        values = {'throughput_mbps': mbps, 'container_cpu': row['container']['cpu_percent_one_core'],
            'retransmits': end.get('sum_sent', {}).get('retransmits', 0)}
        if 'lost_percent' in receiver or 'lost_percent' in udp:
            values['lost_percent'] = receiver.get('lost_percent', udp.get('lost_percent'))
        for process, resources in row['resources'].items():
            for metric in ['cpu_percent_one_core', 'peak_rss_mib', 'write_bytes_per_second']:
                if metric in resources:
                    values[process + '_' + metric] = resources[metric]
            if mbps and 'cpu_percent_one_core' in resources:
                values[process + '_cpu_seconds_per_gigabit'] = resources['cpu_percent_one_core'] * 10 / mbps
        for ns, before in row.get('udp_before', {}).items():
            for metric in ['InErrors', 'RcvbufErrors', 'SndbufErrors', 'NoPorts']:
                values[f'udp_{ns}_{metric}'] = row['udp_after'][ns][metric] - before[metric]
        groups.setdefault(key, []).append({'sample': label, 'values': values})
summary = []
for key, samples in sorted(groups.items()):
    result = dict(json.loads(key), n=len(samples))
    for metric in sorted({m for s in samples for m in s['values']}):
        values = [s['values'][metric] for s in samples if metric in s['values']]
        result[metric] = {'median': statistics.median(values), 'min': min(values), 'max': max(values), 'samples': values}
    summary.append(result)
(a.directory / 'summary.json').write_text(json.dumps(summary, indent=2))
print(json.dumps({'groups': len(summary), 'samples': sum(len(v) for v in groups.values()), 'excluded_rows': excluded_rows}))
