#!/usr/bin/env python3
"""Summarize measured gateway trials; preserve raw iperf JSON in trials.jsonl."""
import argparse
import csv
import json
from pathlib import Path
import statistics

p = argparse.ArgumentParser()
p.add_argument('directory', type=Path)
a = p.parse_args()
rows = [json.loads(line) for line in (a.directory / 'trials.jsonl').read_text().splitlines()]
groups = {}
for row in rows:
    key = '/'.join(row['case'].split('/')[:2])
    groups.setdefault(key, []).append(row)
summary = []
for key, trials in groups.items():
    mode, case = key.split('/')
    item = {'mode': mode, 'case': case, 'n': len(trials)}
    metrics = {}
    for row in trials:
        end = row.get('iperf', {}).get('end', {})
        recv = end.get('sum_received', {})
        udp = end.get('sum', {})
        values = {'throughput_mbps': recv.get('bits_per_second', 0) / 1e6,
                  'container_cpu_percent': row['container']['cpu_percent_one_core'],
                  'container_peak_memory_mib': row['container']['peak_memory_mib'],
                  'observed_cpu01_busy_percent': row['gateway_cpu_cores_busy_percent'],
                  'retransmits': end.get('sum_sent', {}).get('retransmits', 0)}
        if 'lost_percent' in udp or 'lost_percent' in recv:
            # iperf3 UDP receiver summary, never sender-side throughput/loss.
            values['udp_lost_percent'] = recv.get('lost_percent', udp.get('lost_percent'))
            values['udp_jitter_ms'] = recv.get('jitter_ms', udp.get('jitter_ms'))
        for name, resource in row['resources'].items():
            for metric in ['cpu_percent_one_core', 'peak_rss_mib', 'end_pss_mib', 'write_bytes_per_second']:
                if metric in resource:
                    values[f'{name}_{metric}'] = resource[metric]
        for k, value in values.items():
            if value is not None:
                metrics.setdefault(k, []).append(value)
    item.update({k: statistics.median(v) for k, v in metrics.items()})
    item['throughput_min_mbps'] = min(metrics['throughput_mbps'])
    item['throughput_max_mbps'] = max(metrics['throughput_mbps'])
    summary.append(item)
(a.directory / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
fields = ['mode', 'case', 'n'] + sorted({k for item in summary for k in item} - {'mode', 'case', 'n'})
with (a.directory / 'summary.csv').open('w') as f:
    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()
    writer.writerows(summary)
print('| Mode | Case | Mbps median [min,max] | Gateway CPU % | RSS MiB | Gateway writes KiB/s | Whole test CPU % |')
print('|---|---|---:|---:|---:|---:|---:|')
for x in summary:
    def fmt(k, scale=1):
        return f'{x[k] / scale:.2f}' if k in x else '—'
    print(f"| {x['mode']} | {x['case']} | {fmt('throughput_mbps')} [{fmt('throughput_min_mbps')},{fmt('throughput_max_mbps')}] | {fmt('gateway_cpu_percent_one_core')} | {fmt('gateway_peak_rss_mib')} | {fmt('gateway_write_bytes_per_second', 1024)} | {fmt('container_cpu_percent')} |")
