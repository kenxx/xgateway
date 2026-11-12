#!/usr/bin/env python3
"""Summarize paired followup runs; preserve per-trial losses and failure counts."""
import argparse
import json
from pathlib import Path
import statistics

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('root', type=Path)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
groups = {}
latency = {}
for run in sorted(a.root.iterdir()):
    if not run.is_dir() or not (run/'trials.jsonl').exists():
        continue
    variant = run.name.split('-', 1)[1]
    family = 'paired' if run.name.startswith('r') and run.name[1:2].isdigit() else run.name.split('-', 1)[0]
    for line in (run/'trials.jsonl').read_text().splitlines():
        row = json.loads(line)
        if 'iperf' not in row:
            continue
        mode, case, _ = row['case'].split('/')
        end = row['iperf']['end']['sum_received']
        gateway = row['resources']['gateway']
        cpu = gateway['cpu_percent_one_core']
        throughput = end['bits_per_second']/1e6
        d = row.get('diagnostics', {})
        drops = {key: d['after']['metrics'][key] - value for key, value in d.get('before',{}).get('metrics',{}).items()}
        entry = {'run':run.name,'mbps':throughput,'gateway_cpu_percent':cpu,
            'cpu_seconds_per_gbit': cpu/100/(throughput/1000) if throughput else None,
            'rss_mib':gateway['peak_rss_mib'],'pss_mib':gateway['end_pss_mib'],
            'container_cpu_percent':row['container']['cpu_percent_one_core'],
            'container_peak_memory_mib':row['container']['peak_memory_mib'],
            'write_kib_per_second':gateway['write_bytes_per_second']/1024,
            'loss_percent':end.get('lost_percent',0),'lost_packets':end.get('lost_packets',0),
            'socket_rcvbuf_drops':{ns:row['udp_after'][ns]['RcvbufErrors']-values['RcvbufErrors'] for ns,values in row['udp_before'].items()},
            'application_drops':drops,
            'ss_cpu_percent':row['resources'].get('ss_server',{}).get('cpu_percent_one_core')}
        if d.get('before',{}).get('contention',{}).get('supported'):
            entry['ingress_busy'] = d['after']['contention']['ingress_busy']-d['before']['contention']['ingress_busy']
        groups.setdefault('/'.join([family,variant,mode,case]),[]).append(entry)
    for path in sorted(run.glob('*/latency.json')):
        mode = path.parent.name
        for row in json.loads(path.read_text()):
            for kind in ['fresh','persistent']:
                entry = row[kind]
                latency.setdefault('/'.join([family,variant,mode,kind]),[]).append({
                    'run':run.name, **{key:entry.get(key) for key in ['count','target_count','attempts','failures','errors','setup_errors','skipped','requests_per_second','p50_ms','p95_ms','p99_ms','mean_ms','max_ms']}})
summary = {'business':{},'latency':{}}
for key, rows in groups.items():
    summary['business'][key] = {'n':len(rows), 'median':{field:statistics.median(row[field] for row in rows) for field in ['mbps','gateway_cpu_percent','cpu_seconds_per_gbit','rss_mib','pss_mib','write_kib_per_second','loss_percent','container_cpu_percent','container_peak_memory_mib']}, 'trials':rows}
for key, rows in latency.items():
    summary['latency'][key] = {'n':len(rows),'cps_median':statistics.median(row['requests_per_second'] for row in rows),
        'p95_ms_median':statistics.median(row['p95_ms'] for row in rows if row['p95_ms'] is not None),
        'max_ms':max(row['max_ms'] or 0 for row in rows), 'successful':sum(row['count'] for row in rows),
        'failed':sum(row['failures'] for row in rows), 'skipped':sum(row['skipped'] for row in rows),
        'setup_errors':sum(sum(row['setup_errors'].values()) for row in rows),'trials':rows}
a.output.parent.mkdir(parents=True,exist_ok=True)
a.output.write_text(json.dumps(summary,indent=2)+'\n')
