#!/usr/bin/env python3
"""Alternate main, rounds-1/2 and final frozen pairs, then steady traffic/latency.
Uses the same official remote SS server for all three gateway variants. The
four-way cache experiment is separate, so remote fixes cannot mask regressions.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--rounds', type=int, default=2)
p.add_argument('--seconds', type=int, default=5)
p.add_argument('--steady-seconds', type=int, default=60)
p.add_argument('--focus-uplink', action='store_true', help='Compare rounds12/final AES256 and ChaCha single uploads; no steady phase')
p.add_argument('--only-steady', action='store_true', help='Skip saturation rounds; cover at least one 30-second statistics flush')
a = p.parse_args()
repo = Path(__file__).resolve().parent.parent
out = a.output.resolve()
out.mkdir(exist_ok=False, parents=True)
final = json.loads((repo / 'target/rounds-three-four/final/source.json').read_text())['commit']
variants = {
    'main': ('target/udp-ebpf-comparison/baseline', '21794ff'),
    'rounds12': ('target/udp-ebpf-comparison/candidate', '65ca5fb'),
    'final': ('target/rounds-three-four/final', final),
}
if a.focus_uplink:
    variants.pop('main')
manifest = {}
for name, (directory, ref) in variants.items():
    manifest[name] = {'commit': subprocess.check_output(['git', 'rev-parse', ref], cwd=repo, text=True).strip(),
        'hashes': {filename: hashlib.sha256((repo / directory / filename).read_bytes()).hexdigest() for filename in ['xgatewayd', 'xgateway-ebpf']}}
(out / 'manifest.json').write_text(json.dumps({'variants': manifest, 'seconds': a.seconds, 'rounds': 0 if a.only_steady else a.rounds, 'steady_seconds': a.steady_seconds}, indent=2))

def trial(name, label, args):
    directory, _ = variants[name]
    command = [sys.executable, str(repo / 'scripts/benchmark-gateway.py'), '--output', str(out / label),
        '--source-commit', manifest[name]['commit'], '--',
        '--daemon', '/repo/' + directory + '/xgatewayd', '--bpf-object', '/repo/' + directory + '/xgateway-ebpf',
        '--without-flowtable'] + args
    print(label, flush=True)
    with (out / (label + '.log')).open('w') as log:
        subprocess.run(command, cwd=repo, stdout=log, stderr=subprocess.STDOUT, check=True)

for round_index in range(0 if a.only_steady else a.rounds):
    order = list(variants) if round_index % 2 == 0 else list(reversed(variants))
    for name in order:
        workload = ['--modes', 'aes256', 'chacha20', '--cases', 'tcp-up-1'] if a.focus_uplink else [
            '--modes', 'direct', 'aes128', 'aes256', 'chacha20', '--cases',
            'tcp-up-1', 'tcp-down-1', 'tcp-up-8', 'udp-up-1200', 'udp-up-64']
        trial(name, f'r{round_index + 1}-{name}', ['--seconds', str(a.seconds), '--repeats', '1', '--idle', '0', '--settle', '0'] + workload)
for name in ([] if a.focus_uplink else variants):
    trial(name, f'steady-{name}', ['--seconds', str(a.steady_seconds), '--repeats', '1', '--idle', '10', '--settle', '5', '--latency',
        '--modes', 'direct', 'aes128', '--cases', 'tcp-down-20mbps'])
