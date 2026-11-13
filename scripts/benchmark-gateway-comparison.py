#!/usr/bin/env python3
"""Alternate main/candidate runs using frozen daemon/BPF pairs and one harness."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--baseline-binaries', type=Path, required=True)
p.add_argument('--candidate-binaries', type=Path, required=True)
p.add_argument('--baseline-ref', default='main')
p.add_argument('--candidate-ref', default='HEAD')
p.add_argument('--rounds', type=int, default=3)
p.add_argument('--seconds', type=int, default=5)
p.add_argument('--steady-seconds', type=int, default=60)
p.add_argument('--image', default='xgateway-baseline:20261111')
p.add_argument('--ss-server', type=Path, default=Path('target/gateway-baseline-tools/ssserver'), help='Frozen peer binary inside this checkout')
p.add_argument('--ss-single-threaded-implicit', action='store_true')
p.add_argument('--gateway-cpus', default='0,1')
p.add_argument('--client-cpus', default='2')
p.add_argument('--server-cpus', default='3')
p.add_argument('--diagnostics', action='store_true')
p.add_argument('--no-latency', action='store_true')
p.add_argument('--latency-count', type=int, default=500)
p.add_argument('--latency-repeats', type=int, default=3)
p.add_argument('--cases', nargs='+', choices=['tcp-up-1', 'tcp-down-1', 'tcp-up-8', 'tcp-down-20mbps', 'udp-up-1200', 'udp-up-64', 'udp-down-1200', 'udp-down-64'])
p.add_argument('--without-flowtable', action='store_true')
p.add_argument('--modes', nargs='+', default=['direct', 'aes128', 'aes256', 'chacha20'])
a = p.parse_args()
if a.rounds < 0 or a.seconds <= 0 or a.steady_seconds < 0 or not (a.rounds or a.steady_seconds):
    p.error('choose nonnegative rounds/steady duration, a positive trial duration, and at least one phase')
if a.latency_count <= 0 or a.latency_repeats <= 0:
    p.error('latency count and repeats must be positive')
repo = Path(__file__).resolve().parent.parent
out = a.output.resolve()
if out.exists():
    p.error('choose a fresh output directory')
out.mkdir(parents=True)
variants = {}
for name, binaries, ref in [('main', a.baseline_binaries, a.baseline_ref), ('candidate', a.candidate_binaries, a.candidate_ref)]:
    directory = binaries.resolve()
    files = [directory / 'xgatewayd', directory / 'xgateway-ebpf']
    commit = ref.lower() if re.fullmatch(r'[0-9a-fA-F]{40}', ref) else subprocess.check_output(['git', 'rev-parse', '--verify', ref + '^{commit}'], cwd=repo, text=True).strip()
    variants[name] = {'commit': commit,
        'files': {f.name: {'path': str(f.relative_to(repo)), 'sha256': hashlib.sha256(f.read_bytes()).hexdigest()} for f in files}}
peer = a.ss_server.resolve()
peer_path = str(peer.relative_to(repo))
(out / 'comparison.json').write_text(json.dumps({'arguments': {k: str(v) if isinstance(v, Path) else v for k, v in vars(a).items()}, 'variants': variants,
    'peer': {'path': peer_path, 'sha256': hashlib.sha256(peer.read_bytes()).hexdigest()}}, indent=2))


def trial(name, label, args):
    v = variants[name]
    dest = out / label
    cmd = [sys.executable, str(repo / 'scripts/benchmark-gateway.py'), '--image', a.image, '--output', str(dest), '--source-commit', v['commit'], '--',
           '--daemon', '/repo/' + v['files']['xgatewayd']['path'], '--bpf-object', '/repo/' + v['files']['xgateway-ebpf']['path'],
           '--ss-server', '/repo/' + peer_path, '--gateway-cpus', a.gateway_cpus, '--client-cpus', a.client_cpus, '--server-cpus', a.server_cpus]
    if a.ss_single_threaded_implicit:
        cmd.append('--ss-single-threaded-implicit')
    if a.diagnostics:
        cmd.append('--diagnostics')
    if a.without_flowtable:
        cmd.append('--without-flowtable')
    cmd += args
    print(f'Starting {label}', flush=True)
    with (out / (label + '.log')).open('w') as log:
        result = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, cwd=repo)
    if result.returncode:
        raise RuntimeError(f'{label} failed: see {out / (label + ".log")}')
    subprocess.run([sys.executable, str(repo / 'scripts/benchmarks/summarize-gateway.py'), str(dest)], check=True, stdout=subprocess.DEVNULL)
    print(f'Completed {label}', flush=True)


for r in range(a.rounds):
    for name in (['main', 'candidate'] if r % 2 == 0 else ['candidate', 'main']):
        args = ['--seconds', str(a.seconds), '--repeats', '1', '--idle', '5', '--settle', '5', '--modes'] + a.modes
        if a.cases:
            args += ['--cases'] + a.cases
        if not a.no_latency:
            args += ['--latency', '--latency-count', str(a.latency_count), '--latency-repeats', str(a.latency_repeats)]
        trial(name, f'round-{r + 1}-{name}', args)
if a.steady_seconds:
    for name in ['candidate', 'main']:
        trial(name, f'steady-{name}', ['--seconds', str(a.steady_seconds), '--repeats', '0', '--idle', '1', '--settle', '1', '--steady', '--modes', 'direct', 'aes128'])
