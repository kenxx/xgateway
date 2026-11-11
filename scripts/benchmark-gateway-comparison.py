#!/usr/bin/env python3
"""Alternate main/candidate runs using frozen daemon/BPF pairs and one harness."""
import argparse
import hashlib
import json
from pathlib import Path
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
p.add_argument('--without-flowtable', action='store_true')
p.add_argument('--modes', nargs='+', default=['direct', 'aes128', 'aes256', 'chacha20'])
a = p.parse_args()
repo = Path(__file__).resolve().parent.parent
out = a.output.resolve()
if out.exists():
    p.error('choose a fresh output directory')
out.mkdir(parents=True)
variants = {}
for name, binaries, ref in [('main', a.baseline_binaries, a.baseline_ref), ('candidate', a.candidate_binaries, a.candidate_ref)]:
    directory = binaries.resolve()
    files = [directory / 'xgatewayd', directory / 'xgateway-ebpf']
    variants[name] = {'commit': subprocess.check_output(['git', 'rev-parse', ref], cwd=repo, text=True).strip(),
        'files': {f.name: {'path': str(f.relative_to(repo)), 'sha256': hashlib.sha256(f.read_bytes()).hexdigest()} for f in files}}
(out / 'comparison.json').write_text(json.dumps({'arguments': {k: str(v) if isinstance(v, Path) else v for k, v in vars(a).items()}, 'variants': variants}, indent=2))


def trial(name, label, args):
    v = variants[name]
    dest = out / label
    cmd = [sys.executable, str(repo / 'scripts/benchmark-gateway.py'), '--output', str(dest), '--source-commit', v['commit'], '--',
           '--daemon', '/repo/' + v['files']['xgatewayd']['path'], '--bpf-object', '/repo/' + v['files']['xgateway-ebpf']['path']]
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
        trial(name, f'round-{r + 1}-{name}', ['--seconds', str(a.seconds), '--repeats', '1', '--idle', '5', '--settle', '5', '--latency', '--modes'] + a.modes)
if a.steady_seconds:
    for name in ['candidate', 'main']:
        trial(name, f'steady-{name}', ['--seconds', str(a.steady_seconds), '--repeats', '0', '--idle', '1', '--settle', '1', '--steady', '--modes', 'direct', 'aes128'])
