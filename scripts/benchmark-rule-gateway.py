#!/usr/bin/env python3
"""Measure actual daemon startup/reload alongside the structure-only fixture.
Uses frozen main/final binaries, real BPF and identical generated IP providers.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
repo = Path(__file__).resolve().parent.parent
out = a.output.resolve()
out.mkdir(exist_ok=False, parents=True)
variants = {'main': 'target/udp-ebpf-comparison/baseline', 'final': 'target/rounds-three-four/final'}
env = {k: v for k, v in os.environ.items() if k not in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH')}
docker = ['docker', '--host=unix:///var/run/docker.sock']
(out / 'manifest.json').write_text(json.dumps({
    'variants': {name: {'files': {f: hashlib.sha256((repo / root / f).read_bytes()).hexdigest() for f in ['xgatewayd', 'xgateway-ebpf']}} for name, root in variants.items()},
    'image': subprocess.check_output(docker + ['image', 'inspect', 'xgateway-baseline:20261111', '--format', '{{.Id}}'], env=env, text=True).strip(),
    'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(), 'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip(),
}, indent=2))
for count in (10000, 100000):
    for name, root in variants.items():
        label = f'{name}-{count}'
        dest = out / label
        dest.mkdir()
        print(label, flush=True)
        command = docker + ['run', '--rm', '--privileged', '--network', 'none', '--pids-limit', '512',
            '-v', f'{repo}:/repo:ro', '-v', f'{dest}:/results', 'xgateway-baseline:20261111',
            'python3', '/repo/scripts/benchmarks/gateway-rule-memory.py', '--daemon', '/repo/' + root + '/xgatewayd',
            '--bpf-object', '/repo/' + root + '/xgateway-ebpf', '--count', str(count)]
        with (out / (label + '.log')).open('w') as log:
            subprocess.run(command, cwd=repo, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
