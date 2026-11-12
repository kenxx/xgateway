#!/usr/bin/env python3
"""Compare 8/32/64KiB with one benchmark-feature binary; no parallel load."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--rounds', type=int, default=2)
p.add_argument('--seconds', type=int, default=5)
a = p.parse_args()
repo = Path(__file__).resolve().parent.parent
out = a.output.resolve()
out.mkdir(exist_ok=False, parents=True)
root = 'target/rounds-three-four/tcp-experiment'
files = [root + '/xgatewayd', root + '/xgateway-ebpf', 'target/gateway-baseline-tools/ssserver']
env = {k: v for k, v in os.environ.items() if k not in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH')}
docker = ['docker', '--host=unix:///var/run/docker.sock']
(out / 'manifest.json').write_text(json.dumps({
    'checkout': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip(),
    'hashes': {path: hashlib.sha256((repo / path).read_bytes()).hexdigest() for path in files},
    'image': subprocess.check_output(docker + ['image', 'inspect', 'xgateway-baseline:20261111', '--format', '{{.Id}}'], env=env, text=True).strip(),
    'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
    'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip(),
    'seconds': a.seconds, 'rounds': a.rounds,
}, indent=2))
for round_index in range(a.rounds):
    sizes = [8192, 32768, 65536] if round_index % 2 == 0 else [65536, 32768, 8192]
    for size in sizes:
        label = f'r{round_index + 1}-{size}'
        dest = out / label
        dest.mkdir()
        command = docker + ['run', '--rm', '--privileged', '--network', 'none', '--pids-limit', '512',
            '-e', f'XGATEWAY_BENCH_TCP_BUFFER={size}',
            '-v', f'{repo}:/repo:ro', '-v', f'{dest}:/results', 'xgateway-baseline:20261111',
            'python3', '/repo/scripts/benchmarks/gateway-runner.py',
            '--daemon', '/repo/' + files[0], '--bpf-object', '/repo/' + files[1],
            '--without-flowtable', '--seconds', str(a.seconds), '--repeats', '1', '--idle', '0', '--settle', '0',
            '--modes', 'direct', 'aes128', 'aes256', 'chacha20', '--cases', 'tcp-up-1', 'tcp-down-1', 'tcp-up-8']
        print(label, flush=True)
        with (out / (label + '.log')).open('w') as log:
            subprocess.run(command, cwd=repo, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
