#!/usr/bin/env python3
"""Run the full gateway baseline on the host's real kernel in an isolated container.
Prerequisites: release daemon, matching BPF ELF, official ssserver, Docker image.
Uses Docker's local socket explicitly and never changes the host network namespace.
"""
import argparse
import json
import os
import re
from pathlib import Path
import subprocess
import shutil

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--image', default='xgateway-baseline:20261111')
p.add_argument('--source-commit', help='Commit of the frozen daemon/BPF pair, recorded separately from this harness checkout')
p.add_argument('runner_args', nargs=argparse.REMAINDER)
a = p.parse_args()
repo = Path(__file__).resolve().parent.parent
out = a.output.resolve()
if (out / 'trials.jsonl').exists():
    p.error('output contains previous trials; choose a fresh directory')
out.mkdir(parents=True, exist_ok=True)
env = {k: v for k, v in os.environ.items() if k not in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH')}
docker = ['docker', '--host=unix:///var/run/docker.sock']
checkout = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip()
source_ref = a.source_commit or 'HEAD'
# Frozen builds may come from a separate clone containing an unpublished
# snapshot commit. Its full identity need not exist in this harness checkout.
source = source_ref.lower() if re.fullmatch(r'[0-9a-fA-F]{40}', source_ref) else subprocess.check_output(['git', 'rev-parse', '--verify', source_ref + '^{commit}'], cwd=repo, text=True).strip()
cpu_info = json.loads(subprocess.check_output(['lscpu', '--json'], text=True))
cpu_identity = {row['field']: row['data'] for row in cpu_info['lscpu'] if row['field'] in (
    'Architecture:', 'CPU(s):', 'Vendor ID:', 'Model name:', 'CPU family:', 'Model:',
    'Thread(s) per core:', 'Core(s) per socket:', 'Socket(s):', 'Stepping:')}
meta = {'commit': source, 'checkout_commit': checkout,
        'git_status': subprocess.check_output(['git', 'status', '--short'], cwd=repo, text=True),
        'lscpu': cpu_info, 'cpu_identity': cpu_identity,
        'image': json.loads(subprocess.check_output(docker + ['image', 'inspect', a.image], env=env))[0]['Id'],
        'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
        'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip()}
harness = out / 'harness'
harness.mkdir(exist_ok=True)
for path in [Path(__file__), *sorted((repo / 'scripts/benchmarks').glob('gateway*')), repo / 'scripts/benchmarks/nft-without-flowtable.py', repo / 'scripts/benchmarks/summarize-gateway.py']:
    if path.is_file():
        shutil.copyfile(path, harness / path.name)
(out / 'host.json').write_text(json.dumps(meta, indent=2))
args = a.runner_args[1:] if a.runner_args[:1] == ['--'] else a.runner_args
cmd = docker + ['run', '--rm', '--privileged', '--network', 'none', '--pids-limit', '512',
                '-v', f'{repo}:/repo:ro', '-v', f'{out}:/results', a.image,
                'python3', '/repo/scripts/benchmarks/gateway-runner.py'] + args
raise SystemExit(subprocess.call(cmd, env=env))
