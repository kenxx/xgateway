#!/usr/bin/env python3
"""Same-binary, reverse-order CPS ablation. No builds or parallel workloads."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--rounds', type=int, default=3)
p.add_argument('--count', type=int, default=1000)
p.add_argument('--warmup-seconds', type=int, default=0)
a = p.parse_args()
repo = Path(__file__).resolve().parent.parent
out = a.output.resolve()
out.mkdir(exist_ok=False, parents=True)
root = 'target/short-udp-followup/probe'
variants = {
    'small-legacy': ('8192', '0', 'legacy'),
    'large-legacy': ('asymmetric', '0', 'legacy'),
    'large-nodelay': ('asymmetric', '1', 'legacy'),
    'large-backoff': ('asymmetric', '1', 'backoff'),
    'small-backoff': ('8192', '1', 'backoff'),
}
env = {k: v for k, v in os.environ.items() if k not in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH')}
docker = ['docker', '--host=unix:///var/run/docker.sock']
(out / 'manifest.json').write_text(json.dumps({
    'variants': variants, 'source': (repo / root / 'source-commit.txt').read_text().strip(),
    'binary_hashes': {name: hashlib.sha256((repo / root / name).read_bytes()).hexdigest() for name in ['xgatewayd','xgateway-ebpf']},
    'image': subprocess.check_output(docker + ['image','inspect','xgateway-baseline:20261111','--format','{{.Id}}'],env=env,text=True).strip(),
    'rounds': a.rounds, 'count': a.count, 'warmup_seconds': a.warmup_seconds,
}, indent=2))
for n in range(a.rounds):
    names = list(variants) if n % 2 == 0 else list(reversed(variants))
    for name in names:
        size, nodelay, retry = variants[name]
        label = f'r{n + 1}-{name}'
        dest = out / label
        dest.mkdir()
        command = docker + ['run','--rm','--privileged','--network','none','--pids-limit','512',
            '-e', f'XGATEWAY_BENCH_TCP_BUFFER={size}', '-e', f'XGATEWAY_BENCH_NODELAY={nodelay}',
            '-e', f'XGATEWAY_BENCH_CONTROL_RETRY={retry}',
            '-v',f'{repo}:/repo:ro','-v',f'{dest}:/results','xgateway-baseline:20261111',
            'python3','/repo/scripts/benchmarks/gateway-runner.py',
            '--daemon','/repo/'+root+'/xgatewayd','--bpf-object','/repo/'+root+'/xgateway-ebpf',
            '--without-flowtable','--diagnostics','--idle','0','--settle','0',
            '--latency','--latency-count',str(a.count),'--latency-repeats','3',
            '--modes','direct','aes128']
        if a.warmup_seconds:
            command += ['--seconds',str(a.warmup_seconds),'--repeats','1','--cases','tcp-down-20mbps']
        else:
            command += ['--only-latency']
        print(label, flush=True)
        with (out/(label+'.log')).open('w') as log:
            subprocess.run(command,cwd=repo,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
