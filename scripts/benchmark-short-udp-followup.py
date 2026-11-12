#!/usr/bin/env python3
"""Sequential normal-release comparison against main and rounds 3/4."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--rounds', type=int, default=2)
p.add_argument('--seconds', type=int, default=5)
a = p.parse_args()
repo = Path(__file__).resolve().parent.parent
out = a.output.resolve()
out.mkdir(parents=True, exist_ok=False)
pairs = {
    'main': ('21794ff', 'target/udp-ebpf-comparison/baseline'),
    'rounds34': ('a108965', 'target/rounds-three-four/final'),
    'followup': ('e2b7384', 'target/short-udp-followup/final'),
}
(out / 'manifest.json').write_text(json.dumps({
    'pairs': {name: {'source': source, 'files': {f: hashlib.sha256((repo/root/f).read_bytes()).hexdigest() for f in ['xgatewayd','xgateway-ebpf']}} for name,(source,root) in pairs.items()},
    'seconds': a.seconds, 'rounds': a.rounds,
}, indent=2))
def run(label, name, options, peer='ss-fixed'):
    source, root = pairs[name]
    cmd = ['python3','scripts/benchmark-gateway.py','--output',str(out/label),'--source-commit',source,'--',
        '--daemon','/repo/'+root+'/xgatewayd','--bpf-object','/repo/'+root+'/xgateway-ebpf',
        '--ss-server',f'/repo/target/rounds-three-four/{peer}/ssserver','--ss-single-threaded-implicit',
        '--without-flowtable','--diagnostics','--idle','0','--settle','0'] + options
    print(label, flush=True)
    with (out/(label+'.log')).open('w') as log:
        subprocess.run(cmd,cwd=repo,stdout=log,stderr=subprocess.STDOUT,check=True)
for n in range(a.rounds):
    for name in list(pairs) if n % 2 == 0 else reversed(pairs):
        run(f'r{n+1}-{name}', name, ['--seconds',str(a.seconds),'--repeats','1',
            '--modes','aes128','aes256','chacha20','--cases','tcp-up-1','tcp-down-1','udp-up-64','udp-down-64',
            '--latency','--latency-count','1000','--latency-repeats','3'])
for name in ['main','followup']:
    run('direct-'+name, name, ['--only-latency','--latency-count','1000','--latency-repeats','3','--modes','direct'])
for name in ['main','followup']:
    run('steady-'+name, name, ['--seconds','60','--repeats','1','--modes','aes128','--cases','tcp-down-20mbps'])
for name in ['rounds34','followup']:
    run('legacy-'+name, name, ['--seconds','10','--repeats','2','--modes','chacha20',
        '--cases','udp-up-64','udp-down-64'],peer='ss-original')
