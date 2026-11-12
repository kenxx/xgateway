#!/usr/bin/env python3
"""Longer AES128 upload confirmation and matched-duration fixed UDP peer."""
import argparse
from pathlib import Path
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
repo = Path(__file__).resolve().parent.parent
out = a.output.resolve()
out.mkdir(parents=True,exist_ok=False)
pairs = {'main':('21794ff','target/udp-ebpf-comparison/baseline'),
    'followup':('e2b7384','target/short-udp-followup/final'),
    'rounds34':('a108965','target/rounds-three-four/final')}
for name,(source,root) in pairs.items():
    print(name,flush=True)
    cmd=['python3','scripts/benchmark-gateway.py','--output',str(out/('uplink-'+name)),'--source-commit',source,'--',
        '--daemon','/repo/'+root+'/xgatewayd','--bpf-object','/repo/'+root+'/xgateway-ebpf',
        '--ss-server','/repo/target/rounds-three-four/ss-fixed/ssserver','--ss-single-threaded-implicit',
        '--without-flowtable','--diagnostics','--idle','0','--settle','0','--seconds','15',
        '--repeats','3','--modes','aes128','--cases','tcp-up-1']
    with (out/(name+'.log')).open('w') as log:
        subprocess.run(cmd,cwd=repo,stdout=log,stderr=subprocess.STDOUT,check=True)
source,root=pairs['followup']
print('fixed-peer-confirmation',flush=True)
cmd=['python3','scripts/benchmark-gateway.py','--output',str(out/'fixed-followup'),'--source-commit',source,'--',
    '--daemon','/repo/'+root+'/xgatewayd','--bpf-object','/repo/'+root+'/xgateway-ebpf',
    '--ss-server','/repo/target/rounds-three-four/ss-fixed/ssserver','--ss-single-threaded-implicit',
    '--without-flowtable','--diagnostics','--idle','0','--settle','0','--seconds','10',
    '--repeats','2','--modes','chacha20','--cases','udp-up-64','udp-down-64']
with (out/'fixed-peer-confirmation.log').open('w') as log:
    subprocess.run(cmd,cwd=repo,stdout=log,stderr=subprocess.STDOUT,check=True)
