import json
from pathlib import Path
import subprocess as sp
import time

repo=Path('/workspace/xgateway')
while 'Completed all comparison runs' not in Path('/tmp/xgateway-hotpath-orchestration.log').read_text():
    time.sleep(2)
# Let the small allocation probe/final checks finish before another measured run.
while 'Archive and final checks completed' not in Path('/tmp/xgateway-hotpath-post.log').read_text():
    if 'Traceback' in Path('/tmp/xgateway-hotpath-post.log').read_text():
        raise RuntimeError('post checks failed')
    time.sleep(2)
root=repo/'target/udp-ebpf-comparison/focused'
root.mkdir(parents=True,exist_ok=False)
for round_no in range(1,4):
    for variant in (['main','candidate'] if round_no%2 else ['candidate','main']):
        binary='baseline' if variant=='main' else 'candidate'
        ref='21794ff' if variant=='main' else '65ca5fb'
        for mode,case,seconds in [('aes128','tcp-up-1',15),('aes256','tcp-down-1',15),('chacha20','udp-up-64',5)]:
            label=f'{round_no}-{variant}-{mode}'
            command=['python3','scripts/benchmark-gateway.py','--output',str(root/label),'--source-commit',ref,'--','--daemon',f'/repo/target/udp-ebpf-comparison/{binary}/xgatewayd','--bpf-object',f'/repo/target/udp-ebpf-comparison/{binary}/xgateway-ebpf','--seconds',str(seconds),'--repeats','1','--idle','1','--settle','1','--without-flowtable','--gateway-cpus','0','--modes',mode,'--cases',case]
            if mode=='chacha20':
                command += ['--udp-small-rate','5M']
            print('Starting focused '+label,flush=True)
            with (root/(label+'.log')).open('w') as f:
                sp.run(command,cwd=repo,check=True,stdout=f,stderr=sp.STDOUT)
            print('Completed focused '+label,flush=True)
print('Completed focused diagnostics',flush=True)
