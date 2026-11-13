from pathlib import Path
import os, subprocess, json, time, hashlib
root=Path('/workspace/xgateway')
out=root/'target/engineering-review-bench'
env=os.environ.copy()
env.update(PATH='/workspace/.xgateway-cargo/bin:'+env['PATH'], CARGO_HOME='/workspace/.xgateway-cargo', RUSTUP_HOME='/workspace/.xgateway-rustup', CARGO_TARGET_DIR=str(root/'target/engineering-bench-variants'))
refs=['--source-repo','/workspace/xgateway-bench-frozen','--baseline','0d70bbc261675462d0a78ac223d8592467d92320','--candidate','883db67b3e7a4812c36e150c3f644101b4224a47']
base=['python3','scripts/benchmark-gateway-comparison.py','--baseline-binaries',str(out/'baseline'),'--candidate-binaries',str(out/'candidate'),'--baseline-ref',refs[3],'--candidate-ref',refs[5],'--image','xgateway-review-bench:20261112','--ss-server',str(out/'ss-fixed/ssserver'),'--ss-single-threaded-implicit','--gateway-cpus','0,1','--client-cpus','2','--server-cpus','3','--without-flowtable']
phases=[
 ('statistics',['python3','scripts/benchmark-statistics.py',*refs,'--baseline-mode','buffered','--repeats','5','--clients','1','32','256','--workloads','write','mixed','query','--cpu','0','--reuse-builds',str(out/'statistics-build'),'--output',str(out/'statistics')]),
 ('rules',['python3','scripts/benchmarks/engineering-rules.py','run','--output',str(root/'target/engineering-rules-20261112')]),
 ('dns',['python3','scripts/benchmarks/engineering-dns.py','--run-existing',str(out/'dns')]),
 ('sse',['python3','scripts/benchmark-engineering-sse.py',*refs,'--cpu','0','--subscribers','1','4','32','--seconds','5','--repeats','3','--reuse-builds',str(out/'sse-build'),'--output',str(out/'sse')]),
 ('gateway-general',base+['--output',str(out/'gateway-general'),'--rounds','3','--seconds','5','--steady-seconds','60']),
 ('gateway-small-udp',base+['--output',str(out/'gateway-small-udp'),'--rounds','2','--seconds','5','--steady-seconds','0','--no-latency','--diagnostics','--modes','aes128','aes256','chacha20','--cases','udp-up-64','udp-down-64']),
 ('gateway-general-summary',['python3','scripts/benchmarks/summarize-gateway-comparison.py',str(out/'gateway-general')]),
 ('gateway-small-udp-summary',['python3','scripts/benchmarks/summarize-gateway-comparison.py',str(out/'gateway-small-udp')]),
]
for path in Path('/proc').glob('[0-9]*/stat'):
    try:
        fields=path.read_text().split()
        if fields[1] in ('(cargo)','(rustc)','(cc1)','(rust-lld)') and fields[2]!='Z':
            raise RuntimeError(f'compilation still running: {fields[:3]}')
    except (FileNotFoundError,ProcessLookupError): pass
native={label:hashlib.sha256((out/label/'xgatewayd').read_bytes()).hexdigest() for label in ['baseline','candidate']}
assert len(set(native.values()))==2,'identical daemon pair'
plan={'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'native_sha256':native,'phases':[]}
plan_path=out/'measurement-run.json'
assert not plan_path.exists(),'existing measurement run: do not silently rerun or overwrite'
def save(): plan_path.write_text(json.dumps(plan,indent=2)+'\n')
save()
for name,command in phases:
    log=out/(name+'-run.log')
    phase={'name':name,'command':command,'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'log':str(log)}
    plan['phases'].append(phase);save()
    print('START '+name,flush=True)
    started=time.monotonic()
    with log.open('x') as stream:
        result=subprocess.run(command,cwd=root,env=env,stdout=stream,stderr=subprocess.STDOUT)
    phase.update(returncode=result.returncode,wall_seconds=time.monotonic()-started,finished_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()))
    save()
    if result.returncode:
        print(log.read_text()[-5000:],flush=True)
        raise SystemExit(result.returncode)
    print('DONE '+name,flush=True)
