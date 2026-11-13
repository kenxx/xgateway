from pathlib import Path
import json,subprocess,time,os
root=Path('/workspace/xgateway'); out=root/'target/engineering-review-bench'
previous=json.loads((out/'measurement-run.json').read_text())
assert len(previous['phases'])==8 and all(p.get('returncode')==0 for p in previous['phases']), 'finish the initial serial matrix first'
command=['python3','scripts/benchmark-gateway-comparison.py','--output',str(out/'gateway-tcp-confirmation'),'--baseline-binaries',str(out/'baseline'),'--candidate-binaries',str(out/'candidate'),'--baseline-ref','0d70bbc261675462d0a78ac223d8592467d92320','--candidate-ref','883db67b3e7a4812c36e150c3f644101b4224a47','--image','xgateway-review-bench:20261112','--ss-server',str(out/'ss-fixed/ssserver'),'--ss-single-threaded-implicit','--gateway-cpus','0,1','--client-cpus','2','--server-cpus','3','--without-flowtable','--rounds','4','--seconds','15','--steady-seconds','0','--no-latency','--modes','aes128','chacha20','--cases','tcp-down-1']
meta={'reason':'AES128 and ChaCha20 short TCP download windows fluctuated strongly and reversed direction; confirm the same topology/settings with longer windows and balanced AB/BA ordering. This is additional evidence; all initial trials are retained.','command':command,'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}
p=out/'tcp-confirmation-run.json';assert not p.exists();p.write_text(json.dumps(meta,indent=2)+'\n')
with (out/'gateway-tcp-confirmation-run.log').open('x') as log:
 result=subprocess.run(command,cwd=root,stdout=log,stderr=subprocess.STDOUT)
meta.update(returncode=result.returncode,finished_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()));p.write_text(json.dumps(meta,indent=2)+'\n');result.check_returncode()
subprocess.run(['python3','scripts/benchmarks/summarize-gateway-comparison.py',str(out/'gateway-tcp-confirmation')],cwd=root,check=True)
