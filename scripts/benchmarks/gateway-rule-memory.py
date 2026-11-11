#!/usr/bin/env python3
"""Real daemon/BPF startup and changed-provider SIGHUP memory experiment.
Inside the same isolated native benchmark container; no production namespaces.
"""
import argparse
import importlib.util
import ipaddress
import json
from pathlib import Path
import signal
import sys
import time

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--daemon', required=True)
p.add_argument('--bpf-object', required=True)
p.add_argument('--count', type=int, choices=[10000, 100000], required=True)
a = p.parse_args()
sys.argv = ['gateway-runner.py', '--daemon', a.daemon, '--bpf-object', a.bpf_object,
    '--without-flowtable', '--seconds', '1', '--repeats', '1', '--idle', '1', '--settle', '1',
    '--modes', 'direct', '--cases', 'tcp-down-20mbps']
spec = importlib.util.spec_from_file_location('gateway_runner', Path(__file__).with_name('gateway-runner.py'))
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
original_config, original_measure = r.config, r.measure
provider = None

def config(mode, directory):
    global provider
    path = original_config(mode, directory)
    provider = directory / 'provider.yaml'
    provider.write_text('payload:\n' + ''.join(f'  - {ipaddress.IPv4Address((i * 65537) & 0xffffffff)}/32\n' for i in range(a.count)))
    d = json.loads(path.read_text())
    d['rule-providers'] = {'large': {'type': 'clash', 'behavior': 'ipcidr', 'path': str(provider)}}
    d['rules'] = ['RULE-SET,large,DIRECT', 'MATCH,DIRECT']
    path.write_text(json.dumps(d, indent=2))
    return path

def hwm(pid):
    for line in (Path('/proc') / str(pid) / 'status').read_text().splitlines():
        if line.startswith('VmHWM:'):
            return int(line.split()[1]) * 1024
    raise RuntimeError('VmHWM unavailable')

def measure(label, processes, *args, **kwargs):
    if not label.endswith('/idle'):
        return original_measure(label, processes, *args, **kwargs)
    daemon = processes['gateway']
    startup = r.snap(daemon.pid)
    startup['vm_hwm_bytes'] = hwm(daemon.pid)
    original_measure(label, processes, *args, **kwargs)
    with provider.open('a') as stream:
        stream.write('  - 198.18.0.1/32\n')
    started = time.monotonic()
    daemon.send_signal(signal.SIGHUP)
    result = original_measure('direct/provider-reload', processes, duration=10)
    log = (r.OUT / 'direct/daemon.log').read_text()
    if 'rules/groups/configuration updated; existing flows remain pinned' not in log:
        raise RuntimeError('changed-provider SIGHUP was not acknowledged: ' + log[-6000:])
    result.update(provider_count=a.count, startup=startup, reload_vm_hwm_bytes=hwm(daemon.pid),
        reload_observation_seconds=time.monotonic() - started)
    (r.OUT / 'rule-memory.json').write_text(json.dumps(result, indent=2))
    return result

r.config, r.measure = config, measure
try:
    r.main()
finally:
    for child in reversed(r.CHILDREN):
        r.stop(child)
