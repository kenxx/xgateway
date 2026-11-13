#!/usr/bin/env python3
"""Disposable, traffic-free native benchmark capability check."""
import ctypes
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import subprocess

OUT = Path('/results')
RESULT = {
    'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'kernel': platform.release(),
    'scope': 'Disposable privileged container, network none; namespace-local setup only; no generated traffic or benchmark load.',
    'stages': [],
}

def save():
    (OUT / 'capability-probe.json').write_text(json.dumps(RESULT, indent=2) + '\n')

def stage(name, argv, *, stdin=None):
    try:
        proc = subprocess.run(argv, input=stdin, text=True, capture_output=True, timeout=60)
        item = {'name': name, 'command': argv, 'returncode': proc.returncode,
                'stdout': proc.stdout, 'stderr': proc.stderr}
    except Exception as exc:
        item = {'name': name, 'command': argv, 'returncode': -1, 'error': repr(exc)}
    RESULT['stages'].append(item)
    save()
    with (OUT / 'capability-probe.log').open('a') as log:
        log.write(json.dumps(item, indent=2) + '\n')
    print(name + ': ' + str(item['returncode']), flush=True)
    return item

(OUT / 'capability-probe.log').write_text(RESULT['scope'] + '\n')
resource.setrlimit(resource.RLIMIT_MEMLOCK, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
stage('network_namespace', ['ip', 'netns', 'add', 'bxprobe'])
ns = ['ip', 'netns', 'exec', 'bxprobe']
stage('veth', ns + ['ip', 'link', 'add', 'probe0', 'type', 'veth', 'peer', 'name', 'probe1'])
stage('loopback_up', ns + ['ip', 'link', 'set', 'lo', 'up'])
stage('veth0_up', ns + ['ip', 'link', 'set', 'probe0', 'up'])
stage('veth1_up', ns + ['ip', 'link', 'set', 'probe1', 'up'])
stage('nft_nat', ns + ['nft', '-f', '-'], stdin='''table inet bxnat {
 chain postrouting {
  type nat hook postrouting priority 100;
  oifname "probe1" masquerade;
 }
}
''')
stage('nft_flowtable', ns + ['nft', '-f', '-'], stdin='''table inet bxflow {
 flowtable ft {
  hook ingress priority 0;
  devices = { "probe0", "probe1" };
 }
 chain forward {
  type filter hook forward priority 0;
  policy accept;
  ct state established,related flow add @ft;
 }
}
''')
stage('nft_fib', ns + ['nft', '-f', '-'], stdin='''table inet bxfib {
 chain management_input {
  type filter hook input priority -10;
  policy accept;
  iifname "probe0" ip daddr 127.0.0.1 fib daddr type local tcp dport 9090 drop;
 }
}
''')
stage('nft_ruleset', ns + ['nft', 'list', 'ruleset'])
features = stage('bpf_features', ['bpftool', '-j', 'feature', 'probe', 'kernel'])
if features['returncode'] == 0:
    (OUT / 'bpf-feature-probe.json').write_text(features['stdout'])
Path('/bpf').mkdir(exist_ok=True)
stage('bpffs', ['mount', '-t', 'bpf', 'bpf', '/bpf'])
obj = Path('/input/xgateway-ebpf')
RESULT['object'] = {'path': '/workspace/xgateway/target/bpfel-unknown-none/release/xgateway-ebpf',
                    'sha256': hashlib.sha256(obj.read_bytes()).hexdigest(), 'bytes': obj.stat().st_size}
stage('existing_object_libbpf_load', ['bpftool', 'prog', 'loadall', str(obj), '/bpf/xgateway', 'pinmaps', '/bpf/maps'])

# Two BPF instructions return TC_ACT_OK. This checks the actual kernel TCX
# attachment path independently of libbpf's ability to parse Aya ELF maps.
class ProgLoad(ctypes.Structure):
    _fields_ = [('prog_type', ctypes.c_uint32), ('insn_cnt', ctypes.c_uint32),
                ('insns', ctypes.c_uint64), ('license', ctypes.c_uint64),
                ('log_level', ctypes.c_uint32), ('log_size', ctypes.c_uint32),
                ('log_buf', ctypes.c_uint64), ('kern_version', ctypes.c_uint32),
                ('prog_flags', ctypes.c_uint32), ('prog_name', ctypes.c_char * 16),
                ('prog_ifindex', ctypes.c_uint32), ('expected_attach_type', ctypes.c_uint32)]
class ObjPin(ctypes.Structure):
    _fields_ = [('pathname', ctypes.c_uint64), ('bpf_fd', ctypes.c_uint32), ('file_flags', ctypes.c_uint32)]

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
insns = ctypes.create_string_buffer(bytes.fromhex('b7000000000000009500000000000000'))
license_text = ctypes.create_string_buffer(b'GPL\0')
verifier = ctypes.create_string_buffer(65536)
attr = ProgLoad(prog_type=3, insn_cnt=2, insns=ctypes.addressof(insns),
                license=ctypes.addressof(license_text), log_level=1,
                log_size=len(verifier), log_buf=ctypes.addressof(verifier),
                prog_name=b'bench_probe')
if platform.machine() != 'x86_64':
    raise RuntimeError('SYS_bpf constant is only defined for this x86_64 host')
fd = libc.syscall(321, 5, ctypes.byref(attr), ctypes.sizeof(attr))
item = {'name': 'minimal_sched_cls_load', 'returncode': 0 if fd >= 0 else -1,
        'errno': ctypes.get_errno() if fd < 0 else 0, 'verifier_log': verifier.value.decode()}
RESULT['stages'].append(item)
print(item['name'] + ': ' + str(item['returncode']), flush=True)
if fd >= 0:
    pin_path = ctypes.create_string_buffer(b'/bpf/bench_probe\0')
    pin_attr = ObjPin(pathname=ctypes.addressof(pin_path), bpf_fd=fd)
    pinned = libc.syscall(321, 6, ctypes.byref(pin_attr), ctypes.sizeof(pin_attr))
    RESULT['stages'].append({'name': 'minimal_program_pin', 'returncode': pinned,
                             'errno': ctypes.get_errno() if pinned < 0 else 0})
    stage('tcx_ingress_attach', ns + ['bpftool', 'net', 'attach', 'tcx_ingress', 'pinned', '/bpf/bench_probe', 'dev', 'probe0'])
    stage('tcx_egress_attach', ns + ['bpftool', 'net', 'attach', 'tcx_egress', 'pinned', '/bpf/bench_probe', 'dev', 'probe0'])
    stage('tcx_query', ns + ['bpftool', '-j', 'net', 'show', 'dev', 'probe0'])
    stage('tcx_ingress_detach', ns + ['bpftool', 'net', 'detach', 'tcx_ingress', 'dev', 'probe0'])
    stage('tcx_egress_detach', ns + ['bpftool', 'net', 'detach', 'tcx_egress', 'dev', 'probe0'])
    os.close(fd)
stage('namespace_cleanup', ['ip', 'netns', 'del', 'bxprobe'])
statuses = {item['name']: item['returncode'] for item in RESULT['stages']}
RESULT['requires_without_flowtable'] = statuses['nft_flowtable'] != 0
RESULT['requires_loopback_metrics_fib_adapter'] = statuses['nft_fib'] != 0
RESULT['tcx_ingress_supported'] = statuses.get('tcx_ingress_attach') == 0
RESULT['tcx_egress_supported'] = statuses.get('tcx_egress_attach') == 0
metadata = json.loads((OUT / 'image-metadata.json').read_text())
for key in ('image_tag', 'image_id', 'host_cpu_model'):
    RESULT[key] = metadata[key]
RESULT['notes'] = [
    'nft flowtable and fib daddr type local are checked separately from BPF fib_lookup.',
    'Use identical missing-feature adapters for both benchmark versions.',
    'The Aya object uses legacy maps unsupported by libbpf 1.5; a parser failure is not a kernel verifier rejection.',
    'The minimal classifier uses raw BPF_PROG_LOAD and bpftool TCX attach/query/detach.',
    'bpffs is mounted at /bpf because ip netns exec remounts sysfs and hides /sys/fs/bpf.',
    'This Intel host differs from historical AMD EPYC 9V74; compare same-host reruns for percentages.',
]
save()
(OUT / 'capability-probe.log').write_text(json.dumps(RESULT, indent=2) + '\n')
owner = (OUT / 'capability-probe.py').stat()
for name in ('capability-probe.json', 'capability-probe.log', 'bpf-feature-probe.json'):
    os.chown(OUT / name, owner.st_uid, owner.st_gid)
