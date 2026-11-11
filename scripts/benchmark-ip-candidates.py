#!/usr/bin/env python3
"""Reproduce rejected IP-index candidates with identical source-level flags.
Requires an already-built release xgateway rlib and its matching ipnet rlib.
Experiments do not replace the production matcher. Run without other CPU load.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--xgateway-rlib', type=Path, required=True)
p.add_argument('--ipnet-rlib', type=Path, required=True)
p.add_argument('--rustc', default='rustc')
p.add_argument('--cpu', default='0')
a = p.parse_args()
repo = Path(__file__).resolve().parent.parent
out = a.output.resolve()
out.mkdir(exist_ok=False, parents=True)
example = (repo / 'xgateway/examples/rules-memory.rs').read_text()
old = 'use xgateway::rules::{Decision, Matcher, compile::IpMatcher, domain::DomainMatcher};'
if old not in example:
    raise RuntimeError('benchmark imports changed; update candidate wrapper explicitly')
sources = {
    'main': (repo / 'xgateway/src/rules/compile.rs').read_bytes(),
    'arena': subprocess.check_output(['git', 'show', '79b177f:xgateway/src/rules/compile.rs'], cwd=repo),
    'compressed': (repo / 'scripts/benchmarks/candidates/ip-trie-compressed.rs').read_bytes(),
}
manifest = {'compiler': subprocess.check_output([a.rustc, '--version'], text=True).strip(),
    'cpu': a.cpu, 'dependencies': {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in [a.xgateway_rlib, a.ipnet_rlib]}, 'variants': {}}
for name, source in sources.items():
    module = out / (name + '-module.rs')
    module.write_bytes(source)
    wrapper = example.replace(old, f'use xgateway::rules::{{Decision, Matcher, domain::DomainMatcher}};\n#[path = "{module}"] mod measured_ip;\nuse measured_ip::IpMatcher;')
    path = out / (name + '-benchmark.rs')
    path.write_text(wrapper)
    binary = out / name
    command = [a.rustc, '--edition', '2024', '-O', '-A', 'dead_code', '-L', 'dependency=' + str(a.xgateway_rlib.resolve().parent),
        '--extern', 'xgateway=' + str(a.xgateway_rlib.resolve()), '--extern', 'ipnet=' + str(a.ipnet_rlib.resolve()), str(path), '-o', str(binary)]
    subprocess.run(command, check=True)
    manifest['variants'][name] = {'module_sha256': hashlib.sha256(source).hexdigest(), 'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(), 'command': command}
(out / 'manifest.json').write_text(json.dumps(manifest, indent=2))
for name in sources:
    subprocess.run(['taskset', '-c', a.cpu, sys.executable, str(repo / 'scripts/benchmark-rule-memory.py'), '--binary', str(out / name), '--output', str(out / (name + '-rows'))], cwd=repo, check=True)
