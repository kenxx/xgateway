#!/usr/bin/env python3
"""Four-way UDP cache experiment using frozen gateway/server binaries.
Run after builds finish, with no other CPU-heavy work. All rates are offered
application payload rates; loss and namespace UDP errors are retained in rows.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--rounds', type=int, default=2)
p.add_argument('--seconds', type=int, default=8)
a = p.parse_args()
repo = Path(__file__).resolve().parent.parent
out = a.output.resolve()
out.mkdir(exist_ok=False, parents=True)
gateways = {
    'original': ('target/udp-ebpf-comparison/candidate/xgatewayd', '65ca5fb'),
    'fixed': ('target/rounds-three-four/cache-fixed/xgatewayd', '65d8c45'),
}
servers = {v: f'target/rounds-three-four/ss-{v}/ssserver' for v in ('original', 'fixed')}
bpf = 'target/udp-ebpf-comparison/candidate/xgateway-ebpf'
paths = [path for path, _ in gateways.values()] + list(servers.values()) + [bpf]
(out / 'manifest.json').write_text(json.dumps({
    'gateways': gateways, 'servers': servers, 'seconds': a.seconds,
    'rounds': a.rounds,
    'hashes': {path: hashlib.sha256((repo / path).read_bytes()).hexdigest() for path in paths},
    'ss_source': 'ab388c7466d21f979430e33cc9ef10e22fb05955',
    'ss_build': 'Rust 1.99.1; --release --locked --no-default-features --features server,aead-cipher-2022,logging',
}, indent=2))
combinations = [('original', 'original'), ('fixed', 'original'), ('original', 'fixed'), ('fixed', 'fixed')]
for round_index in range(a.rounds):
    for rate in ('5M', '10M'):
        order = combinations if round_index % 2 == 0 else list(reversed(combinations))
        for gateway, server in order:
            label = f'r{round_index + 1}-{rate}-g{gateway}-s{server}'
            daemon, commit = gateways[gateway]
            command = [sys.executable, str(repo / 'scripts/benchmark-gateway.py'),
                '--output', str(out / label), '--source-commit', commit, '--',
                '--daemon', '/repo/' + daemon, '--bpf-object', '/repo/' + bpf,
                '--ss-server', '/repo/' + servers[server], '--ss-single-threaded-implicit', '--without-flowtable',
                '--seconds', str(a.seconds), '--repeats', '1', '--idle', '0', '--settle', '0',
                '--udp-small-rate', rate, '--udp-large-rate', rate,
                '--modes', 'chacha20', 'aes128', '--cases',
                'udp-up-64', 'udp-down-64', 'udp-up-1200', 'udp-down-1200']
            print(label, flush=True)
            with (out / (label + '.log')).open('w') as log:
                subprocess.run(command, cwd=repo, stdout=log, stderr=subprocess.STDOUT, check=True)
