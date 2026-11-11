#!/usr/bin/env python3
"""Measure requested allocations and per-process RSS/CPU; no network load.
Example: --binary target/release/examples/rules-memory --output fresh-directory
The Rust binary validates lookup results and retains two snapshots at reload.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--binary', type=Path, required=True)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--rounds', type=int, default=3)
a = p.parse_args()
a.output.mkdir(exist_ok=False, parents=True)
(a.output / 'manifest.json').write_text(json.dumps({
    'binary': str(a.binary), 'sha256': hashlib.sha256(a.binary.read_bytes()).hexdigest(),
    'checkout': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
    'status': subprocess.check_output(['git', 'status', '--short'], text=True),
    'note': 'requested-byte peaks exclude allocator overhead; process_max_rss includes inputs, allocator retention and transient reload copies',
}, indent=2))
rows = []
for round_index in range(a.rounds):
    for count in (10000, 100000):
        for kind in ('domain', 'ip'):
            with tempfile.TemporaryFile(mode='w+') as capture:
                child = subprocess.Popen([str(a.binary.resolve()), str(count), kind], stdout=capture)
                _, status, usage = os.wait4(child.pid, 0)
                child.returncode = os.waitstatus_to_exitcode(status)
                if child.returncode:
                    raise RuntimeError(f'{count}/{kind}: exit {child.returncode}')
                capture.seek(0)
                row = json.load(capture)
            row.update(round=round_index + 1, process_cpu_s=usage.ru_utime + usage.ru_stime,
                process_max_rss_bytes=usage.ru_maxrss * 1024)
            rows.append(row)
(a.output / 'rows.json').write_text(json.dumps(rows, indent=2))
