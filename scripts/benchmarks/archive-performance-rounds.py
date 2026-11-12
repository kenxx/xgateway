#!/usr/bin/env python3
"""Read completed benchmark fixtures in a read-only mount; archive text evidence.
Run as the container user that can read its private fixture databases. Never
archive executable binaries, live WAL files, Cargo caches or unrelated files.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
import tarfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--root', type=Path, required=True)
p.add_argument('--dest', type=Path, required=True)
p.add_argument('--include', nargs='+', help='Completed evidence subdirectories to archive')
a = p.parse_args()
a.dest.mkdir(exist_ok=True, parents=True)
roots = ['cache-matrix-clean', 'tcp-buffers', 'main-comparison', 'steady-60', 'rule-gateway', 'uplink-15s',
    'ip-candidates-pinned', 'rules-baseline-hwm', 'rules-candidate-hwm', 'metadata']
checks = {}
files = []
for name in a.include or roots:
    root = a.root / name
    if not root.is_dir():
        raise RuntimeError(f'missing evidence directory: {root}')
    for path in sorted(root.rglob('*')):
        if not path.is_file():
            continue
        rel = str(path.relative_to(a.root))
        if path.name == 'state.db':
            if path.with_name(path.name + '-wal').exists():
                raise RuntimeError(f'WAL still present; verify shutdown before reading: {path}')
            with sqlite3.connect(f'file:{path.resolve()}?mode=ro&immutable=1', uri=True) as db:
                result = db.execute('PRAGMA quick_check').fetchone()[0]
                if result != 'ok':
                    raise RuntimeError(f'{path}: {result}')
                totals = list(db.execute('SELECT client_id,node,user_id,upload,download FROM traffic_totals'))
                checks[rel] = {'quick_check': result, 'traffic_totals': totals, 'file_bytes': path.stat().st_size}
        elif path.suffix in {'.json', '.jsonl', '.log', '.yaml', '.rs', '.py', '.txt', '.md'}:
            files.append(path)
index = []
with (a.dest / 'raw-results.tar.gz').open('wb') as raw:
    with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode='w') as archive:
            for path in sorted(files):
                rel = str(path.relative_to(a.root))
                index.append({'path': rel, 'bytes': path.stat().st_size, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
                info = archive.gettarinfo(str(path), arcname=rel)
                info.mtime = 0
                info.uid = info.gid = 0
                info.uname = info.gname = ''
                with path.open('rb') as stream:
                    archive.addfile(info, stream)
(a.dest / 'sqlite-checks.json').write_text(json.dumps(checks, indent=2) + '\n')
(a.dest / 'archived-files.json').write_text(json.dumps(index, indent=2) + '\n')
print(json.dumps({'archived_text_files': len(index), 'sqlite_databases_checked': len(checks)}))
