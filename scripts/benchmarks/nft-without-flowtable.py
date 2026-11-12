#!/usr/bin/python3
"""Benchmark-only adapter for kernels without NF_FLOW_TABLE.
Strip only the known generated flowtable definition and insertion rule.
This intentionally changes effective network setup; never use in production.
"""
import os
import re
import subprocess
import sys

args = sys.argv[1:]
if args == ['-f', '-']:
    text = sys.stdin.read()
    text = re.sub(r'    flowtable ft \{\n.*?\n    \}\n', '', text, flags=re.S)
    text = text.replace('        ct state established,related flow add @ft;\n', '')
    if os.environ.get('XGATEWAY_BENCH_LOOPBACK_METRICS') == '1':
        # This kernel also lacks nft FIB expressions. For the diagnostic-only
        # 127.0.0.1:9090 listener, dropping matching LAN packets unconditionally
        # retains (and strengthens) the original local-destination protection.
        text = re.sub(r'(iifname "[^\"]+" ip daddr 127\.0\.0\.1) fib daddr type local( tcp dport 9090 drop;)', r'\1\2', text)
    raise SystemExit(subprocess.run(['/usr/sbin/nft'] + args, input=text, text=True).returncode)
os.execv('/usr/sbin/nft', ['/usr/sbin/nft'] + args)
