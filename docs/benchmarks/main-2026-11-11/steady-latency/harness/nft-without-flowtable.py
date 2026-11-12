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
    raise SystemExit(subprocess.run(['/usr/sbin/nft'] + args, input=text, text=True).returncode)
os.execv('/usr/sbin/nft', ['/usr/sbin/nft'] + args)
