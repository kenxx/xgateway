#!/usr/bin/env python3
"""Verify availability failures stay visible and payload corruption stays fatal."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import socketserver
import sys
import threading
import unittest

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.guard:
            self.server.connections += 1
            number = self.server.connections
        if number == self.server.reject_connection:
            return
        while data := self.request.recv(65536):
            self.request.sendall(bytes([255]) * len(data) if self.server.corrupt else data)

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

class ClientTests(unittest.TestCase):
    def run_client(self, reject=None, corrupt=False):
        old = sys.argv
        try:
            sys.argv = ['gateway-latency.py', 'client', '--count', '4']
            path = Path(__file__).resolve().parents[1] / 'benchmarks/gateway-latency.py'
            spec = importlib.util.spec_from_file_location('latency_fixture', path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        finally:
            sys.argv = old
        with Server(('127.0.0.1', 0), Handler) as server:
            server.guard = threading.Lock()
            server.connections = 0
            server.reject_connection = reject
            server.corrupt = corrupt
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                module.TARGET = server.server_address
                with contextlib.redirect_stdout(io.StringIO()) as capture:
                    module.client()
                return json.loads(capture.getvalue())
            finally:
                server.shutdown()
                worker.join()

    def test_successful_fresh_and_persistent_payloads(self):
        for row in self.run_client().values():
            self.assertEqual((row['count'], row['failures'], row['skipped']), (4, 0, 0))
            self.assertEqual(row['success_fraction'], 1)

    def test_connection_close_is_counted_and_fresh_requests_continue(self):
        rows = self.run_client(reject=2)
        self.assertEqual((rows['fresh']['count'], rows['fresh']['failures']), (3, 1))
        self.assertEqual(rows['fresh']['attempts'], 4)
        self.assertEqual(rows['persistent']['count'], 4)

    def test_persistent_setup_failure_is_not_reported_as_success(self):
        row = self.run_client(reject=5)['persistent']
        self.assertEqual((row['count'], row['attempts'], row['skipped']), (0, 0, 4))
        self.assertEqual(sum(row['setup_errors'].values()), 1)
        self.assertIsNone(row['p95_ms'])

    def test_payload_mismatch_is_fatal(self):
        with self.assertRaisesRegex(RuntimeError, 'payload mismatch'):
            self.run_client(corrupt=True)

if __name__ == '__main__':
    unittest.main()
