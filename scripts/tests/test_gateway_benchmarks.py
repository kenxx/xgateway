"""No-load checks for frozen benchmark inputs and partial-result accounting."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


REPO = Path(__file__).resolve().parents[2]


class GatewayBenchmarks(unittest.TestCase):
    def test_comparison_forwards_frozen_inputs_and_alternates(self):
        with tempfile.TemporaryDirectory(dir=REPO / 'target') as directory:
            root = Path(directory)
            for variant in ['baseline', 'candidate']:
                (root / variant).mkdir()
                for binary in ['xgatewayd', 'xgateway-ebpf']:
                    (root / variant / binary).write_bytes(variant.encode())
            peer = root / 'ssserver'
            peer.write_bytes(b'fixed peer')
            argv = ['benchmark-gateway-comparison.py', '--output', str(root / 'runs'),
                '--baseline-binaries', str(root / 'baseline'), '--candidate-binaries', str(root / 'candidate'),
                '--baseline-ref', 'A' * 40, '--candidate-ref', 'b' * 40,
                '--rounds', '2', '--steady-seconds', '0', '--image', 'test-image:fixed',
                '--ss-server', str(peer), '--ss-single-threaded-implicit',
                '--gateway-cpus', '1,2', '--client-cpus', '3', '--server-cpus', '4',
                '--no-latency', '--diagnostics', '--without-flowtable',
                '--cases', 'udp-up-64', 'udp-down-64']
            with patch.object(sys, 'argv', argv), patch('subprocess.run', return_value=SimpleNamespace(returncode=0)) as run, \
                    patch('subprocess.check_output', side_effect=AssertionError('full frozen SHA must not resolve in local git')), \
                    contextlib.redirect_stdout(io.StringIO()):
                runpy.run_path(str(REPO / 'scripts/benchmark-gateway-comparison.py'), run_name='__main__')
            commands = [call.args[0] for call in run.call_args_list if 'benchmark-gateway.py' in call.args[0][1]]
            self.assertEqual([Path(cmd[cmd.index('--output') + 1]).name for cmd in commands],
                ['round-1-main', 'round-1-candidate', 'round-2-candidate', 'round-2-main'])
            for cmd in commands:
                for flag, expected in [('--image', 'test-image:fixed'), ('--ss-server', '/repo/' + str(peer.relative_to(REPO))),
                        ('--gateway-cpus', '1,2'), ('--client-cpus', '3'), ('--server-cpus', '4')]:
                    self.assertEqual(cmd[cmd.index(flag) + 1], expected)
                self.assertIn('--ss-single-threaded-implicit', cmd)
                self.assertIn('--diagnostics', cmd)
                self.assertIn('--without-flowtable', cmd)
                self.assertEqual(cmd[cmd.index('--cases') + 1:], ['udp-up-64', 'udp-down-64'])
                self.assertNotIn('--latency', cmd)
            meta = json.loads((root / 'runs/comparison.json').read_text())
            self.assertEqual(meta['variants']['main']['commit'], 'a' * 40)
            self.assertEqual(meta['peer']['path'], str(peer.relative_to(REPO)))

    def test_driver_records_external_full_sha_and_cpu_identity(self):
        read_text = Path.read_text

        def host_file(path, *args, **kwargs):
            limits = {
                Path('/sys/fs/cgroup/cpu.max'): '400000 100000\n',
                Path('/sys/fs/cgroup/memory.max'): '17179869184\n',
            }
            return limits[path] if path in limits else read_text(path, *args, **kwargs)

        def output(command, **kwargs):
            if command[:3] == ['git', 'rev-parse', 'HEAD']:
                return 'a' * 40
            if command[:2] == ['git', 'status']:
                return ''
            if command[:2] == ['lscpu', '--json']:
                return json.dumps({'lscpu': [{'field': 'Model name:', 'data': 'test CPU'},
                    {'field': 'CPU MHz:', 'data': '1234'}]})
            if command[0] == 'docker':
                return json.dumps([{'Id': 'sha256:test'}]).encode()
            raise AssertionError(command)

        with tempfile.TemporaryDirectory() as directory:
            argv = ['benchmark-gateway.py', '--output', directory, '--source-commit', 'B' * 40]
            with patch.object(sys, 'argv', argv), patch('subprocess.check_output', side_effect=output), \
                    patch.object(Path, 'read_text', host_file), \
                    patch('subprocess.call', return_value=0), self.assertRaises(SystemExit) as stopped:
                runpy.run_path(str(REPO / 'scripts/benchmark-gateway.py'), run_name='__main__')
            self.assertEqual(stopped.exception.code, 0)
            host = json.loads((Path(directory) / 'host.json').read_text())
            self.assertEqual(host['commit'], 'b' * 40)
            self.assertEqual(host['cpu_max'], '400000 100000')
            self.assertEqual(host['memory_max'], '17179869184')
            self.assertEqual(host['cpu_identity'], {'Model name:': 'test CPU'})
            self.assertEqual(len(host['lscpu']['lscpu']), 2)

    def test_summary_preserves_failed_echoes_and_uses_delivered_bytes(self):
        def write(path, value):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(value))

        def echo(successes, failures=0, skipped=0, setup=False):
            return {'count': successes, 'target_count': 5, 'attempts': successes + failures,
                'failures': failures, 'skipped': skipped, 'setup_errors': {'TimeoutError': 1} if setup else {},
                'requests_per_second': successes * 10,
                **{metric: 0.1 if successes else None for metric in ['p50_ms', 'p95_ms', 'p99_ms']}}

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            variants = {variant: {'commit': variant, 'files': {
                name: {'path': variant + '/' + name, 'sha256': name + variant}
                for name in ['xgatewayd', 'xgateway-ebpf']}} for variant in ['main', 'candidate']}
            write(root / 'comparison.json', {'arguments': {'rounds': 1, 'steady_seconds': 0,
                'modes': ['direct'], 'cases': ['udp-down-64'], 'latency_count': 5, 'latency_repeats': 1},
                'variants': variants, 'peer': {'path': 'custom/ssserver', 'sha256': 'peer'}})
            for variant in variants:
                d = root / ('round-1-' + variant)
                write(d / 'host.json', {'commit': variant, 'image': 'same-image', 'cpu_max': '400000 100000',
                    'memory_max': '16000000000', 'cpu_identity': {'Model name:': 'same CPU'}})
                write(d / 'environment.json', {'cpu_affinity': {'gateway': '0,1'}, 'offloads': {},
                    'kernel': 'Linux disposable-' + variant + ' 6.18.57 x86_64 GNU/Linux',
                    'arguments': {'ss_server': '/repo/custom/ssserver', 'daemon': '/repo/' + variant + '/xgatewayd'},
                    'hashes': {'/repo/custom/ssserver': 'peer', **{
                        '/repo/' + f['path']: f['sha256'] for f in variants[variant]['files'].values()}}})
                (d / 'harness').mkdir()
                (d / 'harness/gateway-runner.py').write_text('same harness')
                write(d / 'direct/resource-window.json', {})
                gateway = {'cpu_percent_one_core': 10, 'peak_rss_mib': 20}
                if variant == 'main':
                    gateway['cpu_seconds'] = 0.6
                rows = [{'case': 'direct/' + case, 'wall_seconds': 6,
                    'resources': {'gateway': gateway}, 'container': {'cpu_percent_one_core': 90}}
                    for case in ['idle', 'settle', 'udp-down-64/1']]
                rows[-1]['iperf'] = {'end': {'sum_received': {'bits_per_second': 200_000_000,
                    'bytes': 125_000_000, 'seconds': 5}, 'sum': {'lost_percent': 4.5, 'jitter_ms': 0.2}}}
                (d / 'trials.jsonl').write_text('\n'.join(json.dumps(row) for row in rows))
                write(d / 'direct/latency.json', [{'fresh': echo(3, 1, 1), 'persistent': echo(0, skipped=5, setup=True)}]
                    if variant == 'main' else [{'fresh': echo(5), 'persistent': echo(5)}])
            subprocess.run([sys.executable, str(REPO / 'scripts/benchmarks/summarize-gateway-comparison.py'), str(root)],
                check=True, capture_output=True, text=True)
            result = json.loads((root / 'comparison-summary.json').read_text())
            validation = result['validation']
            self.assertEqual(validation['echo_validation'], 'failed')
            self.assertFalse(validation['all_echo_requests_succeeded'])
            self.assertEqual([validation[k] for k in ['echo_successes', 'echo_failures', 'echo_skipped', 'echo_setup_error_trials']], [13, 1, 6, 1])
            business = next(row for row in result['summary'] if row['case'] == 'direct/udp-down-64')
            for variant in variants:
                self.assertAlmostEqual(business[variant]['gateway_cpu_seconds_per_gbit'], 0.6)
                self.assertEqual(business[variant]['lost_percent'], 4.5)
            persistent = next(row for row in result['latency'] if row['workload'] == 'persistent')
            self.assertIsNone(persistent['main']['p99_ms'])
            self.assertEqual(persistent['candidate']['successes'], 5)


if __name__ == '__main__':
    unittest.main()
