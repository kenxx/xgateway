#!/usr/bin/env python3
"""Prepare, build, then run paired production provider/group benchmarks.

Each phase is explicit: prepare never compiles or runs a workload. Both revisions
receive the identical example in disposable worktrees. The allocator meter adds
CPU overhead to both variants; these are structure/preparation measurements, not
forwarding throughput or complete daemon RSS.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = Path(__file__).with_suffix('.rs.in')
EXAMPLE = 'engineering-rules'
METRICS = ('wall_ns', 'cpu_ns', 'retained_bytes', 'allocation_calls', 'allocated_bytes',
           'peak_extra_bytes', 'peak_live_bytes', 'rss_bytes', 'vm_hwm_bytes')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def output(command, cwd=None):
    return subprocess.check_output(command, cwd=cwd, text=True).strip()


def read_optional(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def prepare(args):
    if not args.baseline or not args.candidate:
        raise SystemExit('prepare requires explicit --baseline and --candidate commits')
    root = args.source_repo.resolve()
    destination = args.output.resolve()
    destination.mkdir(parents=True, exist_ok=False)
    template = TEMPLATE.read_bytes()
    (destination / 'harness.rs').write_bytes(template)
    trees = {}
    for label, reference in [('baseline', args.baseline), ('candidate', args.candidate)]:
        commit = output(['git', 'rev-parse', reference + '^{commit}'], root)
        tree = destination / ('worktree-' + label)
        subprocess.run(['git', 'worktree', 'add', '--detach', str(tree), commit], cwd=root, check=True)
        before = output(['git', 'status', '--porcelain', '--untracked-files=all'], tree)
        if before:
            raise RuntimeError(f'{label} source tree was not clean before installing the harness')
        example = tree / 'xgateway/examples' / (EXAMPLE + '.rs')
        if example.exists():
            raise RuntimeError(f'{example} already exists; refusing to replace source')
        example.parent.mkdir(parents=True, exist_ok=True)
        example.write_bytes(template)
        trees[label] = {'path': str(tree), 'commit': commit, 'harness_sha256': digest(example)}
    cases = [{'case': case, 'count': count, 'queries': args.queries}
             for case in ('geosite-parse', 'provider-prepare', 'provider-update') for count in args.counts]
    cases += [{'case': case, 'count': count, 'queries': args.queries}
              for case in ('group-select', 'group-round-robin', 'group-consistent-hashing') for count in args.nodes]
    cpu = min(os.sched_getaffinity(0)) if args.cpu is None else args.cpu
    if cpu not in os.sched_getaffinity(0):
        raise SystemExit(f'CPU {cpu} is outside this process affinity')
    plan = {
        'schema': 1, 'source_repo': str(root), 'trees': trees,
        'harness_sha256': hashlib.sha256(template).hexdigest(),
        'runner_sha256': digest(Path(__file__)), 'target_dir': str(args.target_dir.resolve()),
        'target_dirs': {label: str(args.target_dir.resolve() / record['commit']) for label, record in trees.items()},
        'profile': {'release': True, 'lto': False, 'codegen_units': 16,
                    'rustflags': os.environ.get('RUSTFLAGS')},
        'host': {'platform': platform.platform(), 'kernel': platform.release(),
                 'affinity': sorted(os.sched_getaffinity(0)), 'cpu': cpu,
                 'cpu_max': read_optional('/sys/fs/cgroup/cpu.max'),
                 'memory_max': read_optional('/sys/fs/cgroup/memory.max'),
                 'governor': read_optional(f'/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor')},
        'modes': {'plain': {'rounds': args.rounds}, 'metered': {'rounds': args.allocation_rounds}},
        'cases': cases, 'timeout_seconds': args.timeout,
        'notes': [
            'Production parse_provider, candidates::prepare/update_effective, Rules::compile and GroupManager methods are called unchanged.',
            'Network responses are deterministic in-memory protobuf/text fixtures; no networking, BPF or database publication is measured.',
            'Requested allocation bytes exclude allocator overhead; absolute RSS/HWM includes input generation, retained allocator pages and executor threads.',
            'Provider-update retains the old Inputs and old compiled Rules while preparing the new provider map and new Rules; it is not the full runtime commit pipeline.',
            'Plain binaries provide timing comparisons; metered binaries provide allocation comparisons separately. Metered CPU/latency is diagnostic only and must not replace plain results.',
            'One fresh process per trial, one pinned CPU, serial workloads, alternating revision order; compile phases must finish before measurements.',
        ],
    }
    write_json(destination / 'plan.json', plan)
    print(json.dumps({'prepared': str(destination), 'next': 'build', 'cases': len(cases),
                      'trials': len(cases) * (args.rounds + args.allocation_rounds) * 2}), flush=True)


def load_plan(args):
    destination = args.output.resolve()
    plan = json.loads((destination / 'plan.json').read_text())
    if digest(destination / 'harness.rs') != plan['harness_sha256']:
        raise RuntimeError('saved harness changed after preparation')
    return destination, plan


def build(args):
    destination, plan = load_plan(args)
    if (destination / 'trials.jsonl').exists():
        raise RuntimeError('refusing to rebuild binaries after measurements began')
    environment = dict(os.environ, CARGO_PROFILE_RELEASE_LTO='false',
                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16')
    if plan['profile']['rustflags'] is None:
        environment.pop('RUSTFLAGS', None)
    else:
        environment['RUSTFLAGS'] = plan['profile']['rustflags']
    cargo = shutil.which(args.cargo)
    if cargo is None:
        raise RuntimeError('cargo is unavailable; select the intended Rust toolchain first')
    binaries = {}
    for label, record in plan['trees'].items():
        environment['CARGO_TARGET_DIR'] = plan['target_dirs'][label]
        tree = Path(record['path'])
        if output(['git', 'rev-parse', 'HEAD'], tree) != record['commit']:
            raise RuntimeError(f'{label} source commit changed')
        if output(['git', 'diff', 'HEAD', '--'], tree):
            raise RuntimeError(f'{label} tracked source changed')
        if digest(tree / 'xgateway/examples' / (EXAMPLE + '.rs')) != plan['harness_sha256']:
            raise RuntimeError(f'{label} harness changed')
        for mode in ('plain', 'metered'):
            # Pass the cfg only to the example crate. The production library and
            # all dependencies use the exact same release profile in both modes.
            command = [cargo, 'rustc', '-p', 'xgateway', '--example', EXAMPLE,
                       '--release', '--locked', '--message-format=json', '--',
                       '--check-cfg', 'cfg(engineering_allocation_counts)']
            if mode == 'metered':
                command += ['--cfg', 'engineering_allocation_counts']
            with (destination / f'build-{label}-{mode}.stderr.log').open('w') as log:
                result = subprocess.run(command, cwd=tree, env=environment, text=True,
                                        stdout=subprocess.PIPE, stderr=log)
            (destination / f'build-{label}-{mode}.jsonl').write_text(result.stdout)
            result.check_returncode()
            artifacts = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
            executable = next(item['executable'] for item in artifacts
                              if item.get('reason') == 'compiler-artifact' and item.get('executable')
                              and item['target']['name'] == EXAMPLE)
            binary = destination / f'bench-{label}-{mode}'
            shutil.copy2(executable, binary)
            binaries.setdefault(mode, {})[label] = {'path': str(binary), 'sha256': digest(binary), 'command': command,
                                                  'source_commit': record['commit']}
    for mode, records in binaries.items():
        if records['baseline']['sha256'] == records['candidate']['sha256']:
            raise RuntimeError(f'{mode} baseline/candidate binaries are identical; verify revision-isolated build caches')
    metadata = {'binaries': binaries, 'rustc': output(['rustc', '--version', '--verbose']),
                'cargo': output([cargo, '--version']), 'profile': plan['profile'],
                'target_dirs': plan['target_dirs']}
    write_json(destination / 'build.json', metadata)
    print(json.dumps({'built': str(destination), 'next': 'run'}), flush=True)


def trial(binary, case, cpu, timeout):
    command = ['taskset', '-c', str(cpu), str(binary), case['case'], str(case['count']), str(case['queries'])]
    with tempfile.TemporaryFile(mode='w+') as stdout, tempfile.TemporaryFile(mode='w+') as stderr:
        child = subprocess.Popen(command, stdout=stdout, stderr=stderr)
        started = time.monotonic()
        while True:
            pid, status, usage = os.wait4(child.pid, os.WNOHANG)
            if pid:
                child.returncode = os.waitstatus_to_exitcode(status)
                break
            if time.monotonic() - started >= timeout:
                child.kill()
                _, status, usage = os.wait4(child.pid, 0)
                child.returncode = os.waitstatus_to_exitcode(status)
                raise RuntimeError(f'trial exceeded {timeout}s: {command}')
            time.sleep(0.02)
        stdout.seek(0)
        stderr.seek(0)
        raw = stdout.read()
        errors = stderr.read()
        if child.returncode:
            raise RuntimeError(f'trial exited {child.returncode}: {command}\n{errors}\n{raw}')
        row = json.loads(raw)
    if row['case'] != case['case'] or row['count'] != case['count']:
        raise RuntimeError('binary returned a different workload')
    row.update(process_cpu_ns=round((usage.ru_utime + usage.ru_stime) * 1e9),
               process_max_rss_bytes=usage.ru_maxrss * 1024,
               process_elapsed_ns=round((time.monotonic() - started) * 1e9), stderr=errors)
    return row


def run(args):
    destination, plan = load_plan(args)
    built = json.loads((destination / 'build.json').read_text())
    cpu = plan['host']['cpu']
    if cpu not in os.sched_getaffinity(0) or shutil.which('taskset') is None:
        raise RuntimeError('planned CPU affinity/taskset is unavailable')
    for records in built['binaries'].values():
        for record in records.values():
            if digest(Path(record['path'])) != record['sha256']:
                raise RuntimeError('benchmark binary changed after build')
    with (destination / 'trials.jsonl').open('x') as stream:
        for mode in ('plain', 'metered'):
            settings = plan['modes'][mode]
            for round_index in range(settings['rounds']):
                for case_index, case in enumerate(plan['cases']):
                    labels = ['baseline', 'candidate']
                    if (round_index + case_index) % 2:
                        labels.reverse()
                    pair = {}
                    for order, label in enumerate(labels):
                        print(f'{mode} round {round_index + 1}/{settings["rounds"]}: {label} {case["case"]}/{case["count"]}', flush=True)
                        row = trial(Path(built['binaries'][mode][label]['path']), case, cpu, plan['timeout_seconds'])
                        if row['allocation_counters'] != (mode == 'metered'):
                            raise RuntimeError('binary allocation mode does not match the build plan')
                        row.update(variant=label, mode=mode, round=round_index + 1, order=order + 1)
                        pair[label] = row
                        stream.write(json.dumps(row, sort_keys=True) + '\n')
                        stream.flush()
                    for key in ('fixture_sha256', 'checks', 'queries'):
                        if pair['baseline'][key] != pair['candidate'][key]:
                            raise RuntimeError(f'semantic/input mismatch for {case}: {key}')
    summarize(args)


def summarize(args):
    destination, plan = load_plan(args)
    rows = [json.loads(line) for line in (destination / 'trials.jsonl').read_text().splitlines()]
    expected = len(plan['cases']) * sum(settings['rounds'] for settings in plan['modes'].values()) * 2
    if len(rows) != expected:
        raise RuntimeError(f'incomplete run: {len(rows)} rows, expected {expected}')
    result = []
    for mode in ('plain', 'metered'):
        settings = plan['modes'][mode]
        for case in plan['cases']:
            case_rows = [row for row in rows if row['case'] == case['case'] and row['count'] == case['count'] and row['mode'] == mode]
            by_variant = {label: sorted([row for row in case_rows if row['variant'] == label], key=lambda row: row['round'])
                          for label in ('baseline', 'candidate')}
            for label, values in by_variant.items():
                if [row['round'] for row in values] != list(range(1, settings['rounds'] + 1)):
                    raise RuntimeError(f'missing/duplicate rounds for {case}/{label}/{mode}')
            for before, after in zip(by_variant['baseline'], by_variant['candidate']):
                if any(before[key] != after[key] for key in ('fixture_sha256', 'checks', 'queries')):
                    raise RuntimeError(f'semantic mismatch for {case}')
            for stage in by_variant['baseline'][0]['stages']:
                metrics = {}
                for metric in METRICS:
                    old = [row['stages'][stage][metric] for row in by_variant['baseline']]
                    new = [row['stages'][stage][metric] for row in by_variant['candidate']]
                    if any(value is None for value in old + new):
                        metrics[metric] = None
                        continue
                    ratios = [(right / left - 1) * 100 for left, right in zip(old, new) if left > 0]
                    metrics[metric] = {
                        'baseline': {'median': statistics.median(old), 'min': min(old), 'max': max(old)},
                        'candidate': {'median': statistics.median(new), 'min': min(new), 'max': max(new)},
                        'paired_change_percent': {'median': statistics.median(ratios), 'min': min(ratios), 'max': max(ratios)} if ratios else None,
                    }
                result.append({'case': case['case'], 'count': case['count'], 'stage': stage, 'mode': mode,
                               'rounds': settings['rounds'], 'queries': by_variant['baseline'][0]['queries'], 'metrics': metrics})
    write_json(destination / 'summary.json', {'rows': result, 'all_semantics_equal': True,
                                            'source_commits': {key: value['commit'] for key, value in plan['trees'].items()},
                                            'notes': plan['notes']})
    print(json.dumps({'summary': str(destination / 'summary.json'), 'trials': len(rows), 'all_semantics_equal': True}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['prepare', 'build', 'run', 'summarize'])
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source-repo', type=Path, default=ROOT)
    parser.add_argument('--baseline')
    parser.add_argument('--candidate')
    parser.add_argument('--target-dir', type=Path, default=ROOT / 'target/engineering-bench-variants')
    parser.add_argument('--counts', type=int, nargs='+', default=[10000, 100000])
    parser.add_argument('--nodes', type=int, nargs='+', default=[100, 1000])
    parser.add_argument('--queries', type=int, default=20000)
    parser.add_argument('--rounds', type=int, default=5)
    parser.add_argument('--allocation-rounds', type=int, default=1)
    parser.add_argument('--cpu', type=int)
    parser.add_argument('--timeout', type=int, default=300)
    parser.add_argument('--cargo', default='cargo')
    args = parser.parse_args()
    if (args.rounds < 1 or args.allocation_rounds < 1 or args.queries < 1 or args.timeout < 1
            or any(not 1 <= count <= 100000 for count in args.counts)
            or any(not 1 <= count <= 10000 for count in args.nodes)
            or len(set(args.counts)) != len(args.counts) or len(set(args.nodes)) != len(args.nodes)):
        parser.error('positive unique workloads required; provider count <= 100000, nodes <= 10000')
    {'prepare': prepare, 'build': build, 'run': run, 'summarize': summarize}[args.phase](args)


if __name__ == '__main__':
    main()
