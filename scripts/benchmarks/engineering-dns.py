#!/usr/bin/env python3
"""Compare public production DNS paths using identical loopback UDP fixtures.

Only disposable worktrees receive a new example file. Existing production
sources and frozen source checkouts are never edited. Preparation compiles;
--run-existing only runs already frozen binaries and refuses stale hashes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TEMPLATE = HERE / "engineering-dns.rs.in"


def execute(command, *, cwd=None, env=None, capture=False):
    return subprocess.run(command, cwd=cwd, env=env, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def fixtures():
    common = dict(seed_ttl=3600, measured_ttl=3600, expiry_wait_ms=0)
    return [
        dict(common, name="hot_4096", seed_count=4096,
             ids=[(i * 4051) % 4096 for i in range(20000)],
             expected_upstream_queries=0, expected_cache_hits=20000,
             expected_cache_count=4096, expected_mapping_count=4096),
        dict(common, name="new_4096", seed_count=4096, ids=list(range(4096, 8192)),
             expected_upstream_queries=4096, expected_cache_hits=0,
             expected_cache_count=8192, expected_mapping_count=8192),
        dict(common, name="churn_65536", seed_count=65536, ids=list(range(65536, 69632)),
             expected_upstream_queries=4096, expected_cache_hits=0,
             expected_cache_count=65536, expected_mapping_count=65536),
        dict(common, name="expired_4096", seed_count=4096, ids=list(range(4096)),
             seed_ttl=1, expiry_wait_ms=1250,
             expected_upstream_queries=4096, expected_cache_hits=0,
             expected_cache_count=4096, expected_mapping_count=4096),
    ]


def prepare(args, destination, cpu):
    source = args.source_repo.resolve()
    env = os.environ.copy()
    env.update(CARGO_TARGET_DIR=env.get("CARGO_TARGET_DIR", str(ROOT / "target/engineering-bench-build")),
               CARGO_PROFILE_RELEASE_LTO="false", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
    target_base = Path(env["CARGO_TARGET_DIR"]).resolve()
    metadata = {
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source_repo": str(source), "harness_sha256": digest(TEMPLATE),
        "runner_sha256": digest(__file__), "platform": platform.platform(),
        "rustc": execute(["rustc", "--version", "--verbose"], capture=True).stdout,
        "cargo": execute(["cargo", "--version"], capture=True).stdout.strip(),
        "build_environment": {key: value for key, value in env.items()
                              if key.startswith("CARGO_PROFILE_RELEASE_") or key in
                              {"RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET", "RUSTC", "RUSTC_WRAPPER"}},
        "cpu": cpu, "repeats": args.repeats, "revisions": {}, "binary_sha256": {},
        "fixture_sha256": {}, "build_worktrees": {}, "target_directories": {},
        "target_base": str(target_base),
        "reused_build_worktrees": args.build_worktrees is not None,
        "scope": "Production DnsState::query, RulesResolver, DirectDnsTransport and TTL/cache publication; real loopback UDP responder; in-memory DnsMapSink.",
        "limitations": [
            "4096 describes occupancy, not capacity: public production capacity remains 65536 on both versions.",
            "The 65536 case fills both answer and reverse caches and measures 4096 new names/addresses at capacity.",
            "No real kernel DNS map, LAN listener, encrypted upstream, concurrent client load, network jitter or network throughput is measured.",
            "One CPU/current-thread Tokio runtime includes the local UDP responder CPU; sink retains all observed mappings and is identical on both sides.",
            "Query percentiles time DnsState::query; wall/CPU also include identical per-response validation. Setup, TTL wait and final count scans are excluded.",
            "Expiry follows real monotonic time: TTL=1 seeds expire before measurement, then upstream TTL becomes 3600. This measures expired-key refresh, not background cleanup drain time.",
            "RSS includes the benchmark responder, request fixtures and in-memory sink, not daemon steady-state RSS.",
        ],
    }
    for fixture in fixtures():
        path = destination / f"fixture-{fixture['name']}.json"
        write_json(path, fixture)
        metadata["fixture_sha256"][fixture["name"]] = digest(path)
    trees = []
    try:
        for label, ref in [("baseline", args.baseline), ("candidate", args.candidate)]:
            sha = execute(["git", "rev-parse", "--verify", ref + "^{commit}"], cwd=source, capture=True).stdout.strip()
            metadata["revisions"][label] = sha
            # Keep each revision's crate fingerprints and artifacts isolated;
            # shared source mtimes must never make the other version look fresh.
            target = target_base / sha
            variant_env = env.copy()
            variant_env["CARGO_TARGET_DIR"] = str(target)
            metadata["target_directories"][label] = str(target)
            if args.build_worktrees is not None:
                tree = args.build_worktrees.resolve() / f"worktree-{label}"
                if not tree.is_dir():
                    raise SystemExit(f"reused worktree is missing: {tree}")
                head = execute(["git", "rev-parse", "--verify", "HEAD^{commit}"], cwd=tree, capture=True).stdout.strip()
                if head != sha:
                    raise SystemExit(f"{tree} HEAD {head} does not match requested revision {sha}")
                # Check staged and working-tree tracked edits separately. Other
                # benchmark examples are untracked and may share this build.
                for command in [["git", "diff", "--quiet", "--"],
                                ["git", "diff", "--cached", "--quiet", "--"]]:
                    if subprocess.run(command, cwd=tree).returncode != 0:
                        raise SystemExit(f"reused worktree has tracked changes: {tree}")
            else:
                tree = destination / f"worktree-{label}"
                execute(["git", "worktree", "add", "--detach", str(tree), sha], cwd=source)
                trees.append(tree)
            metadata["build_worktrees"][label] = str(tree)
            example = tree / "xgateway/examples/engineering_dns.rs"
            example.parent.mkdir(exist_ok=True)
            if example.exists():
                if not example.is_file() or digest(example) != metadata["harness_sha256"]:
                    raise SystemExit(f"existing DNS example differs from this harness: {example}")
            else:
                shutil.copyfile(TEMPLATE, example)
            with (destination / f"build-{label}.log").open("w") as log:
                subprocess.run(["cargo", "build", "--release", "--locked", "-p", "xgateway", "--example", "engineering_dns"],
                               cwd=tree, env=variant_env, stdout=log, stderr=subprocess.STDOUT, check=True)
            binary = destination / f"dns-{label}"
            shutil.copy2(target / "release/examples/engineering_dns", binary)
            metadata["binary_sha256"][label] = digest(binary)
            write_json(destination / "metadata.json", metadata)
    finally:
        for tree in trees:
            execute(["git", "worktree", "remove", "--force", str(tree)], cwd=source)
    metadata["build_complete"] = True
    write_json(destination / "metadata.json", metadata)
    return metadata


def run_trials(args, destination, metadata):
    if not metadata.get("build_complete") or set(metadata.get("binary_sha256", {})) != {"baseline", "candidate"}:
        raise SystemExit("both frozen binaries must build successfully before starting trials")
    if metadata["harness_sha256"] != digest(TEMPLATE):
        raise SystemExit("harness changed since these binaries were built")
    if metadata["runner_sha256"] != digest(__file__):
        raise SystemExit("runner changed since preparation; preserve the original runner or rebuild")
    cpu = metadata["cpu"]
    if cpu not in os.sched_getaffinity(0):
        raise SystemExit("recorded CPU is no longer in the process affinity mask")
    for label, expected in metadata["binary_sha256"].items():
        if digest(destination / f"dns-{label}") != expected:
            raise SystemExit(f"{label} binary hash changed")
    raw_path = destination / "raw.jsonl"
    if raw_path.exists():
        raise SystemExit("raw.jsonl exists; refusing to overwrite or cherry-pick trials")
    rows = []
    fixture_by_name = {}
    for name, expected in metadata["fixture_sha256"].items():
        fixture_path = destination / f"fixture-{name}.json"
        if digest(fixture_path) != expected:
            raise SystemExit(f"{name} fixture hash changed")
        fixture_by_name[name] = json.loads(fixture_path.read_text())
    log_directory = destination / "trials"
    log_directory.mkdir(exist_ok=True)
    with raw_path.open("x") as raw:
        for round_index in range(metadata["repeats"]):
            order = ["baseline", "candidate"] if round_index % 2 == 0 else ["candidate", "baseline"]
            for name, fixture in fixture_by_name.items():
                for position, label in enumerate(order):
                    command = ["taskset", "-c", str(cpu), str(destination / f"dns-{label}"),
                               str(destination / f"fixture-{name}.json")]
                    result = subprocess.run(command, capture_output=True, text=True, timeout=args.timeout_seconds)
                    prefix = log_directory / f"r{round_index + 1}-{name}-{label}"
                    prefix.with_suffix(".stdout").write_text(result.stdout)
                    prefix.with_suffix(".stderr").write_text(result.stderr)
                    result.check_returncode()
                    row = json.loads(result.stdout)
                    expected = {
                        "case": name, "seed_count": fixture["seed_count"], "operations": len(fixture["ids"]),
                        "cpu": cpu, "upstream_queries": fixture["expected_upstream_queries"],
                        "cache_hits": fixture["expected_cache_hits"], "map_writes": len(fixture["ids"]),
                        "cache_count": fixture["expected_cache_count"], "mapping_count": fixture["expected_mapping_count"],
                        "production_capacity": 65536,
                    }
                    for key, value in expected.items():
                        if row.get(key) != value:
                            raise RuntimeError(f"{label}/{name}: {key}={row.get(key)!r}, expected {value!r}")
                    if not (0 < row["ttl_min"] <= row["ttl_max"] <= fixture["measured_ttl"]):
                        raise RuntimeError("invalid TTL evidence")
                    row.update(round=round_index + 1, position=position + 1, variant=label,
                               revision=metadata["revisions"][label],
                               binary_sha256=metadata["binary_sha256"][label],
                               fixture_sha256=metadata["fixture_sha256"][name])
                    raw.write(json.dumps(row, sort_keys=True) + "\n")
                    raw.flush()
                    rows.append(row)
                    print(f"round {round_index + 1} {name} {label}: {row['wall_ms']:.3f} ms, p95 {row['p95_us']:.3f} us", flush=True)
    summary = {"method": "Five alternating rounds by default; medians of per-trial values, not pooled request percentiles. Negative time/CPU deltas are faster.", "cases": {}}
    for name in fixture_by_name:
        item = {"variants": {}, "paired_change_percent": {}}
        for label in ["baseline", "candidate"]:
            selected = [row for row in rows if row["case"] == name and row["variant"] == label]
            item["variants"][label] = {}
            for metric in ["wall_ms", "cpu_ms", "throughput_qps", "p50_us", "p95_us", "p99_us", "rss_before_kib", "rss_after_kib"]:
                values = [row[metric] for row in selected]
                item["variants"][label][metric] = {"median": statistics.median(values), "min": min(values), "max": max(values)}
        for metric in ["wall_ms", "cpu_ms", "throughput_qps", "p95_us", "p99_us"]:
            paired = []
            for index in range(1, metadata["repeats"] + 1):
                pair = {row["variant"]: row[metric] for row in rows if row["case"] == name and row["round"] == index}
                paired.append(100 * (pair["candidate"] / pair["baseline"] - 1))
            item["paired_change_percent"][metric] = {"rounds": paired, "median": statistics.median(paired)}
        summary["cases"][name] = item
    write_json(destination / "summary.json", summary)
    print(destination / "summary.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-repo", type=Path, default=ROOT)
    parser.add_argument("--baseline", default="HEAD~1")
    parser.add_argument("--candidate", default="HEAD")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--cpu", type=int)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--timeout-seconds", type=float, default=300)
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--build-worktrees", type=Path,
                        help="reuse PATH/worktree-baseline and PATH/worktree-candidate after checking exact HEAD and clean tracked files; preserve both")
    parser.add_argument("--run-existing", type=Path,
                        help="run frozen binaries/fixtures from a completed --build-only directory; performs no build")
    args = parser.parse_args()
    if args.repeats < 1 or args.timeout_seconds <= 0:
        parser.error("repeats and timeout must be positive")
    if not shutil.which("taskset"):
        parser.error("taskset is required for single-CPU comparisons")
    if args.run_existing:
        if args.build_only or args.output is not None or args.build_worktrees is not None:
            parser.error("--run-existing cannot be combined with --build-only/--output/--build-worktrees")
        destination = args.run_existing.resolve()
        metadata = json.loads((destination / "metadata.json").read_text())
    else:
        cpu = args.cpu if args.cpu is not None else min(os.sched_getaffinity(0))
        if cpu not in os.sched_getaffinity(0):
            parser.error("--cpu is not in the allowed affinity mask")
        destination = (args.output or ROOT / "target/engineering-dns" / time.strftime("%Y%m%d-%H%M%S")).resolve()
        destination.mkdir(parents=True, exist_ok=False)
        metadata = prepare(args, destination, cpu)
    if not args.build_only:
        run_trials(args, destination, metadata)
    else:
        print(f"Prepared frozen DNS binaries and shared fixtures: {destination}")


if __name__ == "__main__":
    main()
