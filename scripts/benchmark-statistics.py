#!/usr/bin/env python3
"""Compare the actual statistics Store on two revisions in disposable worktrees.

No live network setup, privileged BPF attachment, or changes to either revision.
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
import time


def run(command, *, cwd, env=None, capture=False):
    result = subprocess.run(command, cwd=cwd, env=env, text=True,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.STDOUT if capture else None)
    if result.returncode and result.stdout:
        print(result.stdout, flush=True)
    result.check_returncode()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default="origin/main")
    parser.add_argument("--candidate", default="HEAD")
    parser.add_argument("--source-repo", type=Path,
                        help="repository containing both frozen revisions; defaults to this checkout")
    parser.add_argument("--baseline-mode", choices=["buffered", "immediate"], default="buffered",
                        help="use the same buffered API on both sides by default; immediate is only for old unbuffered baselines")
    parser.add_argument("--previous", help="optional earlier buffered implementation for a three-way comparison")
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--clients", type=int, nargs="+", default=[1, 32, 256])
    parser.add_argument("--workloads", nargs="+", choices=["write", "mixed", "query"],
                        default=["write", "mixed", "query"])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--write-samples", type=int, default=720)
    parser.add_argument("--query-pairs", type=int, default=200)
    parser.add_argument("--cpu", type=int, help="pin all trials to this allowed CPU")
    parser.add_argument("--build-only", action="store_true", help="prepare binaries/metadata without running trials")
    parser.add_argument("--reuse-builds", type=Path,
                        help="reuse matching binaries from a run on the same host/toolchain; trials are always rerun")
    args = parser.parse_args()
    if (args.repeats < 1 or args.write_samples < 1 or args.query_pairs < 1
            or any(clients < 1 or clients > 1000 for clients in args.clients)):
        parser.error("repeats/sample counts must be positive and clients must be between 1 and 1000")
    root = Path(__file__).resolve().parents[1]
    source_repo = (args.source_repo or root).resolve()
    affinity = sorted(os.sched_getaffinity(0))
    if args.cpu is not None and (args.cpu not in affinity or not shutil.which("taskset")):
        parser.error("--cpu must be an allowed CPU and requires taskset")
    cpu = (args.cpu if args.cpu is not None else min(affinity)) if shutil.which("taskset") else None
    destination = args.output or root / "target" / "statistics-bench" / time.strftime("%Y%m%d-%H%M%S")
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=False)
    data = destination / "data"
    data.mkdir()
    trial_logs = destination / "trials"
    trial_logs.mkdir()
    template = (root / "scripts/benchmarks/statistics.rs.in").read_text()
    harness_digest = hashlib.sha256(template.encode()).hexdigest()
    env = os.environ.copy()
    # Keep dependency artifacts identical between revisions. LTO is disabled
    # explicitly for both to keep the reusable optimized build practical.
    env.update(CARGO_TARGET_DIR=env.get("CARGO_TARGET_DIR", str(source_repo / "target/statistics-bench/build")),
               CARGO_PROFILE_RELEASE_LTO="false", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
    cargo = shutil.which("cargo")
    if not cargo:
        raise SystemExit("cargo is required; add your Rust toolchain to PATH")
    fingerprint = {
        "harness_sha256": harness_digest,
        "rustc": run(["rustc", "--version", "--verbose"], cwd=source_repo, env=env, capture=True).stdout,
        "cargo": run([cargo, "--version"], cwd=source_repo, env=env, capture=True).stdout.strip(),
        "platform": platform.platform(),
        "build_environment": {key: value for key, value in env.items()
                              if key.startswith("CARGO_PROFILE_RELEASE_") or key in {
                                  "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET",
                                  "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"}},
    }
    reused = {}
    reuse_metadata = None
    if args.reuse_builds:
        args.reuse_builds = args.reuse_builds.resolve()
        reuse_metadata = json.loads((args.reuse_builds / "metadata.json").read_text())
        if reuse_metadata.get("build_fingerprint") != fingerprint:
            raise SystemExit("saved binaries use a different or unrecorded harness/toolchain/build environment")
    revisions = {}
    binaries = {}
    build_directories = {}
    worktrees = []
    try:
        references = [("main", args.baseline)]
        if args.previous:
            references.append(("previous", args.previous))
        references.append(("candidate", args.candidate))
        modes = {label: args.baseline_mode if label == "main" else "buffered" for label, _ in references}
        logical_start = int(time.time()) // 3600 * 3600
        for label, reference in references:
            sha = run(["git", "rev-parse", "--verify", reference + "^{commit}"],
                      cwd=source_repo, capture=True).stdout.strip()
            revisions[label] = sha
            if (reuse_metadata and reuse_metadata["revisions"].get(label) == sha
                    and reuse_metadata.get("collection_modes", {}).get(label) == modes[label]):
                old_binary = args.reuse_builds / f"bench-{label}"
                old_hash = hashlib.sha256(old_binary.read_bytes()).hexdigest()
                if reuse_metadata.get("binary_sha256", {}).get(label) != old_hash:
                    raise SystemExit(f"saved {label} binary does not match its recorded SHA256")
                binary = destination / f"bench-{label}"
                shutil.copy2(old_binary, binary)
                binaries[label] = binary
                build_directories[label] = reuse_metadata.get("build_directories", {}).get(
                    label, reuse_metadata["build_directory"])
                reused[label] = {"source": str(old_binary),
                                 "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
                print(f"Reusing {label} binary at {sha[:7]}", flush=True)
                continue
            tree = destination / f"worktree-{label}"
            run(["git", "worktree", "add", "--detach", str(tree), sha], cwd=source_repo)
            worktrees.append(tree)
            # Both bool (older code) and committed-receipt (newer code) return
            # values are deliberately discarded. This workload feeds synthetic
            # cumulative sources and measures the same collection API on each side.
            collect = ("store.record_traffic(sample).await.unwrap();" if modes[label] == "immediate"
                       else "let _ = store.sample_traffic(sample).await.unwrap();")
            flush = "let _ = store;" if modes[label] == "immediate" else "store.flush_traffic().await.unwrap();"
            harness = tree / "xgateway/src/traffic/statistics_benchmark.rs"
            harness.write_text(template.replace("@COLLECT@", collect).replace("@FLUSH@", flush))
            with (tree / "xgateway/src/traffic.rs").open("a") as source:
                source.write('\n#[cfg(test)]\nmod statistics_benchmark;\n')
            command = [cargo, "test", "-p", "xgateway", "--lib", "--release", "--locked", "--no-run", "--message-format=json"]
            # Cargo freshness uses source mtimes; different checkouts must not
            # share an application artifact even when prepared before a build.
            build_directories[label] = str(Path(env["CARGO_TARGET_DIR"]) / sha)
            build_env = env | {"CARGO_TARGET_DIR": build_directories[label]}
            with (destination / f"build-{label}.log").open("w") as log:
                build = subprocess.run(command, cwd=tree, env=build_env, text=True, stdout=subprocess.PIPE, stderr=log)
            (destination / f"build-{label}.jsonl").write_text(build.stdout)
            artifacts = [json.loads(line) for line in build.stdout.splitlines() if line.startswith("{")]
            if build.returncode:
                for item in artifacts:
                    if item.get("reason") == "compiler-message":
                        print(item["message"].get("rendered", item["message"]["message"]), flush=True)
                build.check_returncode()
            executable = next(item["executable"] for item in artifacts
                              if item.get("reason") == "compiler-artifact" and item.get("executable")
                              and item["target"]["name"] == "xgateway" and item["profile"]["test"])
            binary = destination / f"bench-{label}"
            shutil.copy2(executable, binary)
            binaries[label] = binary
        metadata = {"revisions": revisions, "repeats": args.repeats, "clients": args.clients,
                    "workloads": args.workloads, "platform": platform.platform(),
                    "source_repo": str(source_repo), "collection_modes": modes,
                    "affinity": affinity, "pinned_cpu": cpu,
                    "optimized": True, "lto": False,
                    "harness_sha256": harness_digest, "reused_binaries": reused,
                    "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    "build_fingerprint": fingerprint,
                    "binary_sha256": {label: hashlib.sha256(binary.read_bytes()).hexdigest()
                                      for label, binary in binaries.items()},
                    "write_samples": args.write_samples, "query_pairs": args.query_pairs,
                    "build_directory": env["CARGO_TARGET_DIR"],
                    "build_directories": build_directories,
                    "logical_start_unix": logical_start, "data_directory": str(data),
                    "timing": "five-second samples compressed with Tokio paused time",
                    "scope": "synthetic cumulative sources; excludes live ProxyMeter retirement"}
        (destination / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
        if args.build_only:
            print(f"Prepared binaries: {destination}", flush=True)
            return
        results = []
        for repeat in range(args.repeats):
            # Alternate order to reduce systematic warm-cache/order bias.
            labels = list(binaries)
            if len(labels) == 2:
                order = labels if repeat % 2 == 0 else list(reversed(labels))
            else:
                offset = repeat % len(labels)
                order = labels[offset:] + labels[:offset]
            for clients in args.clients:
                for workload in args.workloads:
                    for label in order:
                        trial_env = env | {"XG_BENCH_CLIENTS": str(clients), "XG_BENCH_WORKLOAD": workload,
                                           "XG_BENCH_DATA": str(data), "XG_BENCH_AT": str(logical_start),
                                           "XG_BENCH_WRITE_SAMPLES": str(args.write_samples),
                                           "XG_BENCH_QUERY_PAIRS": str(args.query_pairs)}
                        command = [str(binaries[label]), "traffic::statistics_benchmark::run", "--exact",
                                   "--ignored", "--nocapture", "--test-threads=1"]
                        # The async runtime and its blocking writer use one CPU
                        # for both revisions; setup and teardown are not timed.
                        if cpu is not None:
                            command = ["taskset", "-c", str(cpu)] + command
                        log = trial_logs / f"{repeat + 1:02}-{clients:04}-{workload}-{label}.log"
                        result = subprocess.run(command, cwd=source_repo, env=trial_env, text=True,
                                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                        log.write_text(result.stdout)
                        if result.returncode:
                            print(result.stdout, flush=True)
                            result.check_returncode()
                        value = next(json.loads(line.split("BENCH_RESULT=", 1)[1])
                                     for line in result.stdout.splitlines() if "BENCH_RESULT=" in line)
                        value.update(revision=label, repeat=repeat, order=order.index(label),
                                     source_sha=revisions[label], collection_mode=modes[label],
                                     correctness_passed=True, log=str(log.relative_to(destination)))
                        results.append(value)
                        with (destination / "raw.jsonl").open("a") as raw:
                            raw.write(json.dumps(value) + "\n")
                        print(f"{repeat + 1}/{args.repeats} {label:9} {clients:3} {workload:5}: "
                              f"cpu={value['cpu_ms']:.1f}ms writes={value['write_bytes']/1048576:.2f}MiB "
                              f"query-p95={value['query']['p95_ms']:.3f}ms", flush=True)
        summary = []
        for clients in args.clients:
            for workload in args.workloads:
                entry = {"clients": clients, "workload": workload}
                for label in binaries:
                    trials = [r for r in results if r["clients"] == clients and r["workload"] == workload and r["revision"] == label]
                    entry[label] = {key: statistics.median(r[key] for r in trials)
                                    for key in ["cpu_ms", "wall_ms", "write_bytes", "wchar", "syscw", "observed_commits", "rss_after_kib"]}
                    entry[label].update({f"{key}_p95_ms": statistics.median(r[key]["p95_ms"] for r in trials)
                                         for key in ["sample", "query", "metrics"]})
                entry["paired_comparisons"] = {}
                for label in binaries:
                    if label == "main":
                        continue
                    pairs = []
                    for repeat in range(args.repeats):
                        pair = {r["revision"]: r for r in results if r["clients"] == clients
                                and r["workload"] == workload and r["repeat"] == repeat}
                        ratios = {}
                        for key in entry["main"]:
                            def metric(trial):
                                if key.endswith("_p95_ms"):
                                    return trial[key.removesuffix("_p95_ms")]["p95_ms"]
                                return trial[key]
                            baseline = metric(pair["main"])
                            ratios[key] = metric(pair[label]) / baseline if baseline else None
                        pairs.append({"repeat": repeat, "candidate_over_baseline": ratios})
                    median_ratios = {}
                    for key in entry["main"]:
                        values = [pair["candidate_over_baseline"][key] for pair in pairs
                                  if pair["candidate_over_baseline"][key] is not None]
                        median_ratios[key] = statistics.median(values) if values else None
                    entry["paired_comparisons"][label] = {
                        "baseline": "main", "pairs": pairs, "median_ratio": median_ratios}
                summary.append(entry)
        (destination / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(f"Results: {destination}", flush=True)
    finally:
        for tree in reversed(worktrees):
            # These trees were created above solely for benchmark instrumentation.
            run(["git", "worktree", "remove", "--force", str(tree)], cwd=source_repo)


if __name__ == "__main__":
    main()
