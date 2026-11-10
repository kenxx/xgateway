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
                            stdout=subprocess.PIPE if capture else None)
    if result.returncode and result.stdout:
        print(result.stdout, flush=True)
    result.check_returncode()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default="origin/main")
    parser.add_argument("--candidate", default="HEAD")
    parser.add_argument("--previous", help="optional earlier buffered implementation for a three-way comparison")
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--clients", type=int, nargs="+", default=[1, 32, 256])
    parser.add_argument("--workloads", nargs="+", choices=["write", "mixed", "query"],
                        default=["write", "mixed", "query"])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--reuse-builds", type=Path,
                        help="reuse matching binaries from a run on the same host/toolchain; trials are always rerun")
    args = parser.parse_args()
    if args.repeats < 1 or any(clients < 1 or clients > 1000 for clients in args.clients):
        parser.error("repeats must be positive and clients must be between 1 and 1000")
    root = Path(__file__).resolve().parents[1]
    destination = args.output or root / "target" / "statistics-bench" / time.strftime("%Y%m%d-%H%M%S")
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=False)
    data = destination / "data"
    data.mkdir()
    template = (root / "scripts/benchmarks/statistics.rs.in").read_text()
    harness_digest = hashlib.sha256(template.encode()).hexdigest()
    reused = {}
    reuse_metadata = None
    if args.reuse_builds:
        args.reuse_builds = args.reuse_builds.resolve()
        reuse_metadata = json.loads((args.reuse_builds / "metadata.json").read_text())
        old_digest = reuse_metadata.get("harness_sha256")
        if old_digest is None:
            # Early runs predated the digest field. Their candidate commit
            # contains the exact harness used by this runner.
            old_template = run(["git", "show", reuse_metadata["revisions"]["candidate"]
                                + ":scripts/benchmarks/statistics.rs.in"], cwd=root, capture=True).stdout
            old_digest = hashlib.sha256(old_template.encode()).hexdigest()
        if (old_digest != harness_digest or reuse_metadata["platform"] != platform.platform()
                or not reuse_metadata["optimized"] or reuse_metadata["lto"]):
            raise SystemExit("saved binaries use a different harness, platform or optimization profile")
    env = os.environ.copy()
    # Keep dependency artifacts identical between revisions. LTO is disabled
    # explicitly for both to keep the reusable optimized build practical.
    env.update(CARGO_TARGET_DIR=str(root / "target/statistics-bench/build"),
               CARGO_PROFILE_RELEASE_LTO="false", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
    cargo = shutil.which("cargo")
    if not cargo:
        raise SystemExit("cargo is required; add your Rust toolchain to PATH")
    revisions = {}
    binaries = {}
    worktrees = []
    try:
        references = [("main", args.baseline)]
        if args.previous:
            references.append(("previous", args.previous))
        references.append(("candidate", args.candidate))
        for label, reference in references:
            sha = run(["git", "rev-parse", reference], cwd=root, capture=True).stdout.strip()
            revisions[label] = sha
            if reuse_metadata and reuse_metadata["revisions"].get(label) == sha:
                old_binary = args.reuse_builds / f"bench-{label}"
                binary = destination / f"bench-{label}"
                shutil.copy2(old_binary, binary)
                binaries[label] = binary
                reused[label] = {"source": str(old_binary),
                                 "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
                print(f"Reusing {label} binary at {sha[:7]}", flush=True)
                continue
            tree = destination / f"worktree-{label}"
            run(["git", "worktree", "add", "--detach", str(tree), sha], cwd=root)
            worktrees.append(tree)
            collect = "store.record_traffic(sample).await.unwrap();" if label == "main" else "store.sample_traffic(sample).await.unwrap();"
            flush = "let _ = store;" if label == "main" else "store.flush_traffic().await.unwrap();"
            harness = tree / "xgateway/src/traffic/statistics_benchmark.rs"
            harness.write_text(template.replace("@COLLECT@", collect).replace("@FLUSH@", flush))
            with (tree / "xgateway/src/traffic.rs").open("a") as source:
                source.write('\n#[cfg(test)]\nmod statistics_benchmark;\n')
            command = [cargo, "test", "-p", "xgateway", "--lib", "--release", "--locked", "--no-run", "--message-format=json"]
            with (destination / f"build-{label}.log").open("w") as log:
                build = subprocess.run(command, cwd=tree, env=env, text=True, stdout=subprocess.PIPE, stderr=log)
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
                    "affinity": sorted(os.sched_getaffinity(0)),
                    "pinned_cpu": min(os.sched_getaffinity(0)) if shutil.which("taskset") else None,
                    "optimized": True, "lto": False,
                    "harness_sha256": harness_digest, "reused_binaries": reused,
                    "data_directory": str(data), "timing": "one logical hour compressed with Tokio paused time"}
        (destination / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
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
                                           "XG_BENCH_DATA": str(data)}
                        command = [str(binaries[label]), "traffic::statistics_benchmark::run", "--exact",
                                   "--ignored", "--nocapture", "--test-threads=1"]
                        # The async runtime and its blocking writer use one CPU
                        # for both revisions; setup and teardown are not timed.
                        if shutil.which("taskset"):
                            command = ["taskset", "-c", str(min(os.sched_getaffinity(0)))] + command
                        result = run(command, cwd=root, env=trial_env, capture=True)
                        value = next(json.loads(line.split("BENCH_RESULT=", 1)[1])
                                     for line in result.stdout.splitlines() if "BENCH_RESULT=" in line)
                        value.update(revision=label, repeat=repeat)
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
                summary.append(entry)
        (destination / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(f"Results: {destination}", flush=True)
    finally:
        for tree in reversed(worktrees):
            # These trees were created above solely for benchmark instrumentation.
            run(["git", "worktree", "remove", "--force", str(tree)], cwd=root)


if __name__ == "__main__":
    main()
