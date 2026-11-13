#!/usr/bin/env python3
"""Compare actively drained production SSE streams backed by real SQLite files."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def output(command, cwd=None, env=None):
    return subprocess.check_output(command, cwd=cwd, env=env, text=True).strip()


def validate_build_tree(worktree, revision):
    if output(["git", "rev-parse", "HEAD"], worktree) != revision:
        raise RuntimeError(f"reused worktree has a different HEAD: {worktree}")
    if output(["git", "status", "--short", "--untracked-files=no"], worktree):
        raise RuntimeError(f"reused worktree has tracked changes: {worktree}")


@contextmanager
def build_source(repo, revision, destination, existing):
    if existing is not None:
        validate_build_tree(existing, revision)
        yield existing
        validate_build_tree(existing, revision)
        return
    with tempfile.TemporaryDirectory(prefix="sse-bench-", dir=destination) as temporary:
        worktree = Path(temporary) / "source"
        subprocess.run(["git", "worktree", "add", "--detach", str(worktree), revision], cwd=repo, check=True)
        try:
            yield worktree
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(worktree)], cwd=repo, check=True)


def install_example(template, worktree):
    example = worktree / "xgateway/examples/engineering_sse.rs"
    if example.exists():
        if sha256(example) != sha256(template):
            raise RuntimeError(f"existing SSE example differs from this harness: {example}")
        return
    example.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(template, example)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-repo", type=Path, required=True)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--subscribers", type=int, nargs="+", default=[1, 4, 32])
    parser.add_argument("--seconds", type=int, default=5)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--cpu", type=int)
    parser.add_argument("--build-only", action="store_true")
    reuse = parser.add_mutually_exclusive_group()
    reuse.add_argument("--reuse-builds", type=Path)
    reuse.add_argument("--build-worktrees", type=Path,
                       help="reuse clean worktree-baseline/worktree-candidate at the exact requested revisions; never delete them")
    args = parser.parse_args()
    if not args.subscribers or any(n < 1 or n > 128 for n in args.subscribers):
        parser.error("subscribers must be 1..128")
    if args.seconds < 1 or args.repeats < 1:
        parser.error("seconds and repeats must be positive")
    repo = args.source_repo.resolve()
    destination = args.output.resolve()
    if destination.exists():
        parser.error("choose a fresh output directory")
    destination.mkdir(parents=True)
    affinity = sorted(os.sched_getaffinity(0))
    cpu = min(affinity) if args.cpu is None else args.cpu
    if cpu not in affinity or not shutil.which("taskset"):
        parser.error("an allowed CPU and taskset are required")
    template = Path(__file__).resolve().parent / "benchmarks/engineering-sse.rs.in"
    env = os.environ.copy()
    env.update(CARGO_PROFILE_RELEASE_LTO="false", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
    build_base = Path(env.get("CARGO_TARGET_DIR", repo / "target/engineering-bench-build")).resolve()
    revisions = {name: output(["git", "rev-parse", f"{ref}^{{commit}}"], repo)
                 for name, ref in [("baseline", args.baseline), ("candidate", args.candidate)]}
    build_directories = {label: str(build_base / revision) for label, revision in revisions.items()}
    fingerprint = {
        # Cargo freshness can otherwise reuse the other worktree's xgateway
        # artifact when source mtimes happen to match. Never mix variants.
        "target_strategy": "separate-source-commit-subdirectories-v1",
        "harness_sha256": sha256(template),
        "rustc": output(["rustc", "--version", "--verbose"], env=env),
        "cargo": output(["cargo", "--version"], env=env),
        "build_environment": {key: value for key, value in env.items()
                              if key.startswith("CARGO_PROFILE_RELEASE_") or key in {
                                  "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET"}},
    }
    metadata = {
        "revisions": revisions, "build_fingerprint": fingerprint,
        "runner_sha256": sha256(Path(__file__).resolve()), "source_repo": str(repo),
        "pinned_cpu": cpu, "allowed_cpus": affinity, "seconds": args.seconds,
        "subscribers": args.subscribers, "repeats": args.repeats,
        "build_directory": str(build_base), "build_directories": build_directories,
        "binary_sha256": {},
        "host": output(["uname", "-a"]), "reused_binaries": {},
        "build_worktrees": {}, "reused_build_worktrees": bool(args.build_worktrees),
        "scope": "public API router and continuously drained SSE bodies; file SQLite; no TCP/BPF/data-plane backend",
    }
    if args.reuse_builds:
        prior = args.reuse_builds.resolve()
        old = json.loads((prior / "metadata.json").read_text())
        if old["build_fingerprint"] != fingerprint or old["revisions"] != revisions:
            raise RuntimeError("reused build fingerprint or source revision differs")
        for label in revisions:
            binary = prior / f"bench-{label}"
            if sha256(binary) != old["binary_sha256"][label]:
                raise RuntimeError(f"reused {label} binary hash differs")
            shutil.copy2(binary, destination / binary.name)
            metadata["reused_binaries"][label] = str(binary)
    else:
        for label, revision in revisions.items():
            existing = args.build_worktrees.resolve() / f"worktree-{label}" if args.build_worktrees else None
            with build_source(repo, revision, destination, existing) as worktree:
                metadata["build_worktrees"][label] = str(worktree)
                install_example(template, worktree)
                build_env = env | {"CARGO_TARGET_DIR": build_directories[label]}
                with (destination / f"build-{label}.jsonl").open("w") as stdout, (destination / f"build-{label}.log").open("w") as stderr:
                    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "xgateway",
                                    "--example", "engineering_sse", "--message-format=json"],
                                   cwd=worktree, env=build_env, stdout=stdout, stderr=stderr, check=True)
                artifacts = [json.loads(line) for line in (destination / f"build-{label}.jsonl").read_text().splitlines()]
                executable = next(item["executable"] for item in artifacts
                                  if item.get("reason") == "compiler-artifact" and item.get("executable")
                                  and item["target"]["name"] == "engineering_sse")
                shutil.copy2(executable, destination / f"bench-{label}")
    for label in revisions:
        metadata["binary_sha256"][label] = sha256(destination / f"bench-{label}")
    (destination / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    if args.build_only:
        print(f"Prepared binaries: {destination}")
        return

    trials = []
    with (destination / "raw.jsonl").open("w") as raw:
        for repeat in range(args.repeats):
            for case, subscribers in enumerate(args.subscribers):
                order = ["baseline", "candidate"] if (repeat + case) % 2 == 0 else ["candidate", "baseline"]
                for label in order:
                    directory = destination / "trials" / f"r{repeat + 1}-{subscribers}-{label}"
                    directory.mkdir(parents=True)
                    command = ["taskset", "-c", str(cpu), str(destination / f"bench-{label}"),
                               str(subscribers), str(args.seconds), str(directory / "database")]
                    with (directory / "stdout.json").open("w") as stdout, (directory / "stderr.log").open("w") as stderr:
                        subprocess.run(command, env=env, stdout=stdout, stderr=stderr, check=True)
                    value = json.loads((directory / "stdout.json").read_text())
                    checks = value["correctness"]
                    if any(checks[key] != subscribers for key in ["ready", "business_events", "checkpoints"]):
                        raise RuntimeError(f"delivery failed in {directory}")
                    if label == "candidate" and not checks["business_cursor_valid"]:
                        raise RuntimeError(f"candidate emitted an invalid cursor in {directory}")
                    value.update(version=label, repeat=repeat, source_sha=revisions[label],
                                 measurement_order=len(trials), binary_sha256=metadata["binary_sha256"][label])
                    trials.append(value)
                    raw.write(json.dumps(value) + "\n")
                    raw.flush()
                    print(f"{repeat + 1}/{args.repeats} {subscribers:3} {label:9}: "
                          f"CPU {value['cpu_ns']/1e6:.3f} ms, RSS {value['rss_after_kib']} KiB", flush=True)
    summary = []
    for subscribers in args.subscribers:
        entry = {"subscribers": subscribers}
        keys = ["cpu_ns", "wall_ns", "rss_before_kib", "rss_after_kib"]
        for label in revisions:
            rows = [row for row in trials if row["version"] == label and row["subscribers"] == subscribers]
            entry[label] = {key: statistics.median(row[key] for row in rows) for key in keys}
        pairs = []
        for repeat in range(args.repeats):
            pair = {row["version"]: row for row in trials if row["repeat"] == repeat and row["subscribers"] == subscribers}
            pairs.append({key: pair["candidate"][key] / pair["baseline"][key] if pair["baseline"][key] else None for key in keys})
        entry["paired_candidate_over_baseline"] = pairs
        entry["median_paired_ratio"] = {}
        for key in keys:
            values = [pair[key] for pair in pairs if pair[key] is not None]
            entry["median_paired_ratio"][key] = statistics.median(values) if values else None
        summary.append(entry)
    (destination / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
