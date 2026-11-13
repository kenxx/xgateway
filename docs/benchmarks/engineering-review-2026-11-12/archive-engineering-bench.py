#!/usr/bin/env python3
"""Archive the completed 2026-11-12 run; never run while measurement is active.

Usage: python3 /tmp/archive-engineering-bench.py
Only evidence and reproduction source are retained. No compilation is performed.
All required completion markers and summaries are checked before creating output.
"""
from __future__ import annotations

import argparse
import codecs
import ctypes
import errno
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone


NATIVE = ("gateway-general", "gateway-small-udp", "gateway-tcp-confirmation")
PHASES = {
    "statistics", "dns", "rules", "sse", "gateway-general", "gateway-small-udp",
    "gateway-general-summary", "gateway-small-udp-summary",
}
TEXT_SUFFIXES = {
    ".json", ".jsonl", ".csv", ".log", ".txt", ".yaml", ".yml", ".toml",
    ".py", ".rs", ".in", ".patch", ".stdout", ".stderr", ".sh", ".md", ".conf", ".dockerfile",
}
PRUNE_DIRS = {
    "data", "database", "buildcache", "build-cache", "target", "node_modules",
    ".git", ".cargo", "__pycache__", "incremental", "control-staging",
}
COMPRESSED_SOURCE = {"candidate-source.patch.gz", "candidate-untracked.tar.gz"}
REQUIRED_TOP = {
    "source-snapshot.json", *COMPRESSED_SOURCE, "build-environment.json",
    "native-binaries.json", "bpf-build.json", "bpf-feature-probe.json",
    "image-metadata.json", "image-build.log", "capability-probe.json",
    "capability-probe.log", "capability-probe-run.log", "capability-probe.py",
    "measurement-run.json", "measurement-runner.py", "specialized-binary-checks.json",
    "statistics-independent-audit.json", "sse-independent-audit.json",
    "build-baseline.log", "build-candidate.log", "candidate-clean.log",
    "discarded-candidate-cache.log", "statistics-run.log", "rules-run.log",
    "dns-run.log", "sse-run.log", "gateway-general-run.log",
    "gateway-small-udp-run.log", "gateway-tcp-confirmation-run.log",
}
REPRODUCTION = (
    "scripts/benchmark-statistics.py", "scripts/benchmark-engineering-sse.py",
    "scripts/benchmarks/statistics.rs.in",
    "scripts/benchmark-gateway-comparison.py", "scripts/benchmark-gateway.py",
    "scripts/benchmarks/engineering-dns.py", "scripts/benchmarks/engineering-dns.rs.in",
    "scripts/benchmarks/engineering-rules.py", "scripts/benchmarks/engineering-rules.rs.in",
    "scripts/benchmarks/engineering-sse.rs.in", "scripts/benchmarks/gateway-runner.py",
    "scripts/benchmarks/gateway-latency.py", "scripts/benchmarks/gateway-diagnostics.py",
    "scripts/benchmarks/gateway.Dockerfile",
    "scripts/benchmarks/summarize-gateway-comparison.py",
    "scripts/benchmarks/summarize-gateway.py", "scripts/benchmarks/README.md",
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def read_json(path):
    require(path.is_file() and not path.is_symlink(), f"missing regular JSON file: {path}")
    return json.loads(path.read_text())


def fingerprint(path):
    st = path.stat()
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def digest_stream(stream, *, text=True):
    digest = hashlib.sha256()
    decoder = codecs.getincrementaldecoder("utf-8")() if text else None
    size = 0
    while chunk := stream.read(1024 * 1024):
        if text:
            require(b"\0" not in chunk, "NUL byte in a purported text/source file")
            decoder.decode(chunk)
        digest.update(chunk)
        size += len(chunk)
    if decoder:
        decoder.decode(b"", final=True)
    return {"size": size, "sha256": digest.hexdigest()}


def inspect_file(path, *, text=True):
    require(path.is_file() and not path.is_symlink(), f"not a regular file: {path}")
    with path.open("rb") as stream:
        return digest_stream(stream, text=text)


def complete(record, label):
    require(record.get("returncode") == 0 and record.get("finished_utc"),
            f"measurement is incomplete or failed: {label}")


def preflight(bench, rules, confirmation):
    run = read_json(bench / "measurement-run.json")
    phases = run.get("phases", [])
    names = [p.get("name") for p in phases]
    require(len(names) == len(set(names)), "duplicate measurement phase names")
    require(PHASES <= set(names), f"missing measurement phases: {sorted(PHASES - set(names))}")
    for phase in phases:
        complete(phase, phase["name"])
    confirmation_record = read_json(confirmation)
    complete(confirmation_record, "TCP confirmation")
    command = confirmation_record.get("command", [])
    require("--output" in command, "TCP confirmation has no output in recorded command")
    require(Path(command[command.index("--output") + 1]).resolve() ==
            (bench / "gateway-tcp-confirmation").resolve(), "TCP confirmation output mismatch")
    for name in REQUIRED_TOP:
        require((bench / name).is_file(), f"missing top-level evidence: {name}")
    expected_trials = {"statistics": 90, "dns": 40, "sse": 18, "rules": 144}
    for name, count in expected_trials.items():
        directory = rules if name == "rules" else bench / name
        summary = read_json(directory / "summary.json")
        require(bool(summary), f"empty summary: {name}")
        metadata = ("plan.json", "build.json") if name == "rules" else ("metadata.json",)
        for filename in metadata:
            read_json(directory / filename)
        raw = directory / ("trials.jsonl" if name == "rules" else "raw.jsonl")
        with raw.open() as stream:
            rows = [json.loads(line) for line in stream if line.strip()]
        require(len(rows) == count, f"{name}: expected {count} trials, got {len(rows)}")
    for name in NATIVE:
        read_json(bench / name / "comparison.json")
        summary = read_json(bench / name / "comparison-summary.json")
        require(summary.get("validation", {}).get("business_samples", 0) > 0,
                f"missing validated business samples: {name}")
        require(summary.get("summary"), f"empty native summary: {name}")
    for name, variants in (("statistics-build", ("main", "candidate")),
                           ("sse-build", ("baseline", "candidate"))):
        read_json(bench / name / "metadata.json")
        for variant in variants:
            for suffix in ("jsonl", "log"):
                require((bench / name / f"build-{variant}.{suffix}").is_file(),
                        f"missing {name} compile evidence for {variant}: {suffix}")
    for variant in ("baseline", "candidate"):
        require((bench / "dns" / f"build-{variant}.log").is_file(), "missing DNS build log")
        for mode in ("plain", "metered"):
            for suffix in ("jsonl", "stderr.log"):
                require((rules / f"build-{variant}-{mode}.{suffix}").is_file(),
                        "missing rules compile evidence")
    for name in ("metadata.json", "peer.patch", "build.log", "container-version.txt"):
        require((bench / "ss-fixed" / name).is_file(), f"missing fixed-peer evidence: {name}")
    return {"measurement": run, "confirmation": confirmation_record,
            "specialty_trial_counts": expected_trials}


def validate_source_archives(bench):
    snapshot = read_json(bench / "source-snapshot.json")
    with gzip.open(bench / "candidate-source.patch.gz", "rb") as stream:
        require(digest_stream(stream)["sha256"] == snapshot["patch_sha256"], "patch hash mismatch")
    expected = snapshot["untracked"]
    seen = set()
    with tarfile.open(bench / "candidate-untracked.tar.gz", "r:gz") as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            require(member.isfile() and not path.is_absolute() and ".." not in path.parts,
                    f"unsafe source archive member: {member.name}")
            name = str(path)
            require(name in expected and name not in seen, f"unexpected/duplicate source member: {name}")
            with archive.extractfile(member) as stream:
                require(digest_stream(stream)["sha256"] == expected[name], f"source hash mismatch: {name}")
            seen.add(name)
    require(seen == set(expected), "source archive is missing snapshot files")


def text_candidate(path):
    name = path.name.lower()
    if name.endswith((".db", ".sqlite", ".sqlite3", "-wal", "-shm", "-journal")):
        return False
    return path.suffix.lower() in TEXT_SUFFIXES or path.name == "Dockerfile"


def walk_text(root, prefix, excluded):
    def walk_error(error):
        raise error

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        base = Path(directory)
        kept = []
        for name in sorted(dirs):
            child = base / name
            if child.is_symlink() or name in PRUNE_DIRS or name.startswith(("worktree-", "buildcache")):
                excluded.append(str(PurePosixPath(prefix) / child.relative_to(root)) + "/")
            else:
                kept.append(name)
        dirs[:] = kept
        for name in sorted(files):
            path = base / name
            relative = str(PurePosixPath(prefix) / path.relative_to(root))
            if path.is_symlink() or not text_candidate(path):
                excluded.append(relative)
                continue
            yield path, relative


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def rename_without_overwrite(source, destination):
    # Linux renameat2 preserves atomic publication and rejects even an empty existing directory.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1) != 0:
        number = ctypes.get_errno()
        if number == errno.EEXIST:
            raise FileExistsError(f"refusing to replace existing archive: {destination}")
        raise OSError(number, os.strerror(number), str(destination))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path("/workspace/xgateway"))
    parser.add_argument("--bench-root", type=Path)
    parser.add_argument("--rules-root", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--confirmation-manifest", type=Path)
    args = parser.parse_args()
    repo = args.repo.resolve()
    bench = (args.bench_root or repo / "target/engineering-review-bench").resolve()
    rules = (args.rules_root or repo / "target/engineering-rules-20261112").resolve()
    output = (args.output or repo / "docs/benchmarks/engineering-review-2026-11-12").absolute()
    confirmation = (args.confirmation_manifest or bench / "tcp-confirmation-run.json").resolve()
    require(not os.path.lexists(output), f"refusing existing archive: {output}")
    output = output.resolve(strict=False)
    require(output.parent.is_dir(), f"output parent must already exist: {output.parent}")
    for source in (bench, rules):
        require(not output.is_relative_to(source) and not source.is_relative_to(output),
                "archive destination and source directories must not overlap")
    state = preflight(bench, rules, confirmation)
    validate_source_archives(bench)
    for name in REPRODUCTION:
        require((repo / name).is_file(), f"missing reproduction source: {name}")
    summarizer = repo / "scripts/benchmarks/summarize-gateway-comparison.py"
    phase_digests = {path: inspect_file(path) for path in (bench / "measurement-run.json", confirmation)}
    lock = output.with_name("." + output.name + ".archive.lock")
    lock_fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    stage = None
    watched = {}
    excluded = []

    def watch(path):
        before = fingerprint(path)
        require(path not in watched or watched[path] == before,
                f"source changed between archive entries: {path}")
        details = inspect_file(path, text=path.name not in COMPRESSED_SOURCE)
        require(fingerprint(path) == before, f"source changed while reading: {path}")
        watched[path] = before
        return details

    def copy(path, relative):
        watch(path)
        destination = stage / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        require(not destination.exists(), f"duplicate archive path: {relative}")
        shutil.copyfile(path, destination)
        destination.chmod(0o644)

    try:
        os.write(lock_fd, f"pid={os.getpid()}\n".encode())
        require(not os.path.lexists(output), f"archive appeared during preflight: {output}")
        stage = Path(tempfile.mkdtemp(prefix="." + output.name + ".staging-", dir=output.parent))
        for name in NATIVE:
            command = [sys.executable, str(summarizer), str(bench / name), "--archive", str(stage / name)]
            log = stage / f"archive-{name}.log"
            with log.open("x") as stream:
                result = subprocess.run(command, cwd=repo, stdout=stream, stderr=subprocess.STDOUT)
            require(result.returncode == 0,
                    f"native validation/archive failed for {name}:\n{log.read_text()[-8000:]}")
        # Re-enumerate after summaries are regenerated by the official validator.
        top = [p for p in sorted(bench.iterdir()) if p.is_file() and
               p.name != "tcp-confirmation-run.json" and
               (text_candidate(p) or p.name in COMPRESSED_SOURCE)]
        for path in top:
            copy(path, path.name)
        copy(confirmation, "tcp-confirmation-run.json")
        peer_files = ("metadata.json", "peer.patch", "build.log", "container-version.txt")
        for name in peer_files:
            copy(bench / "ss-fixed" / name, "ss-fixed/" + name)
        sources = {"statistics": bench / "statistics", "dns": bench / "dns",
                   "sse": bench / "sse", "rules": rules,
                   "statistics-build": bench / "statistics-build", "sse-build": bench / "sse-build",
                   **{name: bench / name for name in NATIVE}}
        raw = []
        for name, source in sources.items():
            raw.extend(walk_text(source, name, excluded))
            if name in {"statistics", "dns", "sse", "rules"}:
                # Top-level metadata/build evidence and summaries remain directly browseable.
                for path in sorted(source.iterdir()):
                    if path.is_file() and text_candidate(path):
                        copy(path, f"{name}/{path.name}")
        raw.extend((p, p.name) for p in top if p.name not in COMPRESSED_SOURCE)
        raw.append((confirmation, "tcp-confirmation-run.json"))
        raw.extend((bench / "ss-fixed" / name, "ss-fixed/" + name) for name in peer_files)
        for name in REPRODUCTION:
            raw.append((repo / name, "reproduction/" + name))
        helper = Path(__file__).resolve()
        copy(helper, "archive-engineering-bench.py")
        raw.append((helper, "reproduction/archive-engineering-bench.py"))
        confirmation_driver = Path("/tmp/xgateway-confirm-tcp-bench.py")
        if confirmation_driver.is_file():
            saved_driver = stage / "tcp-confirmation-runner.py"
            if saved_driver.exists():
                require(inspect_file(saved_driver) == inspect_file(confirmation_driver),
                        "conflicting TCP confirmation runner copies")
            else:
                copy(confirmation_driver, "tcp-confirmation-runner.py")
            raw.append((confirmation_driver, "reproduction/tcp-confirmation-runner.py"))
        bpf_log = Path(read_json(bench / "bpf-build.json").get("prior_validation_log", ""))
        if bpf_log.is_file():
            copy(bpf_log, "bpf-validation-build.log")
        members = []
        seen = set()
        with (stage / "raw-results.tar.gz").open("xb") as file:
            with gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=0, compresslevel=6) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.PAX_FORMAT) as archive:
                    for path, relative in sorted(raw, key=lambda item: item[1]):
                        require(relative not in seen, f"duplicate raw archive member: {relative}")
                        seen.add(relative)
                        details = watch(path)
                        member = tarfile.TarInfo(relative)
                        member.size = details["size"]
                        member.mode = 0o644
                        member.mtime = 0
                        with path.open("rb") as stream:
                            archive.addfile(member, stream)
                        members.append({"path": relative, **details})
        write_json(stage / "raw-results-manifest.json", {"files": members})
        # A completed marker must stay unchanged throughout archival.
        require(preflight(bench, rules, confirmation) == state, "completion metadata changed during archival")
        for path, details in phase_digests.items():
            require(inspect_file(path) == details, f"completion marker changed: {path}")
        for path, before in watched.items():
            require(fingerprint(path) == before, f"input changed during archival: {path}")
        write_json(stage / "archive-metadata.json", {
            "created_utc": datetime.now(timezone.utc).isoformat(), "status": "complete",
            "sources": {"bench": str(bench), "rules": str(rules)},
            "completion_checks": state, "raw_member_count": len(members),
            "excluded_raw_paths": sorted(set(excluded)),
            "database_policy": "No databases, WAL or SHM archived; originals remain in source target directories.",
            "control_staging_policy": "Ephemeral control-staging directories (container-owned, mode 0700) are explicitly excluded.",
            "binary_policy": "No compiled executables/objects or worktrees archived; source scripts retain mode 0644.",
        })
        files = []
        for path in sorted(stage.rglob("*")):
            if path.is_file():
                require(not path.is_symlink(), f"unexpected output symlink: {path}")
                path.chmod(0o644)
                files.append({"path": str(path.relative_to(stage)), **inspect_file(path, text=path.suffix != ".gz")})
        write_json(stage / "files-manifest.json", {
            "excludes": ["files-manifest.json", "SHA256SUMS"], "files": files,
        })
        files.append({"path": "files-manifest.json", **inspect_file(stage / "files-manifest.json")})
        (stage / "SHA256SUMS").write_text("".join(f"{item['sha256']}  {item['path']}\n" for item in files))
        stage.chmod(0o755)
        rename_without_overwrite(stage, output)
        stage = None
        print(f"Archived {len(files)} files and {len(members)} raw members to {output}")
    finally:
        if stage is not None:
            shutil.rmtree(stage)
        os.close(lock_fd)
        lock.unlink()


if __name__ == "__main__":
    main()
