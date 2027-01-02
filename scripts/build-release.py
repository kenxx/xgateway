#!/usr/bin/env python3
"""Build all release payloads from one clean commit, then record their hashes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess

from release_artifacts import PROJECT_ROOT, TARGETS, release_input, source_commit, write_provenance


def prepare_compiler(environment):
    for command in [
        ["rustup", "toolchain", "install", environment.get("XGATEWAY_NIGHTLY", "nightly-2026-10-13"),
         "--profile", "minimal", "--component", "rust-src"],
        ["./scripts/install-bpf-linker.sh"],
    ]:
        subprocess.run(command, cwd=PROJECT_ROOT, env=environment, check=True)


def build(target: str, prepare: bool = False) -> None:
    if target not in TARGETS:
        raise ValueError(f"Unsupported release target: {target}")
    commit = source_commit()
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    if not target_dir.is_absolute():
        target_dir = PROJECT_ROOT / target_dir
    # A failed rebuild must not leave a previous manifest authorizing old output.
    manifest = target_dir / target / "release/xgateway-build.json"
    manifest.unlink(missing_ok=True)
    environment = dict(os.environ, XGATEWAY_GIT_COMMIT=commit,
                       XGATEWAY_BPF_TARGET_ARCH=target.split("-", 1)[0])
    native_commands = [
        ["pnpm", "--dir", "web", "install", "--frozen-lockfile"],
        ["pnpm", "--dir", "web", "build"],
        ["cargo", "build", "--release", "--locked", "-p", "xgateway", "--bins", "--target", target],
    ]

    def build_native():
        for command in native_commands:
            subprocess.run(command, cwd=PROJECT_ROOT, env=environment, check=True)

    # rustup's pinned nightly and the verified linker download do not need the
    # native Cargo output. Wait for both before consuming them.
    if prepare:
        with ThreadPoolExecutor(max_workers=1) as executor:
            compiler = executor.submit(prepare_compiler, environment)
            build_native()
            compiler.result()
    else:
        build_native()
    subprocess.run(["./scripts/build-ebpf.sh"], cwd=PROJECT_ROOT, env=environment, check=True)
    write_provenance(release_input(target, verify=False), commit)
    print(f"Built {target} from {commit}; recorded {manifest}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("--prepare-bpf", action="store_true", help="Prepare pinned BPF tools in parallel")
    args = parser.parse_args()
    try:
        build(args.target, prepare=args.prepare_bpf)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Release build failed: {error}\n")


if __name__ == "__main__":
    main()
