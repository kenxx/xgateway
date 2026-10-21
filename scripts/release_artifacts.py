#!/usr/bin/env python3
"""Shared build inputs for tarballs and Debian packages; never guess a target."""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import tomllib

from web_assets import web_build

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TARGETS = {
    "x86_64-unknown-linux-gnu": ("amd64", 62),
    "aarch64-unknown-linux-gnu": ("arm64", 183),
}
SEMVER = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?")


@dataclass(frozen=True)
class ReleaseInput:
    target: str
    architecture: str
    version: str
    deb_version: str
    epoch: int
    daemon: Path
    client: Path
    bpf: Path
    provenance: Path


def validate_elf(path: Path, expected_machine: int) -> None:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Build artifact must be a regular file: {path}")
    with path.open("rb") as artifact:
        header = artifact.read(20)
    if len(header) != 20 or header[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", header, 18)[0] != expected_machine:
        raise ValueError(f"Build artifact has the wrong ELF architecture: {path}")


def source_commit() -> str:
    """A commit describes only a clean checkout, including deployment payloads."""
    status = subprocess.check_output(
        ["git", "status", "--porcelain", "--untracked-files=normal"], cwd=PROJECT_ROOT, text=True
    )
    if status.strip():
        raise ValueError("Release builds require a clean, committed source tree")
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=PROJECT_ROOT, text=True
    ).strip()
    requested = os.environ.get("XGATEWAY_GIT_COMMIT")
    if requested and requested != commit:
        raise ValueError("XGATEWAY_GIT_COMMIT does not match the checked-out source commit")
    return commit


def file_hash(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def payload_hashes(daemon: Path, client: Path, bpf: Path, web: Path) -> dict:
    return {
        "daemon": file_hash(daemon),
        "client": file_hash(client),
        "bpf": file_hash(bpf),
        "web": {
            path.relative_to(web).as_posix(): file_hash(path)
            for path in sorted(web.rglob("*")) if path.is_file()
        },
    }


def provenance_document(inputs: ReleaseInput, commit: str) -> dict:
    return {
        "schema": 1,
        "source_commit": commit,
        "version": inputs.version,
        "target": inputs.target,
        "bpf_target_arch": inputs.target.split("-", 1)[0],
        "sha256": payload_hashes(inputs.daemon, inputs.client, inputs.bpf, web_build()),
    }


def write_provenance(inputs: ReleaseInput, commit: str) -> None:
    """Called only after the supported builder successfully builds every input."""
    if source_commit() != commit:
        raise ValueError("Source commit changed during the release build")
    document = provenance_document(inputs, commit)
    if source_commit() != commit:
        raise ValueError("Source changed while recording release provenance")
    fd, pending = tempfile.mkstemp(prefix=".xgateway-build.", dir=inputs.provenance.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(document, stream, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, inputs.provenance)
    finally:
        Path(pending).unlink(missing_ok=True)


def verify_provenance(inputs: ReleaseInput) -> dict:
    if not inputs.provenance.is_file():
        raise ValueError("Build provenance is missing; run scripts/build-release.py TARGET first")
    recorded = json.loads(inputs.provenance.read_text())
    commit = source_commit()
    expected = provenance_document(inputs, commit)
    if recorded != expected:
        raise ValueError("Build provenance does not match source, version, target or payload; rebuild with scripts/build-release.py")
    if source_commit() != commit:
        raise ValueError("Source changed while verifying release provenance")
    return recorded


def verify_staged_payload(inputs: ReleaseInput, daemon: Path, client: Path, bpf: Path, web: Path) -> None:
    recorded = verify_provenance(inputs)
    if payload_hashes(daemon, client, bpf, web) != recorded["sha256"]:
        raise ValueError("Staged package payload changed after provenance verification")


def release_input(target: str, *, verify: bool = True) -> ReleaseInput:
    if target not in TARGETS:
        raise ValueError(f"Unsupported release target: {target}")
    architecture, machine = TARGETS[target]
    cargo = tomllib.loads((PROJECT_ROOT / "Cargo.toml").read_text())
    version = cargo["workspace"]["package"]["version"]
    if not isinstance(version, str) or not SEMVER.fullmatch(version):
        raise ValueError("Invalid workspace release version")
    product = json.loads((PROJECT_ROOT / "package.json").read_text())
    if product.get("name") != "xgateway" or product.get("version") != version:
        raise ValueError("Cargo and Changesets release versions are out of sync")
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    if not target_dir.is_absolute():
        target_dir = PROJECT_ROOT / target_dir
    daemon = target_dir / target / "release/xgatewayd"
    client = target_dir / target / "release/xgatewayctl"
    bpf = target_dir / "bpfel-unknown-none/release/xgateway-ebpf"
    for path, expected in [(daemon, machine), (client, machine), (bpf, 247)]:
        validate_elf(path, expected)
    epoch_text = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch_text is None:
        epoch_text = subprocess.check_output(
            ["git", "show", "-s", "--format=%ct", "HEAD"], cwd=PROJECT_ROOT, text=True
        ).strip()
    epoch = int(epoch_text)
    if epoch < 0:
        raise ValueError("SOURCE_DATE_EPOCH must be nonnegative")
    inputs = ReleaseInput(target, architecture, version, version.replace("-", "~", 1), epoch, daemon, client, bpf,
                          daemon.parent / "xgateway-build.json")
    if verify:
        verify_provenance(inputs)
    return inputs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument("--field", choices=ReleaseInput.__dataclass_fields__)
    output.add_argument("--verify-payload", nargs=4, type=Path, metavar=("DAEMON", "CLIENT", "BPF", "WEB"))
    args = parser.parse_args()
    try:
        inputs = release_input(args.target)
        if args.verify_payload:
            verify_staged_payload(inputs, *args.verify_payload)
        else:
            print(getattr(inputs, args.field))
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Release input error: {error}\n")


if __name__ == "__main__":
    main()
