#!/usr/bin/env python3
"""Shared build inputs for tarballs and Debian packages; never guess a target."""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tomllib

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


def validate_elf(path: Path, expected_machine: int) -> None:
    with path.open("rb") as artifact:
        header = artifact.read(20)
    if len(header) != 20 or header[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", header, 18)[0] != expected_machine:
        raise ValueError(f"Build artifact has the wrong ELF architecture: {path}")


def release_input(target: str) -> ReleaseInput:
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
    return ReleaseInput(target, architecture, version, version.replace("-", "~", 1), epoch, daemon, client, bpf)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("--field", choices=ReleaseInput.__dataclass_fields__, required=True)
    args = parser.parse_args()
    try:
        print(getattr(release_input(args.target), args.field))
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Release input error: {error}\n")


if __name__ == "__main__":
    main()
