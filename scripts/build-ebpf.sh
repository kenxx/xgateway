#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
XGATEWAY_NIGHTLY="${XGATEWAY_NIGHTLY:-nightly-2026-10-13}"
command -v bpf-linker >/dev/null || { echo 'Install the official bpf-linker binary first: https://github.com/aya-rs/bpf-linker/releases' >&2; exit 1; }
cargo +"$XGATEWAY_NIGHTLY" build --locked -p xgateway-ebpf --features ebpf --target bpfel-unknown-none -Z build-std=core --release
