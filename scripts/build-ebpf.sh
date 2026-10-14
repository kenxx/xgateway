#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
XGATEWAY_NIGHTLY="${XGATEWAY_NIGHTLY:-nightly-2026-10-13}"
XGATEWAY_BPF_TARGET_ARCH="${XGATEWAY_BPF_TARGET_ARCH:-$(uname -m)}"
case "$XGATEWAY_BPF_TARGET_ARCH" in
  x86_64 | aarch64) ;;
  *) echo "Unsupported BPF target architecture: $XGATEWAY_BPF_TARGET_ARCH" >&2; exit 1 ;;
esac
command -v bpf-linker >/dev/null || { echo 'Install the official bpf-linker binary first: https://github.com/aya-rs/bpf-linker/releases' >&2; exit 1; }
export CARGO_TARGET_BPFEL_UNKNOWN_NONE_RUSTFLAGS="${CARGO_TARGET_BPFEL_UNKNOWN_NONE_RUSTFLAGS:-} -C target-cpu=v3 --cfg bpf_target_arch=\"$XGATEWAY_BPF_TARGET_ARCH\""
cargo +"$XGATEWAY_NIGHTLY" build --locked -p xgateway-ebpf --features ebpf --target bpfel-unknown-none -Z build-std=core --release
