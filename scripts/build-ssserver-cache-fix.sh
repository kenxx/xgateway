#!/usr/bin/env bash
# Reproduce the matching SS peer used by the small-packet benchmarks.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
revision=ab388c7466d21f979430e33cc9ef10e22fb05955
toolchain=${XGATEWAY_SS_RUST_TOOLCHAIN:-1.99.1}
source_dir=${1:-"$repo/target/ss-cache-source-repro"}
if [ -e "$source_dir" ]; then
  echo "Choose a fresh source directory: $source_dir" >&2
  exit 1
fi
git clone --no-checkout https://github.com/shadowsocks/shadowsocks-rust.git "$source_dir"
git -C "$source_dir" checkout --detach "$revision"
cp "$repo/vendor/shadowsocks/src/relay/udprelay/aead_2022.rs" "$source_dir/crates/shadowsocks/src/relay/udprelay/aead_2022.rs"
cargo +"$toolchain" build --manifest-path "$source_dir/Cargo.toml" --release --locked \
  --no-default-features --features server,aead-cipher-2022,logging --bin ssserver
# This feature set uses a current-thread runtime; omit --single-threaded.
sha256sum "$source_dir/target/release/ssserver"
