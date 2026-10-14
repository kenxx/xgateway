#!/usr/bin/env bash
set -euo pipefail

version=0.11.1
case "$(uname -m)" in
  x86_64)
    target=x86_64-unknown-linux-musl
    checksum=e058a6aecc9e65fa4c977b298a8e4b738424d7629769fd352eed409fb57e16e8
    ;;
  aarch64)
    target=aarch64-unknown-linux-musl
    checksum=341ec1c595496877cae2b073544c2226d78a922739632b5732dbaa48507f1380
    ;;
  *) echo "Unsupported bpf-linker host architecture: $(uname -m)" >&2; exit 1 ;;
esac

stage=$(mktemp -d "${TMPDIR:-/tmp}/xgateway-bpf-linker.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
archive="bpf-linker-$target.tar.zst"
curl --fail --location --retry 3 --proto '=https' --tlsv1.2 \
  "https://github.com/aya-rs/bpf-linker/releases/download/v$version/$archive" \
  --output "$stage/$archive"
printf '%s  %s\n' "$checksum" "$archive" > "$stage/SHA256SUMS"
(cd "$stage" && sha256sum --check --strict SHA256SUMS)
tar --zstd --extract --to-stdout --file "$stage/$archive" bpf-linker > "$stage/bpf-linker"
test -s "$stage/bpf-linker"
destination="${CARGO_HOME:-$HOME/.cargo}/bin"
install -d -m 0755 "$destination"
install -m 0755 "$stage/bpf-linker" "$destination/bpf-linker"
printf 'Installed bpf-linker %s to %s/bpf-linker\n' "$version" "$destination"
