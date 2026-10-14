#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 {x86_64,aarch64}-unknown-linux-gnu" >&2
  exit 1
fi
target=$1
case "$target" in
  x86_64-unknown-linux-gnu | aarch64-unknown-linux-gnu) ;;
  *) echo "Unsupported release target: $target" >&2; exit 1 ;;
esac

version=$(python3 - <<'PY'
import re
import tomllib
from pathlib import Path

version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", version):
    raise SystemExit("Invalid workspace release version")
print(version)
PY
)
epoch=$(git show -s --format=%ct HEAD)
target_dir="${CARGO_TARGET_DIR:-target}"
daemon="$target_dir/$target/release/xgatewayd"
client="$target_dir/$target/release/xgatewayctl"
bpf="$target_dir/bpfel-unknown-none/release/xgateway-ebpf"

# Require the selected target's outputs; never reuse target/release binaries.
for artifact in "$daemon" "$client" "$bpf"; do
  if [ ! -s "$artifact" ]; then
    echo "Missing build artifact: $artifact" >&2
    exit 1
  fi
done
python3 - "$target" "$daemon" "$client" "$bpf" <<'PY'
import struct
import sys
from pathlib import Path

target, *artifacts = sys.argv[1:]
machine = {"x86_64-unknown-linux-gnu": 62, "aarch64-unknown-linux-gnu": 183}[target]
for path, expected in zip(artifacts, (machine, machine, 247), strict=True):
    with Path(path).open("rb") as artifact:
        header = artifact.read(20)
    if len(header) != 20 or header[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", header, 18)[0] != expected:
        raise SystemExit(f"Build artifact has the wrong ELF architecture: {path}")
PY

name="xgateway-v$version-$target"
stage=$(mktemp -d "${TMPDIR:-/tmp}/xgateway-release.XXXXXX")
archive_tmp=
trap 'rm -rf -- "$stage"; if [ -n "$archive_tmp" ]; then rm -f -- "$archive_tmp"; fi' EXIT
package="$stage/$name"
install -d -m 0755 "$package" "$package/bin" "$package/lib" "$package/deploy" "$package/docs"
install -m 0755 "$daemon" "$package/bin/xgatewayd"
install -m 0755 "$client" "$package/bin/xgatewayctl"
install -m 0644 "$bpf" "$package/lib/xgateway-ebpf"
install -m 0644 config.example.yaml README.md "$package/"
install -m 0644 deploy/xgateway.service "$package/deploy/"
for document in docs/*; do
  if [ -f "$document" ]; then
    install -m 0644 "$document" "$package/docs/"
  fi
done
if [ -f CHANGELOG.md ]; then
  install -m 0644 CHANGELOG.md "$package/"
fi
cat > "$package/INSTALL.md" <<'EOF'
# Installing the release

These Linux GNU binaries are built on Ubuntu 24.04 and require glibc 2.39 or
newer. Debian 13 is supported. xgateway also requires Linux 6.12 or newer and
a mounted bpffs at /sys/fs/bpf. Choose the archive matching your CPU.

1. Verify the adjacent .sha256 file with `sha256sum --check <archive>.sha256`
   from the download directory, then extract the archive.
2. Install bin/xgatewayd and bin/xgatewayctl into /usr/local/bin (mode 0755).
3. Install lib/xgateway-ebpf into /usr/lib/xgateway/xgateway-ebpf (mode 0644).
4. Create /etc/xgateway with mode 0700, copy config.example.yaml to
   /etc/xgateway/config.yaml with mode 0600, and configure the interfaces,
   addresses, proxies, and rules for your network.
5. Validate with `xgatewayd --check -c /etc/xgateway/config.yaml`.
6. Install deploy/xgateway.service into /etc/systemd/system, run
   `systemctl daemon-reload`, then `systemctl enable --now xgateway` as root.

Read README.md for API credentials, configuration, and deployment details.
Keep the daemon and BPF object from the same release together.
EOF
chmod 0644 "$package/INSTALL.md"

install -d -m 0755 dist
archive_tmp=$(mktemp "dist/.$name.XXXXXX")
tar --sort=name --format=gnu --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
  --create --file=- --directory="$stage" "$name" | gzip -n -9 > "$archive_tmp"
chmod 0644 "$archive_tmp"
mv -- "$archive_tmp" "dist/$name.tar.gz"
archive_tmp=
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
chmod 0644 "dist/$name.tar.gz.sha256"
printf 'Created dist/%s.tar.gz and dist/%s.tar.gz.sha256\n' "$name" "$name"
