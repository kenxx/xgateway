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

version=$(python3 scripts/release_artifacts.py "$target" --field version)
epoch=$(python3 scripts/release_artifacts.py "$target" --field epoch)
provenance=$(python3 scripts/release_artifacts.py "$target" --field provenance)
target_dir="${CARGO_TARGET_DIR:-target}"
daemon="$target_dir/$target/release/xgatewayd"
client="$target_dir/$target/release/xgatewayctl"
bpf="$target_dir/bpfel-unknown-none/release/xgateway-ebpf"

name="xgateway-v$version-$target"
stage=$(mktemp -d "${TMPDIR:-/tmp}/xgateway-release.XXXXXX")
archive_tmp=
trap 'rm -rf -- "$stage"; if [ -n "$archive_tmp" ]; then rm -f -- "$archive_tmp"; fi' EXIT
package="$stage/$name"
install -d -m 0755 "$package" "$package/bin" "$package/lib" "$package/deploy" "$package/docs"
install -m 0755 "$daemon" "$package/bin/xgatewayd"
install -m 0755 "$client" "$package/bin/xgatewayctl"
install -m 0644 "$bpf" "$package/lib/xgateway-ebpf"
install -m 0644 "$provenance" "$package/build-provenance.json"
install -d -m 0755 "$package/share/xgateway"
python3 scripts/web_assets.py "$package/share/xgateway/ui"
python3 scripts/release_artifacts.py "$target" --verify-payload \
  "$package/bin/xgatewayd" "$package/bin/xgatewayctl" \
  "$package/lib/xgateway-ebpf" "$package/share/xgateway/ui"
install -m 0644 config.example.yaml README.md "$package/"
python3 - "$package/deploy" <<'PY'
from pathlib import Path
import shutil
import sys

shutil.copytree("deploy", sys.argv[1], dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
PY
find "$package/deploy" -type d -exec chmod 0755 {} +
find "$package/deploy" -type f -exec chmod 0644 {} +
install -d -m 0755 "$package/licenses"
install -m 0644 xgateway/proto/v2fly/LICENSE "$package/licenses/v2fly-MIT.txt"
install -m 0644 xgateway/proto/v2fly/SOURCE "$package/licenses/v2fly-SOURCE.txt"
install -m 0644 vendor/shadowsocks/LICENSE "$package/licenses/shadowsocks-MIT.txt"
install -m 0644 vendor/README.md "$package/licenses/shadowsocks-SOURCE.txt"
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

These hotfix Linux GNU binaries are built on Debian 13 and require glibc 2.41 or
newer. Debian 13 is supported. xgateway also requires Linux 6.12 or newer and
a mounted bpffs at /sys/fs/bpf. Choose the archive matching your CPU.

For Debian 13, prefer the .deb package from the same Release. It resolves
runtime dependencies and installs all services, helpers and private directories.
See docs/deployment.md for apt installation and the one-command initial setup.

For manual tar installation:

1. Verify the adjacent .sha256 file with `sha256sum --check <archive>.sha256`
   from the download directory, then extract the archive.
2. Install bin/xgatewayd and bin/xgatewayctl into /usr/bin (mode 0755).
3. Install lib/xgateway-ebpf into /usr/lib/xgateway/xgateway-ebpf (mode 0644).
4. Copy share/xgateway/ui to /usr/share/xgateway/ui (directories 0755, files
   0644). The daemon serves these static files; Node.js is not a runtime
   dependency. Install deploy/python/xgateway_deploy into /usr/lib/xgateway/xgateway_deploy
   (directories 0755, Python files 0644), deploy/xgateway-preflight and
   deploy/xgateway-postinstall into /usr/lib/xgateway (0755), and
   deploy/xgateway-setup into /usr/bin (0755).
5. Install both deploy/*.service units into /lib/systemd/system and run
   `systemctl daemon-reload`. Install Python 3.11+, python3-yaml, iproute2,
   nftables, util-linux, ca-certificates and systemd if the host does not already
   provide them.
6. As root run `xgateway-setup --lan-interface <LAN> --wan-interface <WAN>
   --lan-address <GATEWAY/CIDR>`. It creates a private configuration with a DHCP
   pool and DIRECT routing, validates it and enables the service. See
   docs/deployment.md for optional settings, upgrade and recovery behavior.
   Add `--web-listen 127.0.0.1:9091` to explicitly enable the web UI, or use
   `xgateway-setup --enable-web --web-listen 127.0.0.1:9091` for an existing
   configuration. See docs/web-deployment.md for remote access and credentials.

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
