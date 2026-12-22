#!/usr/bin/env python3
"""Opt-in Linux kernel tests under unprivileged QEMU TCG (x86_64 Linux host).

Guest root capabilities stay inside the VM. No host namespaces, routes, firewall,
or root privileges are needed. Debian packages are pinned by version and SHA256.
The first run downloads about 160 MB through the inherited HTTPS proxy.
Packages removed from the current mirror are fetched from a pinned snapshot.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

REPO = Path(__file__).resolve().parent.parent
SCRIPT_DIR = Path(__file__).resolve().parent
KERNEL = "6.12.107+deb13-amd64"
DEBIAN_MIRROR = "https://deb.debian.org/debian/"
DEBIAN_SNAPSHOT = "https://snapshot.debian.org/archive/debian/20261014T120000Z/"


def cargo_test_binary(target: str, name: str | None = None) -> Path:
    command = ["cargo", "test", "-p", "xgateway", target]
    if name:
        command.append(name)
    command.extend(["--no-run", "--message-format=json"])
    result = subprocess.run(command, cwd=REPO, stdout=subprocess.PIPE, text=True, check=True)
    candidates = []
    for line in result.stdout.splitlines():
        artifact = json.loads(line)
        if artifact.get("reason") == "compiler-artifact" and artifact.get("executable"):
            if artifact.get("profile", {}).get("test"):
                candidates.append(Path(artifact["executable"]))
    if len(candidates) != 1:
        raise RuntimeError(f"expected one Cargo test executable, got {candidates}")
    return candidates[0]


def packages(cache: Path) -> Path:
    manifest_bytes = (SCRIPT_DIR / "kernel-vm-packages.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    archives = cache / "packages"
    archives.mkdir(parents=True, exist_ok=True)

    def download(item):
        name, record = item
        archive = archives / f"{name}.deb"
        if archive.exists() and hashlib.sha256(archive.read_bytes()).hexdigest() == record["SHA256"]:
            return
        print(f"download {name} {record['Version']}", flush=True)
        filename = record["Filename"]
        try:
            response = urllib.request.urlopen(DEBIAN_MIRROR + filename, timeout=120)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
            error.close()
            print(f"fetch {name} {record['Version']} from the Debian snapshot", flush=True)
            response = urllib.request.urlopen(DEBIAN_SNAPSHOT + filename, timeout=120)
        with response:
            content = response.read()
        if hashlib.sha256(content).hexdigest() != record["SHA256"]:
            raise RuntimeError(f"SHA256 mismatch for {name}")
        archive.write_bytes(content)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(download, manifest.items()))
    host = cache / "host"
    marker = cache / "extracted-sha256"
    identity = hashlib.sha256(manifest_bytes).hexdigest()
    if not marker.exists() or marker.read_text() != identity:
        if host.exists():
            shutil.rmtree(host)
        host.mkdir()
        for name in manifest:
            subprocess.run(["dpkg-deb", "-x", str(archives / f"{name}.deb"), str(host)], check=True)
        marker.write_text(identity)
    return host


def copy_file(source: Path, root: Path, destination: str) -> None:
    target = root / destination.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, target, follow_symlinks=True)


def kernel_modules(host: Path, root: Path) -> list[str]:
    module_paths = {
        path.name.removesuffix(".xz").removesuffix(".ko").replace("-", "_"): path
        for path in (host / "usr/lib/modules" / KERNEL).rglob("*.ko.xz")
    }
    order, seen = [], set()

    def add(name: str):
        if name in seen:
            return
        seen.add(name)
        path = module_paths.get(name)
        if path is None:
            raise RuntimeError(f"kernel module missing: {name}")
        content = lzma.decompress(path.read_bytes())
        match = re.search(rb"\0depends=([^\0]*)\0", content)
        if match and match.group(1):
            for dependency in match.group(1).decode().split(","):
                add(dependency.replace("-", "_"))
        (root / "app" / (name + ".ko")).write_bytes(content)
        order.append(name)

    # libcrc32c has an alias-based soft dependency on a CRC32C crypto provider.
    # Load the generic provider explicitly because this small initramfs does
    # not contain a host modprobe daemon or generated module alias database.
    for name in ["crc32c_generic", "veth", "bridge", "sch_ingress", "cls_bpf", "8021q", "nf_tables", "nft_ct", "nft_fib", "nft_fib_inet", "nf_flow_table_inet", "nft_flow_offload", "nft_masq", "nft_chain_nat"]:
        add(name)
    return order


def initramfs(root: Path, output: Path) -> None:
    # newc contains ordinary files, directories and symlinks only; devtmpfs
    # supplies device nodes inside the VM, so host mknod is never required.
    with gzip.open(output, "wb", compresslevel=1) as archive:
        def entry(name: str, mode: int, data: bytes, inode: int):
            encoded = name.encode() + b"\0"
            fields = [inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(encoded), 0]
            header = b"070701" + "".join(f"{value:08x}" for value in fields).encode()
            archive.write(header + encoded)
            archive.write(b"\0" * (-(len(header) + len(encoded)) % 4))
            archive.write(data)
            archive.write(b"\0" * (-len(data) % 4))
        for inode, path in enumerate([root, *sorted(root.rglob("*"))], 1):
            name = "." if path == root else path.relative_to(root).as_posix()
            mode = path.lstat().st_mode
            data = os.readlink(path).encode() if path.is_symlink() else path.read_bytes() if path.is_file() else b""
            entry(name, mode, data, inode)
        entry("TRAILER!!!", 0, b"", 0)


def prepare_guest(host: Path, cache: Path, args) -> Path:
    root = cache / "root"
    if root.exists():
        shutil.rmtree(root)
    for directory in ["bin", "sbin", "lib64", "proc", "sys/fs/bpf", "dev", "tmp", "run", "etc", "app"]:
        (root / directory).mkdir(parents=True, exist_ok=True)
    # dpkg-deb only extracts files; the CA package's postinst does not run.
    # Build the guest trust bundle from the pinned Debian certificates.
    certificates = sorted((host / "usr/share/ca-certificates/mozilla").glob("*.crt"))
    if not certificates:
        raise RuntimeError("pinned ca-certificates package contains no CA certificates")
    bundle = root / "etc/ssl/certs/ca-certificates.crt"
    bundle.parent.mkdir(parents=True, exist_ok=True)
    bundle.write_bytes(b"".join(path.read_bytes().rstrip(b"\n") + b"\n" for path in certificates))
    copy_file(host / "usr/bin/busybox", root, "bin/busybox")
    for command in ["sh", "mount", "mkdir", "insmod", "cat", "echo", "poweroff", "dmesg", "sleep", "sysctl", "kill", "cp", "ls", "timeout", "grep", "tail"]:
        (root / "bin" / command).symlink_to("busybox")
    # Include bundled shared libraries for iproute/nft and Rust executables.
    # This also makes the runner independent of the host's installed libraries.
    for path in (host / "usr/lib/x86_64-linux-gnu").glob("*.so*"):
        if path.is_file():
            copy_file(path, root, "lib/x86_64-linux-gnu/" + path.name)
    copy_file(host / "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", root, "lib64/ld-linux-x86-64.so.2")
    copy_file(host / "usr/sbin/ip", root, "bin/ip")
    copy_file(host / "usr/sbin/nft", root, "bin/nft")
    copy_file(args.bpf_object, root, "app/xgateway-ebpf")
    copy_file(args.test_binary, root, "app/tests")
    if shutil.which("strip"):
        subprocess.run(["strip", str(root / "app/tests")], check=True)
    if args.integration_binary:
        copy_file(args.integration_binary, root, "app/kernel-flow-tests")
        if shutil.which("strip"):
            subprocess.run(["strip", str(root / "app/kernel-flow-tests")], check=True)
    if args.api_integration_binary:
        copy_file(args.api_integration_binary, root, "app/api-tests")
        if shutil.which("strip"):
            subprocess.run(["strip", str(root / "app/api-tests")], check=True)
    modules = kernel_modules(host, root)
    commands = [
        "#!/bin/sh", "set -eu", "export PATH=/bin:/sbin",
        "trap 'code=$?; echo XGATEWAY_GUEST_FAIL=$code; dmesg | tail -60; poweroff -f' EXIT",
        "mount -t proc proc /proc",
        "mount -t sysfs sysfs /sys", "mount -t devtmpfs devtmpfs /dev", "mount -t bpf bpf /sys/fs/bpf",
        "ip link set lo up", "mkdir -p /run/netns",
        *[f"insmod /app/{module}.ko" for module in modules],
        "export XGATEWAY_EBPF_OBJECT=/app/xgateway-ebpf", "export XGATEWAY_KERNEL_TEST=1",
        "export RUST_BACKTRACE=1", "echo XGATEWAY_GUEST_BEGIN",
        "/app/tests bpf::tests::bpf_object_schema --exact --ignored --nocapture",
        "/app/tests bpf::tests::bpf_kernel_verifier --exact --ignored --nocapture",
        "/app/tests bpf::tests::bpf_kernel_dhcp_egress_binding --exact --ignored --nocapture",
        "/app/tests proxy::tests::transport::privileged_transparent_listener_marks_and_cancellation --exact --ignored --nocapture",
    ]
    if args.integration_binary:
        commands.append("/app/kernel-flow-tests kernel_packet_path --exact --ignored --nocapture --test-threads=1")
        commands.append("/app/kernel-flow-tests kernel_multi_lan_packet_path --exact --ignored --nocapture --test-threads=1")
    if args.daemon:
        copy_file(args.daemon, root, "app/xgatewayd")
        if shutil.which("strip"):
            subprocess.run(["strip", str(root / "app/xgatewayd")], check=True)
        if args.api_integration_binary:
            commands.extend([
                "export XGATEWAY_DAEMON_BIN=/app/xgatewayd",
                "/app/api-tests kernel_management_api --exact --ignored --nocapture --test-threads=1",
            ])
        config = (REPO / "config.example.yaml").read_text()
        config = config.replace("interface: ens19", "interface: xg-lan").replace("interface: ens18", "interface: xg-wan")
        config = config.replace("/var/lib/xgateway/xgateway.db", "/tmp/xgateway/xgateway.db")
        (root / "app/config.yaml").write_text(config)
        commands.extend([
            "ip link add xg-lan type veth peer name xg-client",
            "ip link add xg-wan type veth peer name xg-uplink", "ip link set xg-wan up",
            "/app/xgatewayd --check -c /app/config.yaml",
            "/app/xgatewayd -c /app/config.yaml --bpf-object /app/xgateway-ebpf >/tmp/daemon.log 2>&1 &",
            "daemon_pid=$!", "ready=0",
            "for attempt in 1 2 3 4 5 6 7 8 9 10; do if grep -q 'gateway listeners ready; tc attached' /tmp/daemon.log; then ready=1; break; fi; sleep 1; done",
            "cat /tmp/daemon.log", "test \"$ready\" = 1",
            "ip rule show | grep -q 'fwmark 0x1 lookup 100'", "ip route show table 100 | grep -q 'local default dev lo'",
            "nft list table inet xgateway", "kill -TERM \"$daemon_pid\"", "wait \"$daemon_pid\"",
            "cat /tmp/daemon.log", "test -z \"$(ip route show table 100 2>/dev/null)\"",
            "if nft list table inet xgateway >/dev/null 2>&1; then echo 'nft table survived shutdown'; exit 1; fi",
            "echo XGATEWAY_DAEMON_SMOKE_PASS",
        ])
    commands.extend(["echo XGATEWAY_GUEST_PASS", "poweroff -f"])
    (root / "init").write_text("\n".join(commands) + "\n")
    (root / "init").chmod(0o755)
    image = cache / "initramfs.cpio.gz"
    initramfs(root, image)
    return image


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=REPO / "target/kernel-vm")
    parser.add_argument("--bpf-object", type=Path, default=REPO / "target/bpfel-unknown-none/release/xgateway-ebpf")
    parser.add_argument("--test-binary", type=Path, help="compiled xgateway library test executable; otherwise Cargo builds it")
    parser.add_argument("--integration-binary", type=Path, help="compiled kernel_flow integration test executable")
    parser.add_argument("--api-integration-binary", type=Path, help="compiled kernel_api integration test executable")
    parser.add_argument("--daemon", type=Path, help="optional xgatewayd binary for real startup/shutdown network smoke")
    parser.add_argument("--timeout", type=int, default=240, help="guest execution time limit in seconds")
    args = parser.parse_args()
    if os.uname().machine != "x86_64" or sys.platform != "linux":
        parser.error("this pinned runner supports Linux x86_64 hosts")
    if not shutil.which("dpkg-deb"):
        parser.error("dpkg-deb is required to extract the pinned packages")
    args.bpf_object = args.bpf_object.resolve()
    if not args.bpf_object.is_file():
        parser.error("build the eBPF ELF object first; see README kernel test instructions")
    args.test_binary = args.test_binary.resolve() if args.test_binary else cargo_test_binary("--lib")
    if args.integration_binary:
        args.integration_binary = args.integration_binary.resolve()
    elif (REPO / "xgateway/tests/kernel_flow.rs").is_file():
        args.integration_binary = cargo_test_binary("--test", "kernel_flow")
    if args.daemon:
        args.daemon = args.daemon.resolve()
        if args.api_integration_binary:
            args.api_integration_binary = args.api_integration_binary.resolve()
        elif (REPO / "xgateway/tests/kernel_api.rs").is_file():
            args.api_integration_binary = cargo_test_binary("--test", "kernel_api")
    elif args.api_integration_binary:
        parser.error("--api-integration-binary requires --daemon")
    cache = args.cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    host = packages(cache)
    image = prepare_guest(host, cache, args)
    libraries = host / "usr/lib/x86_64-linux-gnu"
    command = [str(libraries / "ld-linux-x86-64.so.2"), "--library-path", str(libraries),
        str(host / "usr/bin/qemu-system-x86_64"), "-L", str(host / "usr/share/qemu"),
        "-bios", str(host / "usr/share/seabios/bios-256k.bin"), "-machine", "pc", "-accel", "tcg",
        "-m", "1024", "-smp", "2", "-nographic", "-no-reboot", "-nodefaults", "-serial", "mon:stdio",
        "-kernel", str(host / "boot" / ("vmlinuz-" + KERNEL)), "-initrd", str(image),
        "-append", "console=ttyS0 rdinit=/init panic=-1 loglevel=3"]
    log = cache / "kernel-tests.log"
    print(f"boot Linux {KERNEL}; serial log: {log}", flush=True)
    with log.open("w") as stream:
        try:
            result = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, timeout=args.timeout)
        except subprocess.TimeoutExpired:
            print(log.read_text(errors="replace"))
            raise RuntimeError("guest test execution timed out")
    output = log.read_text(errors="replace")
    print(output)
    required = ["XGATEWAY_GUEST_PASS", "test bpf::tests::bpf_object_schema ... ok", "test bpf::tests::bpf_kernel_verifier ... ok",
        "test proxy::tests::transport::privileged_transparent_listener_marks_and_cancellation ... ok"]
    if args.integration_binary:
        required.append("Real TCX packet path passed:")
        required.append("Real multi-LAN TCX packet path passed:")
    if args.api_integration_binary:
        required.append("Two actual LANs passed:")
        required.append("Builtin GROUP packet path passed:")
    if args.daemon:
        required.append("XGATEWAY_DAEMON_SMOKE_PASS")
    if result.returncode != 0 or any(marker not in output for marker in required):
        raise RuntimeError(f"kernel VM tests failed; inspect {log}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, subprocess.CalledProcessError) as error:
        print(f"kernel-vm: {error}", file=sys.stderr)
        sys.exit(1)
