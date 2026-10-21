#!/usr/bin/env python3
"""Package already built native release artifacts as a Debian gateway package."""
import argparse
import hashlib
import math
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from release_artifacts import release_input, verify_staged_payload
from web_assets import install_web_assets, web_build

ROOT = Path(__file__).resolve().parent.parent


def run(arguments, *, directory=None, environment=None):
    result = subprocess.run(arguments, cwd=directory, env=environment, check=True, text=True, capture_output=True)
    return result.stdout.strip()


def install_file(source, destination, mode=0o644):
    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def install_payload(stage, inputs):
    for source, destination, mode in (
        (inputs.daemon, "usr/bin/xgatewayd", 0o755),
        (inputs.client, "usr/bin/xgatewayctl", 0o755),
        (inputs.bpf, "usr/lib/xgateway/xgateway-ebpf", 0o644),
        (ROOT / "deploy/xgateway-setup", "usr/bin/xgateway-setup", 0o755),
        (ROOT / "deploy/xgateway-preflight", "usr/lib/xgateway/xgateway-preflight", 0o755),
        (ROOT / "deploy/xgateway-postinstall", "usr/lib/xgateway/xgateway-postinstall", 0o755),
        (ROOT / "deploy/xgateway.service", "lib/systemd/system/xgateway.service", 0o644),
        (ROOT / "deploy/xgateway-bpffs.service", "lib/systemd/system/xgateway-bpffs.service", 0o644),
    ):
        install_file(source, stage / destination, mode)
    for source in (ROOT / "deploy/python/xgateway_deploy").glob("*.py"):
        install_file(source, stage / "usr/lib/xgateway/xgateway_deploy" / source.name)
    install_web_assets(stage / "usr/share/xgateway/ui")
    doc = stage / "usr/share/doc/xgateway"
    install_file(ROOT / "README.md", doc / "README.md")
    install_file(inputs.provenance, doc / "build-provenance.json")
    install_file(ROOT / "deploy/debian/copyright", doc / "copyright")
    install_file(ROOT / "xgateway/proto/v2fly/LICENSE", doc / "licenses/v2fly-MIT.txt")
    install_file(ROOT / "xgateway/proto/v2fly/SOURCE", doc / "licenses/v2fly-SOURCE.txt")
    install_file(ROOT / "vendor/shadowsocks/LICENSE", doc / "licenses/shadowsocks-MIT.txt")
    install_file(ROOT / "vendor/README.md", doc / "licenses/shadowsocks-SOURCE.txt")
    install_file(ROOT / "config.example.yaml", doc / "config.example.yaml")
    install_file(ROOT / "config.example.yaml", doc / "examples/config.example.yaml")
    if (ROOT / "CHANGELOG.md").is_file():
        install_file(ROOT / "CHANGELOG.md", doc / "CHANGELOG.md")
    for directory in ("docs", "deploy"):
        for source in (ROOT / directory).rglob("*"):
            if source.is_file() and "__pycache__" not in source.parts and source.suffix != ".pyc":
                install_file(source, doc / directory / source.relative_to(ROOT / directory))
    # No active config or database is shipped. Their root-only directories are
    # created by postinst; an example's interface names never mutate the host.


def shared_library_dependencies(inputs, work):
    native = run(["dpkg", "--print-architecture"])
    if native != inputs.architecture:
        raise ValueError(f"Debian dependency discovery requires a native {inputs.architecture} runner (host: {native})")
    debian = work / "debian"
    debian.mkdir()
    (debian / "control").write_text(
        "Source: xgateway\nSection: net\nPriority: optional\nMaintainer: Kenneth <kenneth@kenx.cc>\n\n"
        f"Package: xgateway\nArchitecture: {inputs.architecture}\nDescription: IPv4 eBPF proxy gateway\n"
    )
    output = run(["dpkg-shlibdeps", "--warnings=0", "-O", f"-e{inputs.daemon.resolve()}", f"-e{inputs.client.resolve()}"], directory=work)
    values = [line.removeprefix("shlibs:Depends=") for line in output.splitlines() if line.startswith("shlibs:Depends=")]
    if len(values) != 1 or not values[0] or "libc6" not in values[0]:
        raise ValueError("could not determine native binary runtime library dependencies")
    return values[0]


def metadata(stage, inputs, shared_dependencies):
    control = stage / "DEBIAN"
    control.mkdir(mode=0o755)
    dependencies = (
        "python3 (>= 3.11), python3-yaml, iproute2, nftables, systemd (>= 249), "
        "init-system-helpers (>= 1.54~), util-linux, ca-certificates, " + shared_dependencies
    )
    size = math.ceil(sum(path.stat().st_size for path in stage.rglob("*") if path.is_file()) / 1024)
    (control / "control").write_text(
        "Package: xgateway\n"
        f"Version: {inputs.deb_version}\n"
        "Section: net\nPriority: optional\n"
        f"Architecture: {inputs.architecture}\n"
        "Maintainer: Kenneth <kenneth@kenx.cc>\n"
        f"Installed-Size: {size}\n"
        f"Depends: {dependencies}\n"
        "Homepage: https://github.com/kenxx/xgateway\n"
        "Description: IPv4 eBPF proxy gateway with DHCP, DNS and management API\n"
        " Linux 6.12+ gateway daemon, command-line client and matching eBPF object.\n"
        " Includes a web administration UI, systemd and explicit network setup.\n"
        " Package installation preserves configuration, state and TCP protection.\n"
    )
    for name in ("postinst", "prerm", "postrm"):
        install_file(ROOT / "deploy/debian" / name, control / name, 0o755)
    sums = []
    for path in sorted(stage.rglob("*")):
        if path.is_file() and "DEBIAN" not in path.relative_to(stage).parts:
            digest = hashlib.md5(path.read_bytes(), usedforsecurity=False).hexdigest()
            sums.append(f"{digest}  {path.relative_to(stage)}\n")
    (control / "md5sums").write_text("".join(sums))
    for path in control.iterdir():
        if path.name not in ("postinst", "prerm", "postrm"):
            path.chmod(0o644)
    for path in stage.rglob("*"):
        if path.is_dir():
            # Builder umasks are not package access policy: ordinary users need
            # to traverse /usr/bin and read the installed public documentation.
            path.chmod(0o755)
        os.utime(path, (inputs.epoch, inputs.epoch), follow_symlinks=False)
    stage.chmod(0o755)
    os.utime(stage, (inputs.epoch, inputs.epoch))


def package(target):
    os.chdir(ROOT)
    for program in ("dpkg-deb", "dpkg-shlibdeps", "dpkg"):
        if shutil.which(program) is None:
            raise ValueError(f"{program} is required; install dpkg-dev on the native build runner")
    inputs = release_input(target)
    web_build()
    with tempfile.TemporaryDirectory(prefix="xgateway-deb-") as temporary:
        work = Path(temporary)
        stage = work / "package"
        stage.mkdir(mode=0o755)
        shared_dependencies = shared_library_dependencies(inputs, work)
        install_payload(stage, inputs)
        verify_staged_payload(inputs, stage / "usr/bin/xgatewayd", stage / "usr/bin/xgatewayctl",
                              stage / "usr/lib/xgateway/xgateway-ebpf", stage / "usr/share/xgateway/ui")
        metadata(stage, inputs, shared_dependencies)
        dist = ROOT / "dist"
        dist.mkdir(mode=0o755, exist_ok=True)
        name = f"xgateway_{inputs.deb_version}_{inputs.architecture}.deb"
        output = work / name
        environment = dict(os.environ, SOURCE_DATE_EPOCH=str(inputs.epoch), DPKG_DEB_THREADS_MAX="1")
        run(["dpkg-deb", "--build", "--root-owner-group", "--uniform-compression", "-Zxz", "-z6", str(stage), str(output)], environment=environment)
        # Move via a dist-local temporary, so artifact publication is atomic even
        # when /tmp is a different filesystem from the checkout.
        fd, pending = tempfile.mkstemp(prefix=f".{name}.", dir=dist)
        try:
            with os.fdopen(fd, "wb") as stream, output.open("rb") as source:
                shutil.copyfileobj(source, stream)
                stream.flush()
                os.fsync(stream.fileno())
                os.fchmod(stream.fileno(), 0o644)
            os.replace(pending, dist / name)
        finally:
            Path(pending).unlink(missing_ok=True)
        digest = hashlib.sha256((dist / name).read_bytes()).hexdigest()
        checksum = dist / f"{name}.sha256"
        fd, pending = tempfile.mkstemp(prefix=f".{name}.sha256.", dir=dist)
        try:
            with os.fdopen(fd, "w") as stream:
                stream.write(f"{digest}  {name}\n")
                stream.flush()
                os.fsync(stream.fileno())
                os.fchmod(stream.fileno(), 0o644)
            os.replace(pending, checksum)
        finally:
            Path(pending).unlink(missing_ok=True)
        print(f"Created dist/{name} and dist/{name}.sha256")
        print(f"Native library dependencies: {shared_dependencies}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"))
    args = parser.parse_args()
    try:
        package(args.target)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Debian packaging failed: {error}") from None


if __name__ == "__main__":
    main()
