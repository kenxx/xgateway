"""Configuration creation is separate from package install and runtime preflight."""
import argparse
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
import uuid
from pathlib import Path

from .common import DeploymentError, atomic_write, command, private_directory, private_file, require_root
from .configuration import build_config
from .host import network_prerequisites, runtime_prerequisites
from .web import ensure_web_token, existing_web_config, web_setup_summary
from .yaml_config import load_config, unix_socket

CONFIG = Path("/etc/xgateway/config.yaml")
SERVICE = "xgateway.service"


def service_active():
    return command(["systemctl", "--quiet", "is-active", SERVICE], check=False).returncode == 0


def active_config_digest(socket="/run/xgateway/api.sock"):
    result = command(["/usr/bin/xgatewayctl", "--unix-socket", socket, "GET", "/system"], timeout=5)
    try:
        view = json.loads(result.stdout)
        digest = view.get("config", {}).get("source_sha256")
        stable = view.get("meta", {}).get("updating") is False
    except (ValueError, AttributeError):
        raise DeploymentError("could not inspect the current runtime configuration") from None
    if not stable or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise DeploymentError("a control publication is updating; wait for it to finish before replacing configuration")
    return digest


def wait_ready(expected_sha256, socket="/run/xgateway/api.sock"):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if not service_active():
            raise DeploymentError("xgateway did not start; inspect journalctl -u xgateway")
        path = Path(socket)
        try:
            info = path.lstat()
            if stat.S_ISSOCK(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077:
                result = command(["/usr/bin/xgatewayctl", "--unix-socket", socket, "GET", "/system"], timeout=5, check=False)
                if result.returncode == 0:
                    try:
                        view = json.loads(result.stdout)
                        stable = view.get("meta", {}).get("updating") is False
                        digest = view.get("config", {}).get("source_sha256")
                    except (ValueError, AttributeError):
                        raise DeploymentError("API returned an invalid system observation") from None
                    if stable:
                        if digest != expected_sha256:
                            raise DeploymentError("daemon recovered a different configuration; review the pending configuration publication")
                        return
        except FileNotFoundError:
            pass
        time.sleep(0.5)
    raise DeploymentError("API readiness timed out; inspect journalctl -u xgateway")


def configure(args):
    require_root()
    runtime_prerequisites()
    for directory in ("/etc/xgateway", "/var/lib/xgateway", "/run/xgateway", "/run/xgateway-setup"):
        private_directory(directory)
    if not args.no_start and not Path("/run/systemd/system").is_dir():
        raise DeploymentError("systemd must be running; use --no-start to prepare configuration without starting")
    if CONFIG.exists() or CONFIG.is_symlink():
        if not args.force and not args.enable_web:
            raise DeploymentError("configuration already exists; use --enable-web for the UI, edit it, or use --force to replace it (a private backup is retained)")
        old_config = private_file(CONFIG).read_bytes()
    else:
        old_config = None
    if args.enable_web:
        if old_config is None:
            raise DeploymentError("--enable-web requires an existing configuration; run initial LAN/WAN setup first")
        config, encoded = existing_web_config(old_config, args)
    else:
        if old_config is not None and args.web_listen:
            # Reject reusing a former read credential as admin during replacement.
            # Only inspect conflicts: --force still builds a fresh gateway config.
            existing_web_config(old_config, args)
        config, encoded = build_config(args)
    # This directory is independent of the daemon's RuntimeDirectory: systemctl
    # stop removes /run/xgateway, but must never unlink our transaction lock.
    fd = os.open("/run/xgateway-setup/setup.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise DeploymentError("setup lock must be a private root-owned regular file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeploymentError("another xgateway-setup is running") from None
        # Recheck after taking the lock, rather than trusting the initial existence check.
        current = private_file(CONFIG).read_bytes() if CONFIG.exists() or CONFIG.is_symlink() else None
        if current != old_config:
            raise DeploymentError("configuration changed while setup was being prepared; retry")
        if args.web_listen:
            ensure_web_token()
        run_configuration(args, config, encoded, old_config)
    finally:
        os.close(fd)


def run_configuration(args, config, encoded, old_config):
    systemd = Path("/run/systemd/system").is_dir()
    active = service_active() if systemd else False
    if active and not args.force and not args.enable_web:
        raise DeploymentError("xgateway is already active; --force is required for replacement")
    if active and args.no_start:
        raise DeploymentError("--no-start cannot replace an active service; stop it explicitly first")
    pid = None
    socket = unix_socket(config)
    previous_socket = unix_socket(load_config(old_config)) if old_config is not None else socket
    previous_sha256 = active_config_digest(previous_socket) if active else None
    if active:
        value = command(["systemctl", "show", "--property=MainPID", "--value", SERVICE]).stdout.strip()
        if value.isdigit() and int(value) > 0:
            pid = int(value)
    network_prerequisites(config, ignore_pid=pid)
    fd, pending = tempfile.mkstemp(prefix=".setup-", suffix=".yaml", dir=CONFIG.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(encoded)
        # Suppress all parser output: arbitrary existing secrets never go to the terminal.
        if command(["/usr/bin/xgatewayd", "--check", "-c", pending], timeout=60, check=False).returncode != 0:
            raise DeploymentError("generated configuration failed daemon validation; installed binaries may be incompatible")
    finally:
        Path(pending).unlink(missing_ok=True)
    backup = None
    if old_config is not None:
        backup = CONFIG.with_name(f"config.yaml.bak-{uuid.uuid4().hex}")
        atomic_write(backup, old_config)
    enabled_state = command(["systemctl", "is-enabled", SERVICE], check=False) if systemd else None
    if not args.no_start and enabled_state and enabled_state.stdout.strip().startswith("masked"):
        raise DeploymentError("xgateway.service is masked; explicitly unmask it before setup")
    enabled = enabled_state is not None and enabled_state.returncode == 0
    stopped = False
    published = False
    try:
        assert_unchanged(old_config)
        if active:
            if active_config_digest(previous_socket) != previous_sha256:
                raise DeploymentError("runtime configuration changed during validation; retry")
            # A failed/timed-out stop job may still have stopped the process;
            # restoration must run whenever stopping was attempted.
            stopped = True
            command(["systemctl", "stop", SERVICE], timeout=75)
            network_prerequisites(config)
            assert_unchanged(old_config)
        # Atomic replacement can succeed before a subsequent directory fsync
        # fails, so consider the file changed from the start of this operation.
        published = True
        atomic_write(CONFIG, encoded)
        if not args.no_start:
            command(["systemctl", "daemon-reload"])
            command(["systemctl", "enable", SERVICE])
            command(["systemctl", "start", SERVICE], timeout=75)
            wait_ready(hashlib.sha256(encoded).hexdigest(), socket)
    except (DeploymentError, OSError):
        if published and not args.no_start:
            recovery_command(["systemctl", "stop", SERVICE], timeout=75)
        if published and old_config is not None:
            try:
                atomic_write(CONFIG, old_config)
            except OSError:
                print("previous configuration file could not be restored; use the retained backup", file=sys.stderr)
        elif published and (CONFIG.exists() or CONFIG.is_symlink()):
            try:
                # Only remove the bytes this first setup published. Preserve an
                # administrator's concurrent replacement, even during recovery.
                assert_unchanged(encoded)
                CONFIG.unlink()
                directory = os.open(CONFIG.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            except (DeploymentError, OSError):
                print("initial configuration could not be rolled back; inspect the retained file before retrying", file=sys.stderr)
        if systemd and not enabled and not args.no_start:
            recovery_command(["systemctl", "disable", SERVICE])
        if active and stopped:
            restored = recovery_command(["systemctl", "start", SERVICE], timeout=75)
            if restored is None or restored.returncode != 0:
                print("service recovery failed; state and TCP protection pins were preserved; inspect journalctl -u xgateway", file=sys.stderr)
            else:
                try:
                    wait_ready(previous_sha256, previous_socket)
                except (DeploymentError, OSError):
                    print("runtime recovery could not be confirmed; state/pending intents and TCP protection pins were preserved; inspect journalctl -u xgateway", file=sys.stderr)
        if backup is not None:
            print(f"configuration backup: {backup}", file=sys.stderr)
        raise
    print(f"configuration installed: {CONFIG}")
    if not args.enable_web:
        dhcp = config["dhcp"]
        dhcp_summary = f"DHCP pool: {','.join(dhcp['range'])}" if dhcp is not None else "DHCP disabled"
        print(f"{dhcp_summary}; routing: DIRECT; API: root-only Unix socket")
        print("for multiple LANs, edit lans in the configuration following config.example.yaml")
    else:
        print("existing gateway configuration retained; API: root-only Unix socket plus explicit TCP listener")
    web_setup_summary(config)
    if backup is not None:
        print(f"configuration backup: {backup}")
    if args.no_start:
        print("start when ready: sudo systemctl enable --now xgateway")
    else:
        print("xgateway is running; inspect with: sudo xgatewayctl GET /system")


def assert_unchanged(expected):
    actual = private_file(CONFIG).read_bytes() if CONFIG.exists() or CONFIG.is_symlink() else None
    if actual != expected:
        raise DeploymentError("configuration changed during validation; retry after the other publication finishes")


def recovery_command(arguments, *, timeout=30):
    try:
        return command(arguments, timeout=timeout, check=False)
    except (DeploymentError, OSError):
        # Recovery must continue to restore the file even if systemctl itself
        # times out. Never discard persistent data to make a restart succeed.
        print("a service recovery operation could not be completed; inspect journalctl -u xgateway", file=sys.stderr)
        return None


def main():
    parser = argparse.ArgumentParser(
        description="Configure and start xgateway without guessing or replacing host networking.",
        epilog="Initial setup creates one LAN. Configure multiple LANs with the lans format in config.example.yaml; --enable-web preserves either format.",
    )
    parser.add_argument("--lan-interface", help="existing LAN/VLAN interface (required for initial setup)")
    parser.add_argument("--wan-interface", help="existing upstream interface with an IPv4 default route (required for initial setup)")
    parser.add_argument("--lan-address", help="gateway host CIDR, e.g. 10.88.0.1/24 (required for initial setup)")
    dhcp = parser.add_mutually_exclusive_group()
    dhcp.add_argument("--no-dhcp", action="store_true", help="do not serve DHCP on the LAN")
    dhcp.add_argument("--dhcp-range", help="START,END; otherwise choose a pool excluding the gateway")
    parser.add_argument("--dns-upstream", action="append", help="IPv4 DNS server; repeatable (default: 1.1.1.1 and 8.8.8.8)")
    parser.add_argument("--force", action="store_true", help="replace configuration with a private backup and restart if needed")
    parser.add_argument("--no-start", action="store_true", help="write validated configuration without enabling or starting service")
    parser.add_argument("--web-listen", help="explicit IPv4 web/API listener, e.g. 127.0.0.1:9091")
    parser.add_argument("--web-allow-lan", action="store_true", help="explicitly allow the TCP authentication entry on client LAN/wildcard")
    parser.add_argument("--enable-web", action="store_true", help="enable web/API on an existing configuration; preserve gateway settings and credentials")
    args = parser.parse_args()
    if args.enable_web:
        if not args.web_listen:
            parser.error("--enable-web requires --web-listen")
        if args.force or any((args.lan_interface, args.wan_interface, args.lan_address, args.dhcp_range, args.no_dhcp, args.dns_upstream)):
            parser.error("--enable-web only changes API settings; omit --force and LAN/WAN/DHCP/DNS parameters")
    elif not all((args.lan_interface, args.wan_interface, args.lan_address)):
        parser.error("initial setup requires --lan-interface, --wan-interface and --lan-address")
    try:
        configure(args)
        return 0
    except (DeploymentError, OSError, ValueError) as error:
        print(f"xgateway setup: {error}", file=sys.stderr)
        return 1
