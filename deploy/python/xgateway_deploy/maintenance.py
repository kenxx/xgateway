"""Debian postinst: preserve administrator choices and daemon recovery inputs."""
import sys
from pathlib import Path

from .common import DeploymentError, command, private_directory, private_file, require_root


def restart_service():
    try:
        result = command(["deb-systemd-invoke", "restart", "xgateway.service"], timeout=90, check=False)
        if result.returncode == 0:
            return
    except (DeploymentError, OSError):
        pass
    # A failed service does not roll back the package's successful installation.
    print("xgateway installed; service restart could not be confirmed, inspect journalctl -u xgateway", file=sys.stderr)


def main():
    try:
        require_root()
        for directory in ("/etc/xgateway", "/var/lib/xgateway"):
            private_directory(directory)
        if not Path("/run/systemd/system").is_dir():
            command(["deb-systemd-helper", "update-state", "xgateway.service"], check=False)
            print("xgateway installed; start systemd and run xgateway-setup with LAN/WAN/CIDR parameters")
            return 0
        command(["systemctl", "daemon-reload"])
        active = command(["systemctl", "--quiet", "is-active", "xgateway.service"], check=False).returncode == 0
        if active:
            # No source-YAML validation here: an in-flight publication can require
            # the daemon's verified immutable recovery inputs on the next start.
            restart_service()
            command(["deb-systemd-helper", "update-state", "xgateway.service"], check=False)
            return 0
        config = Path("/etc/xgateway/config.yaml")
        if not config.exists() and not config.is_symlink():
            command(["deb-systemd-helper", "update-state", "xgateway.service"], check=False)
            print("xgateway installed; run: sudo xgateway-setup --lan-interface LAN --wan-interface WAN --lan-address GATEWAY/CIDR")
            return 0
        try:
            private_file(config)
            valid = command(["/usr/bin/xgatewayd", "--check", "-c", str(config)], timeout=60, check=False).returncode == 0
        except DeploymentError:
            valid = False
        if not valid:
            command(["deb-systemd-helper", "update-state", "xgateway.service"], check=False)
            print("existing xgateway configuration was preserved; validate it before starting (sudo xgatewayd --check)", file=sys.stderr)
            return 0
        command(["deb-systemd-helper", "unmask", "xgateway.service"], check=False)
        if command(["deb-systemd-helper", "was-enabled", "xgateway.service"], check=False).returncode == 0:
            command(["deb-systemd-helper", "enable", "xgateway.service"], check=False)
        else:
            command(["deb-systemd-helper", "update-state", "xgateway.service"], check=False)
        restart_service()
        return 0
    except (DeploymentError, OSError) as error:
        print(f"xgateway installation: {error}", file=sys.stderr)
        return 1
