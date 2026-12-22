"""Read-only host checks and the separately owned bpffs mount."""
import ipaddress
import json
import platform
import re
import shutil
import socket
import struct
from pathlib import Path

from .common import DeploymentError, command
from .lans import configuration_lans

BPFFS = Path("/sys/fs/bpf")


def kernel_prerequisites():
    match = re.match(r"(\d+)\.(\d+)", platform.release())
    if match is None or tuple(map(int, match.groups())) < (6, 12):
        raise DeploymentError("Linux 6.12 or newer is required; install a supported kernel and reboot")
    if not Path("/sys/kernel/btf/vmlinux").is_file():
        raise DeploymentError("kernel BTF is missing (/sys/kernel/btf/vmlinux); use a kernel with CONFIG_DEBUG_INFO_BTF")


def ensure_bpffs():
    # No private mount namespace: protection pins must outlive every service restart.
    BPFFS.mkdir(mode=0o700, exist_ok=True)
    existing = command(["findmnt", "--noheadings", "--output", "FSTYPE", "--mountpoint", str(BPFFS)], check=False)
    if existing.returncode == 0:
        if existing.stdout.strip() != "bpf":
            raise DeploymentError("/sys/fs/bpf already has a non-bpffs mount; resolve it before starting")
        return
    command(["mount", "-t", "bpf", "-o", "nosuid,nodev,noexec,mode=0700", "bpffs", str(BPFFS)])
    actual = command(["findmnt", "--noheadings", "--output", "FSTYPE", "--mountpoint", str(BPFFS)])
    if actual.stdout.strip() != "bpf":
        raise DeploymentError("bpffs mount verification failed")


def runtime_prerequisites(*, require_mount=False):
    kernel_prerequisites()
    for program in ("ip", "nft", "findmnt", "mount"):
        if shutil.which(program) is None:
            raise DeploymentError(f"{program} is missing; install the package's runtime dependencies")
    machine = {"x86_64": 62, "aarch64": 183}.get(platform.machine())
    if machine is None:
        raise DeploymentError("only amd64 and arm64 hosts are supported")
    for artifact, expected in (("/usr/bin/xgatewayd", machine), ("/usr/bin/xgatewayctl", machine), ("/usr/lib/xgateway/xgateway-ebpf", 247)):
        with Path(artifact).open("rb") as stream:
            header = stream.read(20)
        if len(header) != 20 or header[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", header, 18)[0] != expected:
            raise DeploymentError(f"{artifact} has the wrong ELF architecture; reinstall a matching release")
    if require_mount:
        actual = command(["findmnt", "--noheadings", "--output", "FSTYPE", "--mountpoint", str(BPFFS)], check=False)
        if actual.returncode != 0 or actual.stdout.strip() != "bpf":
            raise DeploymentError("bpffs is not mounted; start xgateway-bpffs.service")


def network_prerequisites(config, *, ignore_pid=None):
    lans = configuration_lans(config)
    wan_config = config.get("wan")
    wan = wan_config.get("interface") if isinstance(wan_config, dict) else None
    if not isinstance(wan, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", wan):
        raise DeploymentError("WAN interface must be a valid interface name")
    if any(lan["interface"] == wan for lan in lans):
        raise DeploymentError("LAN and WAN must be distinct interfaces")
    links = json.loads(command(["ip", "-j", "link", "show", "dev", wan]).stdout)
    if not links or "UP" not in links[0].get("flags", []):
        raise DeploymentError(f"WAN {wan} is down; configure its upstream connection first")
    routes = json.loads(command(["ip", "-j", "-4", "route", "show", "default", "dev", wan]).stdout)
    if not routes:
        raise DeploymentError(f"WAN {wan} has no IPv4 default route; configure its upstream connection first")
    interfaces = json.loads(command(["ip", "-j", "-4", "address", "show"]).stdout)
    for lan in lans:
        try:
            socket.if_nametoindex(lan["interface"])
        except OSError:
            raise DeploymentError(f"LAN interface {lan['interface']} does not exist; create the VLAN/interface first") from None
        address = ipaddress.IPv4Interface(lan["address"])
        for interface in interfaces:
            if interface["ifname"] == lan["interface"]:
                continue
            for entry in interface.get("addr_info", []):
                other = ipaddress.IPv4Interface(f"{entry['local']}/{entry['prefixlen']}")
                if address.network.overlaps(other.network):
                    raise DeploymentError(f"LAN {lan['name']} subnet overlaps an IPv4 subnet on {interface['ifname']}; choose a separate LAN subnet")
    listener_conflicts(config, ignore_pid=ignore_pid)


def listener_conflicts(config, *, ignore_pid=None):
    # ss includes %device for sockets bound to an interface, and processes for root.
    output = command(["ss", "--no-header", "--listening", "--numeric", "--tcp", "--udp", "--processes"]).stdout
    gateways = [
        (lan["interface"], str(ipaddress.IPv4Interface(lan["address"]).ip), lan.get("dhcp") is not None)
        for lan in configuration_lans(config)
    ]
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        protocol, local = fields[0], fields[4]
        try:
            host, port_text = local.rsplit(":", 1)
            port = int(port_text)
        except ValueError:
            continue
        pids = set(map(int, re.findall(r"pid=(\d+)", line)))
        if ignore_pid is not None and pids == {ignore_pid}:
            continue
        host = host.strip("[]")
        device = None
        if "%" in host:
            host, device = host.rsplit("%", 1)
        api = config.get("api") or {}
        if api.get("listen") and protocol == "tcp":
            listen_host, listen_port = api["listen"].rsplit(":", 1)
            if port == int(listen_port) and (listen_host == "0.0.0.0" or host in ("*", "0.0.0.0", "::", listen_host)):
                raise DeploymentError("web/API TCP listener conflicts with an existing service; choose a free --web-listen address/port")
        wildcard = host in ("*", "0.0.0.0", "::")
        matching_lans = [
            dhcp_enabled for lan, gateway, dhcp_enabled in gateways
            if (device is None or device == lan) and (wildcard or host == gateway)
        ]
        if port == 67 and protocol == "udp" and any(matching_lans):
            raise DeploymentError("DHCP UDP port 67 conflicts on LAN; disable/reconfigure that LAN's DHCP server or relay yourself")
        if port == config["dns"]["listen-port"] and matching_lans:
            raise DeploymentError("DNS TCP/UDP port 53 conflicts on LAN; reconfigure that DNS listener yourself (loopback-only systemd-resolved is supported)")
