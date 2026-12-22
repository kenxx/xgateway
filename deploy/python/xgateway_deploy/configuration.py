"""Build a deliberately minimal DIRECT configuration from explicit inputs."""
import ipaddress
import re
import socket

import yaml

from .common import DeploymentError
from .web import apply_web_config


def interface_name(value):
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", value) or value == "lo":
        raise DeploymentError("interfaces must be real non-loopback names of 1..15 characters")
    try:
        socket.if_nametoindex(value)
    except OSError:
        raise DeploymentError(f"interface {value} does not exist; create the VLAN/interface first") from None
    return value


def ipv4(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise DeploymentError("expected an IPv4 address") from None
    if address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local or int(address) == 0xFFFFFFFF:
        raise DeploymentError("IPv4 addresses must be usable unicast addresses")
    return address


def lan_network(value):
    try:
        address = ipaddress.IPv4Interface(value)
    except ValueError:
        raise DeploymentError("LAN address must be an IPv4 host CIDR, for example 10.88.0.1/24") from None
    if "/" not in value or address.network.prefixlen > 30:
        raise DeploymentError("LAN CIDR must contain a gateway and DHCP clients (/30 or larger)")
    gateway = ipv4(str(address.ip))
    if gateway in (address.network.network_address, address.network.broadcast_address):
        raise DeploymentError("LAN gateway cannot be the network or broadcast address")
    return address


def dhcp_pool(address, explicit):
    network = address.network
    first, last, gateway = int(network.network_address) + 1, int(network.broadcast_address) - 1, int(address.ip)
    if explicit:
        values = explicit.split(",")
        if len(values) != 2:
            raise DeploymentError("--dhcp-range must be START,END")
        start, end = (ipv4(value.strip()) for value in values)
    else:
        # Choose the larger side of the gateway, with at most 151 leases.
        low, high = max(((first, gateway - 1), (gateway + 1, last)), key=lambda pair: pair[1] - pair[0])
        if high < low:
            raise DeploymentError("LAN subnet has no usable DHCP pool")
        start, end = ipaddress.IPv4Address(max(low, high - 150)), ipaddress.IPv4Address(high)
    if not (first <= int(start) <= int(end) <= last) or int(start) <= gateway <= int(end):
        raise DeploymentError("DHCP pool must be inside the LAN subnet and exclude gateway/network/broadcast")
    return [str(start), str(end)]


def build_config(args):
    lan, wan = interface_name(args.lan_interface), interface_name(args.wan_interface)
    if lan == wan:
        raise DeploymentError("LAN and WAN must be distinct interfaces")
    address = lan_network(args.lan_address)
    upstreams = [str(ipv4(value)) for value in (args.dns_upstream or ["1.1.1.1", "8.8.8.8"])]
    if any(ipaddress.IPv4Address(value) in address.network for value in upstreams):
        raise DeploymentError("DNS upstreams must be outside the LAN subnet to avoid DNS interception loops")
    config = {
        "lan": {"interface": lan, "address": str(address)},
        "wan": {"interface": wan},
        "storage": {"path": "/var/lib/xgateway/xgateway.db"},
        "routing": {"fwmark": 1, "table": 100},
        "dhcp": None if args.no_dhcp else {"range": dhcp_pool(address, args.dhcp_range), "lease": "12h"},
        "dns": {"listen-port": 53, "grace": "60s", "upstreams": [{"name": "direct", "servers": upstreams, "via": "DIRECT"}], "default-upstream": "direct"},
        "nodes": [], "groups": [],
        "proxy": {"port-base": 7890, "block-quic": False},
        "api": {"unix-socket": "/run/xgateway/api.sock"},
        "rules": ["MATCH,DIRECT"],
    }
    config = apply_web_config(config, args)
    return config, yaml.safe_dump(config, sort_keys=False).encode()
