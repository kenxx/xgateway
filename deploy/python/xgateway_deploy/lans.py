"""Read both LAN configuration formats without rewriting the source mapping."""
import ipaddress
import re

from .common import DeploymentError


def configuration_lans(config):
    if not isinstance(config, dict):
        raise DeploymentError("existing configuration must be a mapping")
    if config.get("lans") is not None:
        if config.get("lan") is not None or config.get("dhcp") is not None:
            raise DeploymentError("lans cannot be combined with legacy lan or top-level dhcp")
        lans = config["lans"]
        if not isinstance(lans, list) or not 1 <= len(lans) <= 32:
            raise DeploymentError("lans must contain 1..32 LAN mappings")
    else:
        if not isinstance(config.get("lan"), dict) or not isinstance(config.get("dhcp"), dict):
            raise DeploymentError("provide lans, or both legacy lan and dhcp mappings")
        lans = [{**config["lan"], "name": "default", "dhcp": config["dhcp"]}]
    names, interfaces, networks = set(), set(), []
    for lan in lans:
        if not isinstance(lan, dict):
            raise DeploymentError("each LAN must be a mapping")
        name, interface, address = lan.get("name"), lan.get("interface"), lan.get("address")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name) or name in (".", "..") or name in names:
            raise DeploymentError("each LAN requires a unique safe name of 1..64 characters")
        if not isinstance(interface, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface) or interface in interfaces:
            raise DeploymentError("LAN interfaces must be valid distinct interface names")
        if not isinstance(address, str) or "/" not in address:
            raise DeploymentError("each LAN address must be an IPv4 host CIDR")
        try:
            network = ipaddress.IPv4Interface(address).network
        except ValueError:
            raise DeploymentError("each LAN address must be an IPv4 host CIDR") from None
        if any(network.overlaps(other) for other in networks):
            raise DeploymentError("LAN subnets must not overlap")
        if not isinstance(lan.get("dhcp"), dict):
            raise DeploymentError("each LAN requires a DHCP mapping")
        names.add(name)
        interfaces.add(interface)
        networks.append(network)
    return lans
