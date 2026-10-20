"""Explicit TCP administration setup without replacing gateway configuration."""
import ipaddress
import os
import secrets
from copy import deepcopy
from pathlib import Path

from .common import DeploymentError, private_directory, private_file
from .lans import configuration_lans
from .yaml_config import load_config, replace_api

UI_DIRECTORY = "/usr/share/xgateway/ui"
WEB_TOKEN = Path("/etc/xgateway/tokens/web-admin")


def web_listener(value, lan_addresses, allow_lan):
    # Retain support for callers passing the original single address.
    if isinstance(lan_addresses, str):
        lan_addresses = [lan_addresses]
    try:
        host, port_text = value.rsplit(":", 1)
        address = ipaddress.IPv4Address(host)
        port = int(port_text)
        networks = [ipaddress.IPv4Interface(lan).network for lan in lan_addresses]
    except (ValueError, AttributeError, TypeError):
        raise DeploymentError("--web-listen must be an IPv4 address and port, e.g. 127.0.0.1:9091") from None
    if not 1 <= port <= 65535 or address.is_multicast or int(address) == 0xFFFFFFFF:
        raise DeploymentError("--web-listen needs a unicast IPv4 address and a port from 1 to 65535")
    if not allow_lan and (address.is_unspecified or any(address in network for network in networks)):
        raise DeploymentError("LAN/wildcard web listening requires explicit --web-allow-lan")
    return f"{address}:{port}"


def apply_web_config(config, args):
    if not args.web_listen:
        if args.web_allow_lan or args.enable_web:
            raise DeploymentError("--web-allow-lan and --enable-web require --web-listen")
        return config
    lans = configuration_lans(config)
    listen = web_listener(args.web_listen, [lan["address"] for lan in lans], args.web_allow_lan)
    api = config.setdefault("api", {})
    if api is None:
        api = config["api"] = {}
    if not isinstance(api, dict):
        raise DeploymentError("existing API configuration must be a mapping")
    socket = api.get("unix-socket", "/run/xgateway/api.sock")
    if not isinstance(socket, str) or not Path(socket).is_absolute():
        raise DeploymentError("existing Unix socket path must be absolute; repair the API configuration first")
    tokens = api.setdefault("tokens", [])
    if not isinstance(tokens, list) or any(not isinstance(token, dict) for token in tokens):
        raise DeploymentError("existing API tokens must be a list of token mappings")
    existing = [token for token in tokens if token.get("name") == "web-admin"]
    if existing and (len(existing) != 1 or existing[0].get("role") != "admin" or existing[0].get("token-file") != str(WEB_TOKEN)):
        raise DeploymentError("web-admin already has different credentials; preserve it and configure the TCP API manually")
    if any(token.get("token-file") == str(WEB_TOKEN) and token.get("role") != "admin" for token in tokens):
        raise DeploymentError("web-admin token path is already used by another role; configure credentials manually")
    api.update({
        "listen": listen,
        "allow-lan": args.web_allow_lan,
        "ui-directory": UI_DIRECTORY,
    })
    api.setdefault("unix-socket", "/run/xgateway/api.sock")
    if not existing:
        tokens.append({"name": "web-admin", "role": "admin", "token-file": str(WEB_TOKEN)})
    return config


def existing_web_config(encoded, args):
    config = load_config(encoded)
    # YAML aliases may share an API mapping/token list with another field.
    # API edits must never mutate those business fields through shared objects.
    if "api" in config:
        config["api"] = deepcopy(config["api"])
    config = apply_web_config(config, args)
    updated = replace_api(encoded, config["api"])
    # Reject unresolved aliases before creating credentials or stopping service.
    load_config(updated)
    return config, updated


def ensure_web_token():
    """Create once with OS randomness; retries/upgrades never rotate credentials."""
    private_directory(WEB_TOKEN.parent)
    if not WEB_TOKEN.exists() and not WEB_TOKEN.is_symlink():
        try:
            descriptor = os.open(WEB_TOKEN, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(descriptor, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(secrets.token_urlsafe(32).encode("ascii") + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            directory = os.open(WEB_TOKEN.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    raw = private_file(WEB_TOKEN).read_bytes().removesuffix(b"\n").removesuffix(b"\r")
    if len(raw) < 32 or len(raw) > 4096 or len(set(raw)) < 8 or any(byte < 33 or byte > 126 for byte in raw):
        raise DeploymentError("existing web-admin token is invalid; repair it explicitly (setup never overwrites credentials)")


def web_setup_summary(config):
    api = config.get("api") or {}
    if api.get("ui-directory") == UI_DIRECTORY and api.get("listen"):
        host, port = api["listen"].rsplit(":", 1)
        print(f"web administration: http://{'127.0.0.1' if host == '0.0.0.0' else host}:{port}/")
        print("retrieve the admin Bearer token as root: sudo cat /etc/xgateway/tokens/web-admin")
        print("enter the token in the web login form; do not put it in URLs")
