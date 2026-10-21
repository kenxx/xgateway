"""Configuration loader: strict booleans and duplicate keys match the daemon."""
import re
import json

import yaml

from .common import DeploymentError


class ConfigLoader(yaml.SafeLoader):
    # Copy per class: changing SafeLoader's shared resolver would affect callers.
    yaml_implicit_resolvers = {
        key: [(tag, pattern) for tag, pattern in entries
              if tag != "tag:yaml.org,2002:bool"]
        for key, entries in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def __init__(self, stream):
        super().__init__(stream)
        self._checked_mappings = set()

    def flatten_mapping(self, node):
        # Check original keys before merge expansion. Explicit overrides of a
        # merged default are legal; repeated explicit keys are not.
        if id(node) not in self._checked_mappings:
            self._checked_mappings.add(id(node))
            keys = set()
            for key_node, _ in node.value:
                key = "<<" if key_node.tag == "tag:yaml.org,2002:merge" else self.construct_object(key_node)
                try:
                    if key in keys:
                        raise yaml.constructor.ConstructorError(None, None, "duplicate configuration key", key_node.start_mark)
                    keys.add(key)
                except TypeError:
                    raise yaml.constructor.ConstructorError(None, None, "invalid configuration key", key_node.start_mark) from None
        super().flatten_mapping(node)

    def construct_strict_bool(self, node):
        value = self.construct_scalar(node).lower()
        if value not in ("true", "false"):
            raise yaml.constructor.ConstructorError(None, None, "invalid boolean", node.start_mark)
        return value == "true"


ConfigLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    re.compile(r"^(?:true|false)$", re.IGNORECASE),
    list("tTfF"),
)
ConfigLoader.add_constructor("tag:yaml.org,2002:bool", ConfigLoader.construct_strict_bool)


def replace_api(encoded, api):
    """Replace only the API YAML node; retain every business scalar verbatim.

    Rust interprets scalars using the destination type (e.g. password: 0123 is a
    string). Re-dumping the full Python mapping would lose that information.
    Events preserve the source span even when the API value itself is an alias.
    """
    text = encoded.decode("utf-8")
    events = list(yaml.parse(text, Loader=ConfigLoader))
    root = events[2]
    if not isinstance(root, yaml.events.MappingStartEvent):
        raise DeploymentError("existing configuration must be a mapping")

    def end_of(start):
        depth = 0
        for index in range(start, len(events)):
            event = events[index]
            if isinstance(event, (yaml.events.MappingStartEvent, yaml.events.SequenceStartEvent)):
                depth += 1
            elif isinstance(event, (yaml.events.MappingEndEvent, yaml.events.SequenceEndEvent)):
                depth -= 1
            if depth == 0:
                return index
        raise DeploymentError("existing configuration could not be parsed")

    try:
        replacement = json.dumps(api, ensure_ascii=False)
    except (TypeError, ValueError):
        raise DeploymentError("existing API configuration contains unsupported scalar values") from None
    index = 3
    fields = 0
    while not isinstance(events[index], yaml.events.MappingEndEvent):
        key = events[index]
        value_start = end_of(index) + 1
        value_end = end_of(value_start)
        if isinstance(key, yaml.events.ScalarEvent) and key.value == "api":
            start, end = events[value_start].start_mark.index, events[value_end].end_mark.index
            value = events[value_start]
            if not isinstance(value, yaml.events.AliasEvent) and getattr(value, "anchor", None):
                replacement = "&" + value.anchor + " " + replacement
            suffix = "" if root.flow_style else "\n"
            return (text[:start] + replacement + suffix + text[end:]).encode("utf-8")
        fields += 1
        index = value_end + 1
    end = events[index].start_mark.index
    insertion = (", " if fields else "") + "api: " + replacement if root.flow_style else "\napi: " + replacement + "\n"
    return (text[:end] + insertion + text[end:]).encode("utf-8")


def load_config(encoded):
    try:
        result = yaml.load(encoded, Loader=ConfigLoader)
        if not isinstance(result, dict):
            raise DeploymentError("existing configuration must be a mapping")
        return result
    except (yaml.YAMLError, UnicodeError, ValueError):
        raise DeploymentError("existing configuration could not be parsed; its contents were not printed") from None


def unix_socket(config):
    api = config.get("api") or {}
    if not isinstance(api, dict):
        raise DeploymentError("existing API configuration must be a mapping")
    value = api.get("unix-socket", "/run/xgateway/api.sock")
    if not isinstance(value, str) or not value.startswith("/"):
        raise DeploymentError("existing Unix socket path must be absolute")
    return value
