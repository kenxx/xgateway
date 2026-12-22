import argparse
import contextlib
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from xgateway_deploy import setup
from xgateway_deploy.common import DeploymentError
from xgateway_deploy.configuration import build_config
from xgateway_deploy.host import listener_conflicts
from xgateway_deploy.lans import configuration_lans
from xgateway_deploy.web import existing_web_config
from xgateway_deploy.yaml_config import load_config

BUSINESS = b"""# Keep this comment and each business scalar unchanged.
lans:
  - name: on
    interface: lan0
    address: 10.88.0.1/24
    dhcp: {range: [10.88.0.100, 10.88.0.200]}
wan: {interface: wan0}
groups: [{name: on, type: select, members: [DIRECT], default: DIRECT}]
dns: {upstreams: [{name: primary, via: on, servers: [1.1.1.1]}]}
nodes: [{name: off, password: 0123}]
rules: [MATCH,on]
"""


def arguments(**overrides):
    return argparse.Namespace(**{
        "web_listen": "127.0.0.1:9091", "web_allow_lan": False,
        "enable_web": True, "force": False, "no_start": False, **overrides,
    })


class ConfigurationTests(unittest.TestCase):
    def test_gateway_only_setup_creates_no_dhcp_pool(self):
        with patch("xgateway_deploy.configuration.socket.if_nametoindex", return_value=1):
            config, encoded = build_config(arguments(
                lan_interface="lan0", wan_interface="wan0", lan_address="10.88.0.1/24",
                dns_upstream=None, dhcp_range=None, no_dhcp=True, web_listen=None, enable_web=False,
            ))
        self.assertIsNone(config["dhcp"])
        self.assertIsNone(load_config(encoded)["dhcp"])
        self.assertIsNone(configuration_lans(config)[0]["dhcp"])

    def test_dhcp_listener_conflicts_are_scoped_to_enabled_lans(self):
        config = {
            "lans": [
                {"name": "manual", "interface": "lan0", "address": "10.88.0.1/24", "dhcp": None},
                {"name": "managed", "interface": "lan1", "address": "10.89.0.1/24", "dhcp": {}},
            ],
            "dns": {"listen-port": 53},
        }
        with patch("xgateway_deploy.host.command") as command:
            command.return_value.stdout = "udp UNCONN 0 0 0.0.0.0%lan0:67 0.0.0.0:*"
            listener_conflicts(config)
            command.return_value.stdout = "udp UNCONN 0 0 0.0.0.0%lan1:67 0.0.0.0:*"
            with self.assertRaisesRegex(DeploymentError, "DHCP UDP port 67"):
                listener_conflicts(config)
            command.return_value.stdout = "udp UNCONN 0 0 0.0.0.0%lan0:53 0.0.0.0:*"
            with self.assertRaisesRegex(DeploymentError, "DNS TCP/UDP port 53"):
                listener_conflicts(config)

    def test_shared_rust_python_yaml_contract(self):
        cases = json.loads((Path(__file__).parent / "fixtures/yaml_contract.json").read_text())
        for case in cases:
            with self.subTest(case["name"]):
                if case.get("error"):
                    with self.assertRaises(DeploymentError):
                        load_config(case["yaml"])
                else:
                    self.assertEqual(load_config(case["yaml"]), case["expected"])

    def test_enable_web_preserves_business_text_and_strict_boolean_names(self):
        original = BUSINESS + b"api: {unix-socket: /run/xgateway/custom.sock}\n"
        config, encoded = existing_web_config(original, arguments())
        self.assertTrue(encoded.startswith(BUSINESS))
        self.assertEqual(config["lans"][0]["name"], "on")
        self.assertEqual(config["dns"]["upstreams"][0]["via"], "on")
        result = load_config(encoded)
        self.assertEqual(result["api"]["unix-socket"], "/run/xgateway/custom.sock")
        self.assertFalse(result["api"]["allow-lan"])
        self.assertIn(b"password: 0123", encoded)

    def test_alias_and_merge_defaults_remain_usable(self):
        encoded = b"""lans:
 - name: on
   interface: lan0
   address: 10.88.0.1/24
   dhcp: {range: [10.88.0.100, 10.88.0.200]}
wan: &wan {interface: wan0}
api: &defaults {unix-socket: /run/xgateway/old.sock}
"""
        _, updated = existing_web_config(encoded, arguments())
        self.assertIn(b"wan: &wan {interface: wan0}", updated)
        merged = load_config(b"first: &defaults {one: 1}\nsecond: &merged {<<: *defaults, one: 2}\nthird: *merged\n")
        self.assertEqual(merged["second"]["one"], 2)
        self.assertEqual(merged["third"], merged["second"])

    def test_api_alias_is_replaced_at_reference_not_at_business_anchor(self):
        source = BUSINESS + b"defaults: &settings {unix-socket: /run/xgateway/old.sock}\napi: *settings\n"
        _, encoded = existing_web_config(source, arguments())
        self.assertIn(b"defaults: &settings {unix-socket: /run/xgateway/old.sock}", encoded)
        self.assertNotIn("listen", load_config(encoded)["defaults"])
        self.assertEqual(load_config(encoded)["api"]["listen"], "127.0.0.1:9091")

    def test_absent_and_flow_style_api_nodes_can_be_added(self):
        for source in [
            BUSINESS,
            b"{lan: {interface: lan0, address: 10.88.0.1/24}, dhcp: {}, wan: {interface: wan0}}",
            BUSINESS + b"...\n",
        ]:
            _, encoded = existing_web_config(source, arguments())
            self.assertEqual(load_config(encoded)["api"]["listen"], "127.0.0.1:9091")

    def test_duplicate_keys_rejected_without_printing_values(self):
        for source in [
            b"api: {}\napi: {secret: never-print-me}\n",
            b"api: {listen: first, listen: never-print-me}\n",
            b"api: {tokens: [{name: read, name: never-print-me}]}\n",
            b"base: &base {name: first, name: never-print-me}\napi: {<<: *base}\n",
        ]:
            with self.assertRaises(DeploymentError) as raised:
                load_config(source)
            self.assertNotIn("never-print-me", str(raised.exception))

    def test_only_true_false_resolve_as_booleans(self):
        config = load_config(b"on: on\noff: off\nyes: yes\nno: no\nbool: TrUe\n")
        for word in ["on", "off", "yes", "no"]:
            self.assertEqual(config[word], word)
        self.assertIs(config["bool"], True)
        with self.assertRaises(DeploymentError):
            load_config(b"bad: !!bool on")

    def exercise_replacement(self, fail_new_ready):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.yaml"
            old = BUSINESS + b"api: {unix-socket: /run/xgateway/old-custom.sock}\n"
            path.write_bytes(old)
            new = BUSINESS + b"api: {unix-socket: /run/xgateway/new-custom.sock}\n"
            config = load_config(new)
            # The legacy summary only reads the initial setup DHCP range.
            config["dhcp"] = {"range": ["10.88.0.100", "10.88.0.200"]}
            old_digest = hashlib.sha256(old).hexdigest()
            readiness = []
            commands = []

            def command(args, **_):
                commands.append(args)
                return subprocess.CompletedProcess(args, 0, "42\n" if "show" in args else "enabled\n", "")

            def ready(digest, socket):
                readiness.append((digest, socket))
                if fail_new_ready and socket.endswith("new-custom.sock"):
                    raise DeploymentError("new daemon failed")

            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(setup, "CONFIG", path))
                stack.enter_context(patch.object(setup.Path, "is_dir", return_value=True))
                stack.enter_context(patch.object(setup, "service_active", return_value=True))
                digests = stack.enter_context(patch.object(setup, "active_config_digest", return_value=old_digest))
                stack.enter_context(patch.object(setup, "network_prerequisites"))
                stack.enter_context(patch.object(setup, "private_file", side_effect=lambda item: item))
                stack.enter_context(patch.object(setup, "command", side_effect=command))
                stack.enter_context(patch.object(setup, "wait_ready", side_effect=ready))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                if fail_new_ready:
                    with self.assertRaises(DeploymentError):
                        setup.run_configuration(arguments(force=True, enable_web=False), config, new, old)
                    self.assertEqual(path.read_bytes(), old)
                else:
                    setup.run_configuration(arguments(force=True, enable_web=False), config, new, old)
                    self.assertEqual(path.read_bytes(), new)
                self.assertEqual([call.args for call in digests.call_args_list], [
                    ("/run/xgateway/old-custom.sock",), ("/run/xgateway/old-custom.sock",),
                ])
            self.assertEqual(readiness[0], (hashlib.sha256(new).hexdigest(), "/run/xgateway/new-custom.sock"))
            if fail_new_ready:
                self.assertEqual(readiness[-1], (old_digest, "/run/xgateway/old-custom.sock"))
            self.assertTrue(any("--check" in command for command in commands))

    def test_force_uses_old_socket_for_inspection_and_new_socket_for_readiness(self):
        self.exercise_replacement(False)

    def test_failed_new_readiness_restores_old_bytes_and_checks_old_digest_socket(self):
        self.exercise_replacement(True)

    def test_failed_initial_setup_restores_absence_and_can_be_retried(self):
        self.exercise_failed_initial_setup(False)

    def test_failed_initial_setup_preserves_concurrent_configuration_replacement(self):
        self.exercise_failed_initial_setup(True)

    def exercise_failed_initial_setup(self, replace_during_failure):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.yaml"
            encoded = BUSINESS + b"api: {}\n"
            config = load_config(encoded)
            config["dhcp"] = {"range": ["10.88.0.100", "10.88.0.200"]}
            replacement = b"# administrator replacement\n"
            commands = []

            def command(args, **_):
                commands.append(args)
                return subprocess.CompletedProcess(args, 1 if "is-enabled" in args else 0, "disabled\n", "")

            def failed_ready(*_):
                if replace_during_failure:
                    path.write_bytes(replacement)
                raise DeploymentError("initial start failed")

            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(setup, "CONFIG", path))
                stack.enter_context(patch.object(setup.Path, "is_dir", return_value=True))
                stack.enter_context(patch.object(setup, "service_active", return_value=False))
                stack.enter_context(patch.object(setup, "network_prerequisites"))
                stack.enter_context(patch.object(setup, "private_file", side_effect=lambda item: item))
                stack.enter_context(patch.object(setup, "command", side_effect=command))
                readiness = stack.enter_context(patch.object(setup, "wait_ready", side_effect=failed_ready))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                with self.assertRaises(DeploymentError):
                    setup.run_configuration(arguments(enable_web=False), config, encoded, None)
                if replace_during_failure:
                    self.assertEqual(path.read_bytes(), replacement)
                else:
                    self.assertFalse(path.exists())
                    readiness.side_effect = None
                    setup.run_configuration(arguments(enable_web=False), config, encoded, None)
                    self.assertEqual(path.read_bytes(), encoded)
            self.assertIn(["systemctl", "disable", setup.SERVICE], commands)


if __name__ == "__main__":
    unittest.main()
