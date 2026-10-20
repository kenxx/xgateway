import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import tarfile
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import release_artifacts as artifacts
import web_assets

spec = importlib.util.spec_from_file_location("build_release", SCRIPTS / "build-release.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
TARGET = "x86_64-unknown-linux-gnu"


class ReleaseProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Release test")
        self.git("config", "user.email", "release@example.invalid")
        (self.root / ".gitignore").write_text("/target/\n/web/dist/\n/dist/\n__pycache__/\n")
        (self.root / "Cargo.toml").write_text('[workspace.package]\nversion = "1.2.3"\n')
        (self.root / "package.json").write_text('{"name":"xgateway","version":"1.2.3"}\n')
        self.commit("source")
        for module in (artifacts, builder):
            self.enterContext(mock.patch.object(module, "PROJECT_ROOT", self.root))
        self.enterContext(mock.patch.object(web_assets, "ROOT", self.root))
        self.enterContext(mock.patch.dict(os.environ, {"CARGO_TARGET_DIR": str(self.root / "target")}, clear=True))
        self.web = self.root / "web/dist"
        self.web.mkdir(parents=True)
        (self.web / "index.html").write_text('<script src="/app.js"></script><link rel="stylesheet" href="/app.css">')
        (self.web / "app.js").write_text("console.log('current');")
        (self.web / "app.css").write_text("body { color: black; }")
        for path, machine in [
            (self.root / "target" / TARGET / "release/xgatewayd", 62),
            (self.root / "target" / TARGET / "release/xgatewayctl", 62),
            (self.root / "target/bpfel-unknown-none/release/xgateway-ebpf", 247),
        ]:
            path.parent.mkdir(parents=True, exist_ok=True)
            header = bytearray(20)
            header[:6] = b"\x7fELF\x02\x01"
            struct.pack_into("<H", header, 18, machine)
            path.write_bytes(header)
        self.inputs = artifacts.release_input(TARGET, verify=False)

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)

    def record(self):
        artifacts.write_provenance(self.inputs, artifacts.source_commit())

    def test_old_unrecorded_artifacts_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "provenance is missing"):
            artifacts.release_input(TARGET)

    def test_complete_manifest_binds_source_architecture_and_all_payloads(self):
        self.record()
        accepted = artifacts.release_input(TARGET)
        document = json.loads(accepted.provenance.read_text())
        self.assertEqual(document["source_commit"], self.git("rev-parse", "HEAD"))
        self.assertEqual(document["target"], TARGET)
        self.assertEqual(document["bpf_target_arch"], "x86_64")
        self.assertEqual(document["version"], "1.2.3")
        self.assertEqual(set(document["sha256"]["web"]), {"index.html", "app.js", "app.css"})

    def test_stale_binary_or_web_bytes_cannot_be_packaged(self):
        for path in [self.inputs.daemon, self.inputs.client, self.inputs.bpf, self.web / "app.js"]:
            with self.subTest(path=path.name):
                self.record()
                original = path.read_bytes()
                path.write_bytes(original + b"stale output")
                with self.assertRaisesRegex(ValueError, "provenance does not match"):
                    artifacts.release_input(TARGET)
                path.write_bytes(original)
        self.record()
        (self.web / "stale-extra.js").write_text("unexpected old chunk")
        with self.assertRaisesRegex(ValueError, "provenance does not match"):
            artifacts.release_input(TARGET)

    def test_same_version_at_a_new_commit_requires_rebuild(self):
        self.record()
        (self.root / "new-source.rs").write_text("// new commit, same package version")
        self.commit("changed implementation")
        with self.assertRaisesRegex(ValueError, "provenance does not match"):
            artifacts.release_input(TARGET)

    def test_dirty_tree_and_untracked_source_are_rejected(self):
        self.record()
        (self.root / "untracked.rs").write_text("// uncommitted implementation")
        with self.assertRaisesRegex(ValueError, "clean, committed"):
            artifacts.release_input(TARGET)
        (self.root / "untracked.rs").unlink()
        (self.root / "Cargo.toml").write_text('[workspace.package]\nversion = "1.2.4"\n')
        (self.root / "package.json").write_text('{"name":"xgateway","version":"1.2.4"}\n')
        with self.assertRaisesRegex(ValueError, "clean, committed"):
            artifacts.release_input(TARGET)
        self.commit("new release version")
        with self.assertRaisesRegex(ValueError, "provenance does not match"):
            artifacts.release_input(TARGET)

    def test_manifest_for_another_architecture_is_rejected(self):
        self.record()
        document = json.loads(self.inputs.provenance.read_text())
        document["target"] = "aarch64-unknown-linux-gnu"
        self.inputs.provenance.write_text(json.dumps(document))
        with self.assertRaisesRegex(ValueError, "provenance does not match"):
            artifacts.release_input(TARGET)

    def test_staged_payload_is_verified_after_copy(self):
        self.record()
        staged = self.root / "target/staged-daemon"
        staged.write_bytes(self.inputs.daemon.read_bytes())
        artifacts.verify_staged_payload(self.inputs, staged, self.inputs.client, self.inputs.bpf, self.web)
        staged.write_bytes(staged.read_bytes() + b"changed during packaging")
        with self.assertRaisesRegex(ValueError, "Staged package payload"):
            artifacts.verify_staged_payload(self.inputs, staged, self.inputs.client, self.inputs.bpf, self.web)

    def test_failed_rebuild_invalidates_previous_manifest(self):
        self.record()
        actual_run = subprocess.run

        def run(command, **kwargs):
            if command[0] == "git":
                return actual_run(command, **kwargs)
            raise subprocess.CalledProcessError(1, command)

        with mock.patch.object(builder.subprocess, "run", side_effect=run):
            with self.assertRaises(subprocess.CalledProcessError):
                builder.build(TARGET)
        self.assertFalse(self.inputs.provenance.exists())

    def test_supported_builder_runs_every_build_with_matching_arch_and_commit(self):
        calls = []
        # Mock only build commands; git metadata still comes from a real repository.
        actual_run = subprocess.run

        def run(command, **kwargs):
            if command[0] == "git":
                return actual_run(command, **kwargs)
            calls.append((command, kwargs))
            return subprocess.CompletedProcess(command, 0)

        with mock.patch.object(builder.subprocess, "run", side_effect=run):
            builder.build(TARGET)
        self.assertEqual([entry[0][0] for entry in calls], ["pnpm", "pnpm", "cargo", "./scripts/build-ebpf.sh"])
        for _, kwargs in calls:
            self.assertEqual(kwargs["env"]["XGATEWAY_GIT_COMMIT"], self.git("rev-parse", "HEAD"))
            self.assertEqual(kwargs["env"]["XGATEWAY_BPF_TARGET_ARCH"], "x86_64")
        artifacts.release_input(TARGET)

    def test_source_change_during_build_never_publishes_manifest(self):
        self.record()
        actual_run = subprocess.run

        def run(command, **kwargs):
            if command[0] == "git":
                return actual_run(command, **kwargs)
            if command[0] == "cargo":
                (self.root / "changed-during-build.rs").write_text("// pending source edit")
            return subprocess.CompletedProcess(command, 0)

        with mock.patch.object(builder.subprocess, "run", side_effect=run):
            with self.assertRaisesRegex(ValueError, "clean, committed"):
                builder.build(TARGET)
        self.assertFalse(self.inputs.provenance.exists())

    def test_real_tar_packager_includes_verified_manifest_and_rejects_stale_assets(self):
        checkout = SCRIPTS.parent
        for relative in [
            "scripts/package-release.sh", "scripts/release_artifacts.py", "scripts/web_assets.py",
            "README.md", "config.example.yaml", "xgateway/proto/v2fly/LICENSE",
            "xgateway/proto/v2fly/SOURCE", "vendor/shadowsocks/LICENSE", "vendor/README.md",
        ]:
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(checkout / relative, destination)
        shutil.copytree(checkout / "deploy", self.root / "deploy", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (self.root / "docs").mkdir()
        self.commit("packaging sources")
        self.record()
        command = ["bash", str(self.root / "scripts/package-release.sh"), TARGET]
        subprocess.run(command, cwd=self.root, check=True, capture_output=True, text=True)
        archive = self.root / "dist" / f"xgateway-v1.2.3-{TARGET}.tar.gz"
        with tarfile.open(archive) as tar:
            provenance = tar.extractfile(f"xgateway-v1.2.3-{TARGET}/build-provenance.json")
            self.assertEqual(json.load(provenance), json.loads(self.inputs.provenance.read_text()))
        (self.web / "app.js").write_text("old UI restored after build")
        rejected = subprocess.run(command, cwd=self.root, capture_output=True, text=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("provenance does not match", rejected.stderr)


if __name__ == "__main__":
    unittest.main()
