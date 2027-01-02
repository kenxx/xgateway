import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ci_scope

ROOT = Path(__file__).resolve().parents[2]
SOURCE = "a" * 40
GATE = {"name": "CI gate", "conclusion": "success"}
CHANGES = {"name": "changes", "conclusion": "success"}
CORE = {"name": "core", "conclusion": "success", "steps": [
    {"name": "Linux 6.12 kernel and daemon tests in isolated VM", "conclusion": "success"}
]}
WEB = {"name": "web", "conclusion": "success"}


def api_fixture(jobs, *, sha=SOURCE, conclusion="success", newer_failed=False):
    run = {"id": 10, "head_sha": sha, "head_branch": "main", "event": "push",
           "path": ".github/workflows/ci.yml", "status": "completed", "conclusion": conclusion,
           "created_at": "2027-01-01T00:00:00Z", "html_url": "https://github.com/kenxx/xgateway/actions/runs/10"}
    runs = [run]
    if newer_failed:
        runs.append(dict(run, id=11, conclusion="failure", created_at="2027-01-02T00:00:00Z"))

    def request(path):
        if path.startswith("actions/runs?"):
            return {"total_count": len(runs), "workflow_runs": runs}
        if path == "actions/runs/10/jobs?filter=latest&per_page=100":
            return {"total_count": len(jobs), "jobs": jobs}
        raise AssertionError(path)
    return request


class CIProofTests(unittest.TestCase):
    def test_complete_main_is_accepted(self):
        self.assertTrue(ci_scope.successful_main_ci(SOURCE, full=True, request=api_fixture([GATE, CHANGES, CORE, WEB])))
        self.assertTrue(ci_scope.successful_main_ci(SOURCE, full=True, request=api_fixture([CORE, WEB])))

    def test_light_main_is_accepted_for_release_but_not_inheritance(self):
        jobs = [GATE, CHANGES, dict(CORE, conclusion="skipped"), dict(WEB, conclusion="skipped")]
        self.assertTrue(ci_scope.successful_main_ci(SOURCE, full=False, request=api_fixture(jobs)))
        with self.assertRaises(ValueError):
            ci_scope.successful_main_ci(SOURCE, full=True, request=api_fixture(jobs))

    def test_bad_or_missing_ci_is_not_proof(self):
        attempts = [
            api_fixture([GATE, CHANGES, CORE, WEB], sha="b" * 40),
            api_fixture([GATE, CHANGES, CORE, WEB], conclusion="cancelled"),
            api_fixture([GATE, CHANGES, CORE, WEB], newer_failed=True),
            api_fixture([GATE, CHANGES, dict(CORE, conclusion="failure"), WEB]),
            api_fixture([GATE, CHANGES, CORE, dict(WEB, conclusion="skipped")]),
            api_fixture([dict(GATE, conclusion="failure"), CHANGES, CORE, WEB]),
            api_fixture([CORE, WEB, dict(CORE, conclusion="failure")]),
            api_fixture([dict(CORE, steps=[]), WEB]),
            api_fixture([]),
        ]
        for request in attempts:
            with self.subTest(request=request), self.assertRaises(ValueError):
                ci_scope.successful_main_ci(SOURCE, full=False, request=request)

    def test_workflow_gate_rejects_skipped_required_and_failed_jobs(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        gate = workflow["jobs"]["gate"]["steps"][0]["run"]
        valid = dict(CHANGE_RESULT="success", CORE_REQUIRED="true", CORE_RESULT="success",
                     WEB_REQUIRED="false", WEB_RESULT="skipped")
        scenarios = [
            (valid, True),
            (dict(valid, CORE_RESULT="skipped"), False),
            (dict(valid, CORE_RESULT="failure"), False),
            (dict(valid, CHANGE_RESULT="failure"), False),
            (dict(valid, CORE_REQUIRED=""), False),
            (dict(valid, WEB_RESULT="cancelled"), False),
            (dict(valid, WEB_RESULT="success"), False),
            (dict(valid, CORE_REQUIRED="false", CORE_RESULT="skipped"), True),
        ]
        for env, expected in scenarios:
            with self.subTest(env=env):
                result = subprocess.run(["bash", "-c", gate], env={**os.environ, **env}, capture_output=True)
                self.assertEqual(result.returncode == 0, expected)

    def test_release_waits_for_success_and_checks_planned_source(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
        events = workflow[True]
        self.assertNotIn("push", events)
        self.assertEqual(events["workflow_run"], {"workflows": ["core"], "types": ["completed"], "branches": ["main"]})
        jobs = workflow["jobs"]
        self.assertIn("github.event.workflow_run.event == 'push'", jobs["changesets"]["if"])
        self.assertIn("github.event.workflow_run.conclusion == 'success'", jobs["changesets"]["if"])
        self.assertEqual(jobs["build"]["needs"], "changesets")
        steps = jobs["changesets"]["steps"]
        first = next(i for i, step in enumerate(steps) if step.get("name", "").startswith("Verify exact main CI"))
        selected = next(i for i, step in enumerate(steps) if step.get("name", "").startswith("Verify selected tag/draft"))
        planning = next(i for i, step in enumerate(steps) if step.get("id") == "plan")
        self.assertLess(first, planning)
        self.assertLess(planning, selected)
        self.assertIn('require-main-ci "$SOURCE_SHA"', steps[selected]["run"])


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.original = os.getcwd()
        os.chdir(self.directory.name)
        self.addCleanup(self.directory.cleanup)
        self.addCleanup(os.chdir, self.original)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "CI fixture")
        Path(".changeset").mkdir()
        Path(".changeset/release.md").write_text('---\n"xgateway": patch\n---\n\nFixture release.\n')
        self.metadata("0.1.0")
        Path("CHANGELOG.md").write_text("# xgateway\n\n## 0.1.0\n\nOld notes.\n")
        Path("xgateway").mkdir()
        Path("xgateway/lib.rs").write_text("pub fn example() {}\n")
        self.base = self.commit("source")

    def git(self, *args):
        return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL).decode().strip()

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def metadata(self, version, dependency="1"):
        Path("package.json").write_text(json.dumps({"name": "xgateway", "private": True, "version": version, "scripts": {"x": "run"}}))
        Path("package-lock.json").write_text(json.dumps({"name": "xgateway", "version": version,
            "packages": {"": {"name": "xgateway", "version": version}, "node_modules/dep": {"version": dependency}}}))
        Path("Cargo.toml").write_text(f'[workspace.package]\nversion = "{version}"\n\n[workspace.dependencies]\nanyhow = "{dependency}"\n')
        Path("Cargo.lock").write_text("\n".join(f'[[package]]\nname = "{name}"\nversion = "{version}"\n' for name in sorted(ci_scope.CRATES))
            + '[[package]]\nname = "dep"\nversion = "1.2.0"\nsource = "registry+x"\n')

    def version(self, dependency="1"):
        self.metadata("0.1.1", dependency)
        Path(".changeset/release.md").unlink()
        old = Path("CHANGELOG.md").read_text()
        Path("CHANGELOG.md").write_text(old.replace("# xgateway\n\n", "# xgateway\n\n## 0.1.1\n\n- Changes.\n\n", 1))

    def push(self, head, read_ci, reuse=None, **overrides):
        return ci_scope.plan({"kind": "push", "payload": {"before": self.base, "forced": False, **overrides}}, head, read_ci, reuse or Mock(side_effect=ValueError("no PR evidence")))

    def test_version_main_requires_exact_full_parent(self):
        self.version()
        head = self.commit("version metadata")
        proof = Mock(return_value="verified")
        self.assertEqual(self.push(head, proof), {"core": False, "web": False, "version_only": True})
        proof.assert_called_once_with(self.base, full=True)
        self.assertEqual(self.push(head, Mock(side_effect=ValueError("missing CI"))), ci_scope.ALL)
        self.assertEqual(self.push(head, Mock(side_effect=OSError("network"))), ci_scope.ALL)
        self.assertEqual(self.push(head, proof, forced=True), ci_scope.ALL)

    def test_version_pr_checks_real_synthetic_merge_tree(self):
        self.git("checkout", "-qb", "changeset-release/main")
        self.version()
        head = self.commit("version")
        self.git("checkout", "-q", "--detach", self.base)
        self.git("merge", "--no-ff", "-qm", "synthetic merge", head)
        merge = self.git("rev-parse", "HEAD")
        payload = {"pull_request": {"base": {"sha": self.base}, "head": {"sha": head, "ref": "changeset-release/main"}}}
        read_ci = Mock(side_effect=AssertionError("PR must not rely on an unrelated run"))
        self.assertTrue(ci_scope.plan({"kind": "pull_request", "payload": payload}, merge, read_ci)["version_only"])
        payload["pull_request"]["base"]["sha"] = "b" * 40
        self.assertEqual(ci_scope.plan({"kind": "pull_request", "payload": payload}, merge), ci_scope.ALL)

    def test_normal_merge_version_push_also_requires_full_first_parent(self):
        self.git("checkout", "-qb", "version")
        self.version()
        version = self.commit("version")
        self.git("checkout", "-q", "--detach", self.base)
        self.git("merge", "--no-ff", "-qm", "merge version PR", version)
        proof = Mock(return_value="verified")
        self.assertTrue(self.push(self.git("rev-parse", "HEAD"), proof)["version_only"])
        proof.assert_called_once_with(self.base, full=True)

    def test_downgrade_or_prerelease_is_full(self):
        for candidate in ("0.0.9", "0.1.1-beta.1"):
            with self.subTest(candidate=candidate):
                self.git("reset", "--hard", self.base)
                self.version()
                self.metadata(candidate)
                path = Path("CHANGELOG.md")
                path.write_text(path.read_text().replace("## 0.1.1", f"## {candidate}"))
                self.assertEqual(self.push(self.commit("nonstandard version transition"), Mock()), ci_scope.ALL)

    def test_empty_changelog_entry_is_full(self):
        self.version()
        path = Path("CHANGELOG.md")
        path.write_text(path.read_text().replace("- Changes.\n", ""))
        self.assertEqual(self.push(self.commit("empty changelog entry"), Mock()), ci_scope.ALL)

    def test_dependency_and_version_mixed_is_full(self):
        self.version(dependency="2")
        self.assertEqual(self.push(self.commit("dependency plus version"), Mock()), ci_scope.ALL)

    def test_type_changes_are_not_equal(self):
        self.assertFalse(ci_scope.same_value({"x": True}, {"x": 1}))
        self.assertFalse(ci_scope.same_value({"x": 1}, {"x": 1.0}))
        self.assertTrue(ci_scope.same_value({"x": [True, 1, 1.0]}, {"x": [True, 1, 1.0]}))

    def test_script_change_is_not_version_metadata(self):
        self.version()
        path = Path("package.json")
        package = json.loads(path.read_text())
        package["scripts"]["x"] = "different"
        path.write_text(json.dumps(package))
        self.assertEqual(self.push(self.commit("release script changed"), Mock()), ci_scope.ALL)

    def test_lockfile_dependency_change_alone_is_not_lite(self):
        self.version()
        path = Path("Cargo.lock")
        path.write_text(path.read_text().replace('version = "1.2.0"', 'version = "1.2.1"'))
        self.assertEqual(self.push(self.commit("cargo dependency changed"), Mock()), ci_scope.ALL)

    def test_file_mode_change_is_not_lite(self):
        self.version()
        Path("package.json").chmod(0o755)
        self.assertEqual(self.push(self.commit("executable metadata"), Mock()), ci_scope.ALL)

    def test_source_and_version_mixed_is_full(self):
        self.version()
        Path("xgateway/lib.rs").write_text("pub fn changed() {}\n")
        self.assertEqual(self.push(self.commit("source plus version"), Mock()), ci_scope.ALL)

    def test_batched_push_is_full(self):
        self.version()
        self.commit("version")
        Path("README.md").write_text("docs")
        self.assertEqual(self.push(self.commit("second commit"), Mock()), ci_scope.ALL)

    def test_symlink_version_file_is_not_lite(self):
        self.version()
        Path("package.json").rename("package-copy.json")
        Path("package.json").symlink_to("package-copy.json")
        self.assertEqual(self.push(self.commit("symlink"), Mock()), ci_scope.ALL)

    def test_changelog_rewrite_and_missing_changeset_are_not_lite(self):
        self.version()
        log = Path("CHANGELOG.md")
        log.write_text(log.read_text().replace("Old notes.", "Modified notes."))
        self.assertEqual(self.push(self.commit("rewritten history"), Mock()), ci_scope.ALL)

    def test_missing_old_commit_falls_back_to_full(self):
        self.version()
        self.assertEqual(self.push(self.commit("metadata"), Mock(), before="b" * 40), ci_scope.ALL)

    def test_real_code_main_remains_full(self):
        Path("xgateway/lib.rs").write_text("pub fn changed() {}\n")
        self.assertEqual(self.push(self.commit("code"), Mock()), ci_scope.ALL)

    def test_main_reuses_only_verified_component(self):
        Path("code.rs").write_text("fn main() {}")
        head = self.commit("functional change")
        reuse = Mock(return_value={"core": True, "web": False})
        self.assertEqual(self.push(head, Mock(), reuse=reuse), {
            "core": False, "web": True, "version_only": False,
            "reused_core": True, "reused_web": False})
        reuse.assert_called_once_with(self.base, head)
        self.assertEqual(self.push(head, Mock(), reuse=Mock(side_effect=OSError("API unavailable"))), ci_scope.ALL)

    def test_pr_component_rules(self):
        self.assertEqual(ci_scope.pr_scope([("M", "web/src/ui.ts")]), {"core": False, "web": True, "version_only": False})
        self.assertEqual(ci_scope.pr_scope([("M", "web/src/api/contract.json")]), ci_scope.ALL)
        self.assertEqual(ci_scope.pr_scope([("M", "package-lock.json")]), ci_scope.ALL)
        self.assertEqual(ci_scope.pr_scope([("M", "unknown-file")]), ci_scope.ALL)

    def test_out_of_sync_metadata_fails_check(self):
        Path("package.json").write_text('{"name":"xgateway","private":true,"version":"0.1.1"}')
        with self.assertRaises(ValueError):
            ci_scope.read_metadata(lambda path: Path(path).read_text())


if __name__ == "__main__":
    unittest.main()
