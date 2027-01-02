import hashlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch, Mock
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ci_proof
import ci_scope
from test_ci_scope import SOURCE, GATE, CHANGES, CORE, WEB, api_fixture

# A fixture for the observed #51 squash relationship; no historical artifact
# existed then. The exact commit/tree data came from GitHub's Git objects.
REPO = "kenxx/xgateway"
BASE = "7ace71e530b1d464376721ca54b7270b5225dc8f"
HEAD = "8cb779cad86555b5db5bc04326b3739821796fb7"
MERGE = "000a904a405cae830fe17e94913de9b6d1a5acdb"
SQUASH = "e8c25ef8ebae0afc2702279e9322636d6a0d034d"
TREE = "4589d36bcc08678cf66ab1ec73806b1a7065d82f"


def archive(proof, filename="ci-tree.json"):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zipped:
        zipped.writestr(filename, json.dumps(proof))
    return buffer.getvalue()


class ExactTreeTests(unittest.TestCase):
    def setUp(self):
        self.pr = {"number": 51, "merge_commit_sha": SQUASH, "merged_at": "2026-12-29T07:51:41Z",
                   "state": "closed", "draft": False,
                   "base": {"repo": {"full_name": REPO}, "sha": BASE, "ref": "main"},
                   "head": {"repo": {"full_name": REPO}, "sha": HEAD}}
        self.run = {"id": 52455988873, "head_sha": HEAD, "event": "pull_request",
                    "head_repository": {"full_name": REPO}, "repository": {"full_name": REPO},
                    "path": ".github/workflows/ci.yml", "status": "completed", "conclusion": "success",
                    "created_at": "2026-12-29T07:00:00Z", "updated_at": "2026-12-29T07:49:00Z",
                    "run_attempt": 1, "html_url": "https://github.com/kenxx/xgateway/actions/runs/52455988873"}
        self.jobs = [dict(GATE, steps=[{"name": "Upload tested PR tree proof", "conclusion": "success"}]),
                     CHANGES.copy(), CORE.copy(), dict(WEB, steps=[
                         {"name": "Typecheck and build management UI", "conclusion": "success"}])]
        self.proof = {"schema": 1, "repo": REPO, "run_id": self.run["id"], "attempt": 1, "pr": 51,
                      "base": BASE, "head": HEAD, "merge": MERGE, "tree": TREE, "core": True, "web": True}
        self.git_object = {"sha": MERGE, "tree": {"sha": TREE}, "parents": [{"sha": BASE}, {"sha": HEAD}]}
        self.changed = b"xgateway/src/lib.rs\0"
        self.tree = TREE
        self.expired = False
        self.bad_digest = False
        self.filename = "ci-tree.json"
        self.missing = False

    def git(self, *args):
        if args[0] == "show":
            return BASE.encode() + b"\n"
        if args[0] == "diff":
            return self.changed
        if args[0] == "rev-parse":
            return self.tree.encode() + b"\n"
        raise AssertionError(args)

    def download(self, artifact_id):
        self.assertEqual(artifact_id, 76)
        return archive(self.proof, self.filename)

    def request(self, path):
        if path.startswith("commits/"):
            return [self.pr]
        if path.startswith("actions/runs?"):
            return {"total_count": 1, "workflow_runs": [self.run]}
        if "/jobs?" in path:
            return {"total_count": len(self.jobs), "jobs": self.jobs}
        if "/artifacts?" in path:
            payload = self.download(76)
            if self.missing:
                return {"total_count": 0, "artifacts": []}
            return {"total_count": 1, "artifacts": [{
                "name": f"ci-tree-proof-{self.run['id']}-{self.run['run_attempt']}", "id": 76,
                "size_in_bytes": len(payload), "expired": self.expired,
                "digest": "sha256:" + ("a" * 64 if self.bad_digest else hashlib.sha256(payload).hexdigest())}]}
        if path == f"git/commits/{MERGE}":
            return self.git_object
        raise AssertionError(path)

    def verified(self):
        with patch.object(ci_proof, "git", self.git):
            return ci_proof.verified_pr_components(BASE, SQUASH, request=self.request,
                                                   download=self.download, repository=REPO)

    def test_both_components(self):
        self.assertEqual(self.verified(), {"core": True, "web": True})

    def test_only_core(self):
        self.jobs[-1] = dict(WEB, conclusion="skipped")
        self.proof["web"] = False
        self.assertEqual(self.verified(), {"core": True, "web": False})

    def test_only_web(self):
        self.jobs[2] = dict(CORE, conclusion="skipped")
        self.proof["core"] = False
        self.assertEqual(self.verified(), {"core": False, "web": True})

    def test_changed_tree(self):
        self.tree = "9" * 40
        with self.assertRaises(ValueError):
            self.verified()

    def test_fork(self):
        self.pr["head"]["repo"]["full_name"] = "fork/xgateway"
        with self.assertRaises(ValueError):
            self.verified()

    def test_draft(self):
        self.pr["draft"] = True
        with self.assertRaises(ValueError):
            self.verified()

    def test_workflow_change(self):
        self.changed = b".github/workflows/ci.yml\0"
        with self.assertRaises(ValueError):
            self.verified()

    def test_missing_proof(self):
        self.missing = True
        with self.assertRaises(ValueError):
            self.verified()

    def test_expired_proof(self):
        self.expired = True
        with self.assertRaises(ValueError):
            self.verified()

    def test_forged_archive_digest(self):
        self.bad_digest = True
        with self.assertRaises(ValueError):
            self.verified()

    def test_zip_path_rejected(self):
        self.filename = "../ci-tree.json"
        with self.assertRaises(ValueError):
            self.verified()

    def test_previous_attempt_rejected(self):
        self.run["run_attempt"] = 2
        with self.assertRaises(ValueError):
            self.verified()

    def test_wrong_merge_parents(self):
        self.git_object["parents"].reverse()
        with self.assertRaises(ValueError):
            self.verified()

    def test_kernel_vm_not_executed(self):
        self.jobs[2] = dict(CORE, steps=[])
        with self.assertRaises(ValueError):
            self.verified()

    def test_failed_required_job(self):
        self.jobs[2] = dict(CORE, conclusion="failure")
        with self.assertRaises(ValueError):
            self.verified()

    def test_ci_after_merge_rejected(self):
        self.run["updated_at"] = "2027-01-01T00:00:00Z"
        with self.assertRaises(ValueError):
            self.verified()

    def test_required_parent_components_reverified(self):
        marker = dict(CHANGES, steps=[{"name": "Record verified PR component reuse", "conclusion": "success"}])
        jobs = [GATE, marker, dict(CORE, conclusion="skipped"), WEB]
        reuse = Mock(return_value={"core": True, "web": False})
        with patch.object(ci_scope, "git", return_value=BASE.encode()):
            self.assertTrue(ci_scope.successful_main_ci(SOURCE, full=True, request=api_fixture(jobs), reuse=reuse))
            reuse.assert_called_once()
            reuse.return_value = {"core": False, "web": True}
            with self.assertRaises(ValueError):
                ci_scope.successful_main_ci(SOURCE, full=True, request=api_fixture(jobs), reuse=reuse)


if __name__ == "__main__":
    unittest.main()
