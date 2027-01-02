"""Read-only GitHub proof for reusing completed PR checks on an identical main tree."""
import hashlib
import io
import json
import os
import re
import zipfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, HTTPRedirectHandler, build_opener, urlopen
import subprocess

LIMIT = 64 * 1024
SCHEMA = {"schema", "repo", "run_id", "attempt", "pr", "base", "head", "merge", "tree", "core", "web"}
VM_STEP = "Linux 6.12 kernel and daemon tests in isolated VM"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def valid_sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def json_document(text):
    def unique(pairs):
        values = {}
        for key, value in pairs:
            require(key not in values, "Duplicate JSON key")
            values[key] = value
        return values
    return json.loads(text, object_pairs_hook=unique)


def api_request(resource):
    repo = os.environ["GITHUB_REPOSITORY"]
    require(re.fullmatch(r"[\w.-]+/[\w.-]+", repo), "Invalid GitHub repository")
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    return Request(f"{api}/repos/{repo}/{resource}", headers={
        "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })


def github_request(resource):
    with urlopen(api_request(resource), timeout=15) as response:
        return json.load(response)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def download_artifact(artifact_id):
    """GitHub issues a signed HTTPS download URL. Never forward the token to it."""
    require(type(artifact_id) is int and artifact_id > 0, "Invalid artifact ID")
    request = api_request(f"actions/artifacts/{artifact_id}/zip")
    try:
        with build_opener(NoRedirect()).open(request, timeout=15) as response:
            return response.read(LIMIT + 1)
    except HTTPError as error:
        if error.code not in (301, 302, 303, 307, 308):
            raise
        location = error.headers.get("Location", "")
        error.close()
    target = urlsplit(location)
    require(target.scheme == "https" and target.hostname and not target.username and not target.password,
            "Invalid artifact download redirect")
    with urlopen(Request(location), timeout=15) as response:
        return response.read(LIMIT + 1)


def parse_proof(archive, metadata):
    require(len(archive) <= LIMIT, "Oversized CI proof archive")
    digest = metadata.get("digest")
    if digest is not None:
        require(digest == "sha256:" + hashlib.sha256(archive).hexdigest(), "CI proof archive digest mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
            entries = zipped.infolist()
            require(len(entries) == 1 and entries[0].filename == "ci-tree.json", "Unexpected CI proof ZIP contents")
            require(entries[0].file_size <= 4096, "Oversized CI proof file")
            proof = json_document(zipped.read(entries[0]).decode("utf-8"))
    except (zipfile.BadZipFile, RuntimeError, UnicodeError) as error:
        raise ValueError("Invalid CI proof archive") from error
    require(isinstance(proof, dict) and set(proof) == SCHEMA and type(proof["schema"]) is int
            and proof["schema"] == 1, "Invalid CI proof schema")
    for key in ("run_id", "attempt", "pr"):
        require(type(proof[key]) is int and proof[key] > 0, "Invalid CI proof identity")
    for key in ("base", "head", "merge", "tree"):
        require(valid_sha(proof[key]), "Invalid CI proof SHA")
    require(isinstance(proof["repo"], str) and type(proof["core"]) is bool and type(proof["web"]) is bool,
            "Invalid CI proof values")
    return proof


def completed_jobs(run, request):
    result = request(f"actions/runs/{run['id']}/jobs?filter=latest&per_page=100")
    jobs = result["jobs"]
    require(result["total_count"] == len(jobs), "Unexpected CI job pagination")
    names = {job["name"]: job for job in jobs}
    require(len(names) == len(jobs), "Ambiguous job names")
    return names


def step_passed(job, name):
    return any(step.get("name") == name and step.get("conclusion") == "success" for step in job.get("steps", []))


def verified_pr_components(base, source, *, request=github_request, download=download_artifact, repository=None):
    """Require a merge-linked, same-repo PR and prove its *actual* tested tree."""
    repository = repository or os.environ["GITHUB_REPOSITORY"]
    require(valid_sha(base) and valid_sha(source), "Invalid merge source")
    parents = git("show", "-s", "--format=%P", source).decode().split()
    require(len(parents) in (1, 2) and parents[0] == base, "Not one direct main merge")
    changed = git("diff", "--name-only", "-z", base, source, "--").decode().split("\0")
    require(not any(path.startswith((".github/", "scripts/ci_", "rust-toolchain", ".cargo/"))
                    or path == "scripts/kernel-vm.py" for path in changed),
            "Workflow or CI helper changed")
    tree = git("rev-parse", f"{source}^{{tree}}").decode().strip()
    prs = request(f"commits/{source}/pulls?per_page=100")
    matches = [pr for pr in prs if pr.get("merge_commit_sha") == source and pr.get("merged_at")
               and pr.get("state") == "closed" and pr.get("draft") is False
               and pr["base"]["repo"]["full_name"] == repository and pr["base"]["ref"] == "main"
               and pr["base"]["sha"] == base and (pr["head"].get("repo") or {}).get("full_name") == repository]
    require(len(matches) == 1, "Missing or ambiguous merged same-repository PR")
    pr = matches[0]
    head = pr["head"]["sha"]
    require(valid_sha(head), "Invalid PR head")
    params = urlencode({"head_sha": head, "event": "pull_request", "per_page": 100})
    listing = request(f"actions/runs?{params}")
    require(listing["total_count"] == len(listing["workflow_runs"]), "Unexpected PR CI pagination")
    runs = [run for run in listing["workflow_runs"] if run["head_sha"] == head
            and run["event"] == "pull_request" and run["path"] == ".github/workflows/ci.yml"
            and run["head_repository"]["full_name"] == repository and run["repository"]["full_name"] == repository]
    require(bool(runs), "Missing exact PR CI")
    run = max(runs, key=lambda item: (item["created_at"], item["id"]))
    require(run["status"] == "completed" and run["conclusion"] == "success"
            and run["updated_at"] <= pr["merged_at"], "PR CI not successful before merge")
    jobs = completed_jobs(run, request)
    require(jobs["CI gate"]["conclusion"] == "success" and jobs["changes"]["conclusion"] == "success"
            and step_passed(jobs["CI gate"], "Upload tested PR tree proof"), "PR CI gate/proof missing")
    core = jobs["core"]["conclusion"] == "success" and step_passed(jobs["core"], VM_STEP)
    web = jobs["web"]["conclusion"] == "success" and step_passed(jobs["web"], "Typecheck and build management UI")
    require(core or web, "No completed PR component")
    name = f"ci-tree-proof-{run['id']}-{run['run_attempt']}"
    listing = request(f"actions/runs/{run['id']}/artifacts?{urlencode({'name': name, 'per_page': 100})}")
    require(listing["total_count"] == len(listing["artifacts"]) == 1, "Missing or ambiguous PR proof")
    artifact = listing["artifacts"][0]
    require(artifact["name"] == name and artifact["expired"] is False
            and 0 < artifact["size_in_bytes"] <= LIMIT, "Invalid or expired PR proof")
    proof = parse_proof(download(artifact["id"]), artifact)
    require(proof == {"schema": 1, "repo": repository, "run_id": run["id"], "attempt": run["run_attempt"],
                      "pr": pr["number"], "base": base, "head": head, "merge": proof["merge"],
                      "tree": tree, "core": core, "web": web}, "PR proof does not match main tree, run or jobs")
    require(proof["merge"] != head, "PR head is not the synthetic merge commit")
    commit = request(f"git/commits/{proof['merge']}")
    require(commit["sha"] == proof["merge"] and commit["tree"]["sha"] == tree
            and [p["sha"] for p in commit["parents"]] == [base, head], "Synthetic merge commit not verified")
    print(f"Verified exact-tree PR #{pr['number']} CI: {run['html_url']} (core={core}, web={web})")
    return {"core": core, "web": web}


def write_proof():
    """Executed only by the isolated successful gate of a same-repo ready PR."""
    repo = os.environ["GITHUB_REPOSITORY"]
    event = json_document(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    pr = event["pull_request"]
    require(os.environ["GITHUB_EVENT_NAME"] == "pull_request" and pr["draft"] is False
            and pr["head"]["repo"]["full_name"] == repo and pr["base"]["repo"]["full_name"] == repo
            and pr["base"]["ref"] == "main", "Untrusted PR event")
    merge = git("rev-parse", "HEAD").decode().strip()
    require(merge == os.environ["GITHUB_SHA"], "Proof checkout differs from tested SHA")
    require(git("show", "-s", "--format=%P", merge).decode().split() == [pr["base"]["sha"], pr["head"]["sha"]],
            "Proof checkout is not the event synthetic merge")
    proof = {"schema": 1, "repo": repo, "run_id": int(os.environ["GITHUB_RUN_ID"]),
             "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]), "pr": pr["number"],
             "base": pr["base"]["sha"], "head": pr["head"]["sha"], "merge": merge,
             "tree": git("rev-parse", "HEAD^{tree}").decode().strip(),
             "core": os.environ["CORE_RESULT"] == "success", "web": os.environ["WEB_RESULT"] == "success"}
    require(proof["core"] or proof["web"], "No completed component")
    Path(os.environ["RUNNER_TEMP"], "ci-tree.json").write_text(json.dumps(proof))
    print(f"Recorded tested merge tree: {proof['tree']}")


if __name__ == "__main__":
    write_proof()
