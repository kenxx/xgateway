#!/usr/bin/env python3
"""Conservative CI scope for a single checked-out Git commit."""
import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlencode
from ci_proof import github_request, verified_pr_components, step_passed, VM_STEP

SHA = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?")
CRATES = {"xgateway", "xgateway-common", "xgateway-ebpf"}
METADATA = {"Cargo.toml", "Cargo.lock", "package.json", "package-lock.json", "CHANGELOG.md"}
CHANGESET = re.compile(r"\.changeset/(?!README\.md$)[A-Za-z0-9_-]+\.md")
ALL = {"core": True, "web": True, "version_only": False}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def valid_sha(value):
    return isinstance(value, str) and SHA.fullmatch(value) is not None


def blob(revision, path):
    require(valid_sha(revision), "Invalid Git revision")
    # A symlink, submodule, or executable bit change is not mere version metadata.
    entry = git("ls-tree", "-z", revision, "--", path)
    require(entry.startswith(b"100644 blob "), f"Unexpected file mode: {path}")
    return git("show", f"{revision}:{path}").decode("utf-8")


def changes(base, head):
    require(valid_sha(base) and valid_sha(head), "Invalid change range")
    parts = git("diff", "--name-status", "-z", "--no-renames", base, head, "--").decode().split("\0")
    require(parts[-1] == "" and len(parts[:-1]) % 2 == 0, "Invalid diff")
    return list(zip(parts[0:-1:2], parts[1:-1:2]))


def json_document(text):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate JSON key")
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=unique_pairs)


def read_metadata(read):
    package = json_document(read("package.json"))
    npm_lock = json_document(read("package-lock.json"))
    cargo = tomllib.loads(read("Cargo.toml"))
    cargo_lock = tomllib.loads(read("Cargo.lock"))
    version = package["version"]
    require(isinstance(version, str) and VERSION.fullmatch(version), "Invalid release version")
    require(package.get("name") == "xgateway" and package.get("private") is True, "Unexpected release package")
    require(npm_lock["name"] == package["name"] and npm_lock["packages"][""]["name"] == package["name"],
            "Unexpected npm lockfile root")
    require(npm_lock["version"] == npm_lock["packages"][""]["version"] == version, "npm versions disagree")
    require(cargo["workspace"]["package"]["version"] == version, "Cargo version disagrees")
    for name in CRATES:
        entries = [entry for entry in cargo_lock["package"] if entry["name"] == name and "source" not in entry]
        require(len(entries) == 1 and entries[0]["version"] == version, f"Cargo.lock version disagrees: {name}")
    return version, package, npm_lock, cargo, cargo_lock


def same_value(left, right):
    # Python compares bool and int (also int and float) as equal. These are
    # distinct JSON/TOML values; a type change must not escape full CI.
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(same_value(left[key], right[key]) for key in left)
    if isinstance(left, (list, tuple)):
        return len(left) == len(right) and all(same_value(a, b) for a, b in zip(left, right))
    return left == right


def strict_version_only(base, head, changed):
    """Only the exact generated Changesets metadata shape is eligible."""
    files = dict((path, status) for status, path in changed)
    if not METADATA.issubset(files) or any(files[path] != "M" for path in METADATA):
        return False
    removed = set(files) - METADATA
    if not removed or any(files[path] != "D" or not CHANGESET.fullmatch(path) for path in removed):
        return False
    old, package, npm, cargo, lock = read_metadata(lambda path: blob(base, path))
    new, new_package, new_npm, new_cargo, new_lock = read_metadata(lambda path: blob(head, path))
    # The fast path covers ordinary stable version bumps. Pre-release
    # transitions have ordering rules of their own; validate those fully.
    if "-" in old or "-" in new or tuple(map(int, new.split("."))) <= tuple(map(int, old.split("."))):
        return False
    # Match the generated version bump; dependency and script changes never qualify.
    package["version"] = new
    npm["version"] = npm["packages"][""]["version"] = new
    cargo["workspace"]["package"]["version"] = new
    for entry in lock["package"]:
        if entry["name"] in CRATES and "source" not in entry:
            entry["version"] = new
    if not same_value((package, npm, cargo, lock), (new_package, new_npm, new_cargo, new_lock)):
        return False
    # Preserve existing changelog verbatim, allowing one prepended version entry.
    old_log, new_log = blob(base, "CHANGELOG.md"), blob(head, "CHANGELOG.md")
    header = "# xgateway\n\n"
    if not old_log.startswith(header) or not new_log.startswith(f"{header}## {new}\n\n"):
        return False
    tail = old_log[len(header):]
    if not tail or not new_log.endswith(tail):
        return False
    entry = new_log[len(header):len(new_log) - len(tail)]
    if sum(line.startswith("## ") for line in entry.splitlines()) != 1 or not re.search(r"(?m)^- \S", entry):
        return False
    # Only existing ordinary changeset Markdown may be consumed.
    for path in removed:
        if not blob(base, path).startswith("---\n"):
            return False
    return True


def successful_main_ci(source, *, full, request=github_request, reuse=verified_pr_components):
    """Check exact main push CI, never a matching branch name or PR head alone."""
    require(valid_sha(source), "Invalid source SHA")
    params = urlencode({"head_sha": source, "event": "push", "branch": "main", "per_page": 100})
    result = request(f"actions/runs?{params}")
    runs = result["workflow_runs"]
    require(result["total_count"] == len(runs), "Unexpected CI run pagination")
    matching = [run for run in runs if run["head_sha"] == source and run["head_branch"] == "main"
                and run["event"] == "push" and run["path"] == ".github/workflows/ci.yml"]
    require(bool(matching), "No exact main push CI")
    # Prefer the newest run and its latest attempt; never fall back to an earlier green run after failure.
    run = max(matching, key=lambda item: (item["created_at"], item["id"]))
    require(run["status"] == "completed" and run["conclusion"] == "success", "Exact main push CI not successful")
    job_result = request(f"actions/runs/{run['id']}/jobs?filter=latest&per_page=100")
    jobs = job_result["jobs"]
    require(job_result["total_count"] == len(jobs), "Unexpected CI job pagination")

    def job(name):
        hits = [item for item in jobs if item["name"] == name]
        require(len(hits) == 1, f"Missing or ambiguous CI job: {name}")
        return hits[0]

    def passed(name):
        return job(name)["conclusion"] == "success"

    # Legacy CI is accepted only for actual complete core+web coverage.
    gated = any(item["name"] == "CI gate" for item in jobs)
    outcomes = {name: job(name)["conclusion"] for name in ("core", "web")}
    require(all(value in ("success", "skipped") for value in outcomes.values()), "Unexpected main CI job result")
    skipped = {name for name, outcome in outcomes.items() if outcome == "skipped"}
    if gated:
        require(passed("CI gate") and passed("changes"), "CI gate failed")
    if not skipped:
        require(step_passed(job("core"), VM_STEP), "Main did not pass the Linux 6.12 VM suite")
        return run["html_url"]
    require(gated, "Legacy main CI is missing full coverage")
    if "core" not in skipped:
        require(step_passed(job("core"), VM_STEP), "Main did not pass the Linux VM")
    inherited = step_passed(job("changes"), "Record verified PR component reuse")
    if not full:
        # A completed aggregate main gate validates either the actual jobs,
        # explicit PR reuse or a strict version change with proven parent.
        require(inherited or skipped == {"core", "web"}, "Unexpected skipped component")
        return run["html_url"]
    require(inherited, "Parent did not record exact-tree PR reuse")
    # Revalidate the parent PR proof, not merely a green/skipped job name:
    # the parent may not itself be a version-only chain.
    parent = git("show", "-s", "--format=%P", source).decode().split()[0]
    proof = reuse(parent, source, request=request)
    require(all(proof[name] for name in skipped), "Parent PR did not validate every skipped component")
    if "core" not in skipped:
        require(step_passed(job("core"), VM_STEP), "Parent did not pass Linux VM")
    return run["html_url"]


def pr_scope(changed):
    """Keep existing component separation for code PRs, default unknown files to all."""
    core = web = False
    for status, path in changed:
        if path in METADATA or path in {".changeset/config.json", "scripts/ci_scope.py"} or path.startswith(".github/"):
            return dict(ALL)
        if path.startswith("web/"):
            web = True
            if path == "web/src/api/contract.json":
                core = True
        elif (path.startswith(("xgateway/", "xgateway-common/", "xgateway-ebpf/", "vendor/", "scripts/", "deploy/"))
              or path in {"docs/openapi.json", "config.example.yaml"}):
            core = True
        elif CHANGESET.fullmatch(path) and status == "A":
            continue
        elif path.startswith("docs/") or path in {"README.md", "LICENSE"}:
            continue
        else:
            return dict(ALL)
    return {"core": core, "web": web, "version_only": False}


def plan(event, head, read_ci=successful_main_ci, reuse=verified_pr_components):
    try:
        require(valid_sha(head), "Invalid checked-out SHA")
        kind = event["kind"]
        if kind == "pull_request":
            pull = event["payload"]["pull_request"]
            base = pull["base"]["sha"]
            # GitHub checks the synthetic merge commit; verify both parents.
            parents = git("show", "-s", "--format=%P", head).decode().split()
            require(parents == [base, pull["head"]["sha"]], "PR merge commit differs from event")
        elif kind == "push":
            base = event["payload"]["before"]
            # A batched or rewritten push always receives complete main validation.
            parents = git("show", "-s", "--format=%P", head).decode().split()
            # A normal merge commit may have a second parent; its first
            # parent must still be the exact pre-push base. A batched push
            # spanning multiple main commits or a force push is never lite.
            require(not event["payload"]["forced"] and len(parents) in (1, 2)
                    and parents[0] == base, "Not one direct main commit")
        else:
            raise ValueError("Unsupported event")
        changed = changes(base, head)
        if strict_version_only(base, head, changed):
            if kind == "push":
                proof = read_ci(base, full=True)
                print(f"Full validation inherited from exact parent: {proof}")
            return {"core": False, "web": False, "version_only": True}
        if kind == "pull_request" and event["payload"]["pull_request"]["head"]["ref"] != "changeset-release/main":
            return pr_scope(changed)
        if kind == "push":
            proof = reuse(base, head)
            return {"core": not proof["core"], "web": not proof["web"], "version_only": False,
                    "reused_core": proof["core"], "reused_web": proof["web"]}
    except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.SubprocessError) as error:
        print(f"Uncertain scope; running full CI ({type(error).__name__})")
    return dict(ALL)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("check", "plan", "require-main-ci"))
    parser.add_argument("source", nargs="?")
    args = parser.parse_args()
    if args.command == "check":
        head = git("rev-parse", "HEAD").decode().strip()
        version, *_ = read_metadata(lambda path: blob(head, path))
        print(f"Release metadata synchronized: {version}")
    elif args.command == "require-main-ci":
        print(f"Verified exact main CI: {successful_main_ci(args.source, full=False)}")
    else:
        head = git("rev-parse", "HEAD").decode().strip()
        payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
        scope = plan({"kind": os.environ["GITHUB_EVENT_NAME"], "payload": payload}, head)
        print(f"CI scope: {scope}")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            for key, value in scope.items():
                output.write(f"{key}={str(value).lower()}\n")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        print(f"CI verification failed: {error}", file=sys.stderr)
        sys.exit(1)
