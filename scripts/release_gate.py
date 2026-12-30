#!/usr/bin/env python3
"""Validate Keylo releases against exact main CI and Fly deployment acceptance."""
import argparse
import json
import os
import re
import subprocess
import tomllib
from pathlib import Path

REQUIRED_JOBS = {"Run Tests", "Production Compose", "Security Audit", "Integration Examples"}
DEPLOY_JOB = "Deploy And Verify Keylo On Fly"
RELEASE_NOTE_HEADINGS = (
    "### 🚀 新功能 / Features",
    "### 🔒 安全 / Security",
    "### 🧰 维护、文档与测试 / Maintenance, Docs & Tests",
)
TAG_RE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?")


def version_tuple(tag):
    match = TAG_RE.fullmatch(tag)
    if not match:
        raise ValueError("Invalid release tag")
    prerelease = match.group(4)
    if prerelease and any(x.isdigit() and len(x) > 1 and x.startswith("0") for x in prerelease.split(".")):
        raise ValueError("Invalid numeric prerelease identifier")
    return tuple(map(int, match.groups()[:3])), bool(prerelease)


def _non_empty_section(changelog, heading, section_label):
    pattern = re.compile(
        r"(?ms)^" + re.escape(heading) + r"\s*$\n(?P<body>.*?)(?=^### |\Z)"
    )
    matches = list(pattern.finditer(changelog))
    if len(matches) != 1 or not matches[0].group("body").strip():
        raise ValueError(f"CHANGELOG {section_label} section is missing or empty")


def validate_changelog_structure(changelog, version):
    """Require the planned release notes to keep the shared bilingual layout."""
    unreleased = re.compile(r"(?ms)^## \[Unreleased\]\s*$\n(?P<body>.*?)(?=^## |\Z)")
    unreleased_matches = list(unreleased.finditer(changelog))
    if len(unreleased_matches) != 1 or not unreleased_matches[0].group("body").strip():
        raise ValueError("CHANGELOG Unreleased section is missing or empty")

    version_heading = re.compile(
        r"(?m)^## \[" + re.escape(version) + r"\] - \d{4}-\d{2}-\d{2}$"
    )
    if len(version_heading.findall(changelog)) != 1:
        raise ValueError("CHANGELOG lacks a unique version heading")

    version_section = re.compile(
        r"(?ms)^## \[" + re.escape(version) + r"\] - \d{4}-\d{2}-\d{2}\s*$\n"
        r"(?P<body>.*?)(?=^## |\Z)"
    )
    matches = list(version_section.finditer(changelog))
    if len(matches) != 1 or not matches[0].group("body").strip():
        raise ValueError("CHANGELOG version section is missing or empty")
    body = matches[0].group("body")
    for heading in RELEASE_NOTE_HEADINGS:
        _non_empty_section(body, heading, heading.split(" / ", 1)[-1])


def validate_version(tag, manifest, lock, changelog):
    version_tuple(tag)
    version = tag[1:]
    packages = [p for p in lock["package"] if p["name"] == "keylo"]
    if manifest["package"]["name"] != "keylo" or manifest["package"]["version"] != version:
        raise ValueError("Cargo.toml does not match release tag")
    if len(packages) != 1 or packages[0]["version"] != version:
        raise ValueError("Cargo.lock does not match release tag")
    validate_changelog_structure(changelog, version)


def validate_release_documentation(version, readme, deployment):
    """Require user-facing release documents to name and link the release policy."""
    expected_version = "v" + version
    if expected_version not in readme:
        raise ValueError("README does not mention the release version")
    if expected_version not in deployment:
        raise ValueError("DEPLOYMENT does not mention the release version")
    if "docs/operations/RELEASE_POLICY.md" not in readme:
        raise ValueError("README does not link the release policy")
    if "RELEASE_POLICY.md" not in deployment:
        raise ValueError("DEPLOYMENT does not link the release policy")


def validate_stage_status(version, status_document):
    """Require the linear plan to name the planned version and active boundary."""
    if version not in status_document:
        raise ValueError("stage status does not mention the release version")
    current_stage = "K" + str(10)
    current_marker = "当前线性位置是 **" + current_stage + "**"
    if current_marker not in status_document:
        raise ValueError("stage status does not identify the active linear position")
    next_stage = "K" + str(11)
    inactive_marker = "不启动 " + next_stage
    if inactive_marker not in status_document:
        raise ValueError("stage status does not keep the next stage inactive")


def select_run(runs, sha):
    matches = [r for r in runs if r["head_sha"] == sha and r["head_branch"] == "main" and r["event"] == "push"]
    if not matches:
        raise ValueError("No exact main push CI run")
    run = max(matches, key=lambda r: r["id"])
    if run["status"] != "completed" or run["conclusion"] != "success":
        raise ValueError("Latest exact main push CI is not successful")
    return run


def validate_jobs(jobs):
    if len(jobs) != len(REQUIRED_JOBS) or {j["name"] for j in jobs} != REQUIRED_JOBS:
        raise ValueError("Missing, unexpected or duplicate CI jobs")
    if any(j["status"] != "completed" or j["conclusion"] != "success" for j in jobs):
        raise ValueError("Required CI job not successful")


def select_deployment(runs, sha):
    """Select the latest dispatch for this main commit, including its latest attempt."""
    matches = [r for r in runs if r["head_sha"] == sha and r["head_branch"] == "main"
               and r["event"] == "workflow_dispatch"]
    if not matches:
        raise ValueError("No exact main Fly deployment run")
    run = max(matches, key=lambda r: r["id"])
    if run["status"] != "completed" or run["conclusion"] != "success":
        raise ValueError("Latest exact main Fly deployment is not successful")
    if not isinstance(run.get("run_attempt"), int) or run["run_attempt"] < 1:
        raise ValueError("Fly deployment has no valid run attempt")
    return run


def validate_deployment_jobs(jobs):
    if len(jobs) != 1 or jobs[0]["name"] != DEPLOY_JOB:
        raise ValueError("Missing or unexpected Fly deployment job")
    if jobs[0]["status"] != "completed" or jobs[0]["conclusion"] != "success":
        raise ValueError("Fly deployment acceptance job not successful")


def validate_releases(releases, tag):
    version, prerelease = version_tuple(tag)
    for release in releases:
        if release["tag_name"] == tag:
            raise ValueError("GitHub Release already exists for this tag")
        if release["draft"] or release["prerelease"]:
            continue
        try:
            previous, previous_prerelease = version_tuple(release["tag_name"])
        except ValueError:
            continue
        if not previous_prerelease and version <= previous:
            raise ValueError("Release would not advance the stable version line")


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def api(path, *args):
    return json.loads(command("gh", "api", path, *args))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--pre-tag", action="store_true")
    modes.add_argument("--pre-deploy", action="store_true")
    args = parser.parse_args()
    tag = args.tag
    version, prerelease = version_tuple(tag)
    repo = os.environ.get("GITHUB_REPOSITORY", "bruceblink/Keylo")
    sha = command("git", "rev-parse", "HEAD")
    if args.pre_tag or args.pre_deploy:
        if command("git", "rev-parse", "origin/main") != sha:
            raise ValueError("Preflight HEAD is not origin/main")
        if command("git", "status", "--porcelain"):
            raise ValueError("Preflight worktree is not clean")
        if args.pre_deploy and (os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
                                or os.environ.get("GITHUB_REF") != "refs/heads/main"):
            raise ValueError("Fly deployment must be dispatched on main")
    if args.pre_tag:
        if command("git", "ls-remote", "--tags", "origin", "refs/tags/" + tag):
            raise ValueError("Remote tag already exists")
        if command("git", "tag", "--list", tag):
            raise ValueError("Local tag already exists")
    elif not args.pre_deploy:
        ref = "refs/tags/" + tag
        if command("git", "cat-file", "-t", ref) != "tag":
            raise ValueError("Release requires an annotated tag")
        if command("git", "rev-parse", ref + "^{commit}") != sha:
            raise ValueError("Tag does not point to checked-out commit")
        subprocess.run(["git", "merge-base", "--is-ancestor", sha, "origin/main"], check=True)
        if os.environ.get("GITHUB_REF") != ref:
            raise ValueError("Workflow must execute on the selected tag ref")
    validate_version(tag, tomllib.loads(Path("Cargo.toml").read_text()),
                     tomllib.loads(Path("Cargo.lock").read_text()),
                     Path("CHANGELOG.md").read_text())
    validate_release_documentation(
        tag[1:],
        Path("README.md").read_text(encoding="utf-8"),
        Path("docs/operations/DEPLOYMENT.md").read_text(encoding="utf-8"),
    )
    validate_stage_status(
        tag[1:],
        Path("docs/plans/01-keylo-development-plan.md").read_text(encoding="utf-8"),
    )
    prefix = "repos/" + repo
    runs = api(prefix + "/actions/workflows/ci.yml/runs", "--method", "GET",
               "-f", "head_sha=" + sha, "-f", "branch=main", "-f", "event=push",
               "-F", "per_page=100")["workflow_runs"]
    run = select_run(runs, sha)
    jobs = api(prefix + f"/actions/runs/{run['id']}/jobs?filter=latest&per_page=100")
    if jobs["total_count"] != len(REQUIRED_JOBS):
        raise ValueError("Unexpected total CI job count")
    validate_jobs(jobs["jobs"])
    result = {"tag": tag, "version": tag[1:], "sha": sha, "ci_run": str(run["id"]),
              "prerelease": str(prerelease).lower(),
              "major_minor": ".".join(map(str, version[:2]))}
    if not args.pre_deploy:
        deployments = api(prefix + "/actions/workflows/fly-deploy.yml/runs", "--method", "GET",
                          "-f", "head_sha=" + sha, "-f", "branch=main",
                          "-f", "event=workflow_dispatch", "-F", "per_page=100")["workflow_runs"]
        deployment = select_deployment(deployments, sha)
        attempt = deployment["run_attempt"]
        jobs = api(prefix + f"/actions/runs/{deployment['id']}/attempts/{attempt}/jobs?per_page=100")
        if jobs["total_count"] != 1:
            raise ValueError("Unexpected total Fly deployment job count")
        validate_deployment_jobs(jobs["jobs"])
        result.update(deploy_run=str(deployment["id"]), deploy_attempt=str(attempt))
        pages = api(prefix + "/releases?per_page=100", "--paginate", "--slurp")
        validate_releases([r for page in pages for r in page], tag)
    print(json.dumps(result, indent=2))
    if not args.pre_tag and not args.pre_deploy and os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            for key, value in result.items():
                output.write(f"{key}={value}\n")


if __name__ == "__main__":
    main()
