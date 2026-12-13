#!/usr/bin/env python3
"""Select PR checks from the checked-out merge tree; main remains a full gate."""
import os
from pathlib import PurePosixPath
import subprocess

JOBS = frozenset({"test", "production", "security-audit", "examples"})
DOC_SUFFIXES = {".md", ".mdx", ".markdown", ".rst", ".adoc", ".asciidoc"}
LOCAL_HOOKS = {"scripts/install-hooks.sh", "scripts/install-hooks.ps1", "scripts/pre-commit.hook"}


def jobs_for_paths(paths):
    """Union affected checks; an unclassified input always selects every job."""
    selected = set()
    for path in paths:
        file = PurePosixPath(path)
        if (path.startswith("docs/") or file.suffix.lower() in DOC_SUFFIXES
                or file.name in {"README", "CHANGELOG", "CONTRIBUTING"}
                or path in LOCAL_HOOKS):
            continue
        if path.startswith("examples/"):
            selected.add("examples")
        elif path == "audit.toml":
            selected.add("security-audit")
        elif (path.startswith(("tests/", "web/tests/"))
              or path in {"web/playwright.config.ts", "web/playwright.real.config.ts"}):
            selected.add("test")
        elif path.startswith("web/"):
            selected.update(("test", "production"))
        elif path.startswith(("src/", "migrations/")):
            selected.update(("test", "production", "examples"))
        else:
            # Dependencies, toolchains, CI, release scripts, Docker/Compose,
            # other scripts and unknown files are shared or not proven isolated.
            return JOBS
    return frozenset(selected)


def selected_jobs(event):
    if event != "pull_request":
        return JOBS
    # pull_request checks out the synthetic merge commit; compare its first
    # parent (the actual tested base) with the merged result. No API file cap.
    # Disable rename detection to account for BOTH removed and added paths.
    try:
        parents = subprocess.check_output(
            ["git", "rev-list", "--parents", "-n", "1", "HEAD"], text=True
        ).split()
        if len(parents) != 3:
            return JOBS
        changed = subprocess.check_output(
            ["git", "diff", "--name-only", "-z", "--no-renames", "HEAD^1", "HEAD", "--"]
        )
        paths = [os.fsdecode(p) for p in changed.split(b"\0") if p]
        return jobs_for_paths(paths) if paths else JOBS
    except (OSError, subprocess.CalledProcessError, UnicodeError):
        # Never skip checks if the change set cannot be established.
        return JOBS


def scope_outputs(selected):
    """Stable GitHub Actions output keys for all four checks."""
    return {job.replace("-", "_"): str(job in selected).lower()
            for job in sorted(JOBS)}


def main():
    selected = selected_jobs(os.environ.get("GITHUB_EVENT_NAME", ""))
    print(f"CI scope: selected={', '.join(sorted(selected)) or 'none'}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        for key, value in scope_outputs(selected).items():
            output.write(f"{key}={value}\n")


if __name__ == "__main__":
    main()
