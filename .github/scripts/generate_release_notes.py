#!/usr/bin/env python3
"""Generate a readable bilingual GitHub release body from git history."""

from __future__ import annotations

import argparse
import datetime as dt
import re
import subprocess
from collections import OrderedDict
from pathlib import Path
from typing import Iterable


COMMIT_RE = re.compile(
    r"^(?P<type>[A-Za-z][A-Za-z0-9_-]*)(?:\([^)]*\))?(?P<breaking>!)?:\s*(?P<subject>.+)$"
)
TAG_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]*$")

CATEGORY_ORDER = (
    "feat",
    "fix",
    "security",
    "perf",
    "maintenance",
    "other",
)
CATEGORY_LABELS = {
    "feat": "🚀 新功能 / Features",
    "fix": "🐛 问题修复 / Bug Fixes",
    "security": "🔒 安全 / Security",
    "perf": "⚡ 性能优化 / Performance",
    "maintenance": "🧰 维护、文档与测试 / Maintenance, Docs & Tests",
    "other": "📝 其他变更 / Other Changes",
}
TYPE_TO_CATEGORY = {
    "feat": "feat",
    "feature": "feat",
    "fix": "fix",
    "bugfix": "fix",
    "security": "security",
    "sec": "security",
    "perf": "perf",
    "opt": "perf",
    "docs": "maintenance",
    "doc": "maintenance",
    "refactor": "maintenance",
    "test": "maintenance",
    "tests": "maintenance",
    "ci": "maintenance",
    "build": "maintenance",
    "chore": "maintenance",
    "style": "maintenance",
    "release": "maintenance",
    "revert": "maintenance",
}


def git(*args: str) -> str:
    """Run a git command and return UTF-8 output for the checked-out release tag."""
    result = subprocess.run(
        ["git", *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return result.stdout


def github_repository(explicit: str | None) -> str:
    """Normalize the origin remote into an HTTPS GitHub repository URL."""
    try:
        remote = explicit or git("config", "--get", "remote.origin.url").strip()
    except subprocess.CalledProcessError:
        return ""
    if remote.startswith("git@github.com:"):
        remote = "https://github.com/" + remote.removeprefix("git@github.com:")
    elif remote.startswith("ssh://git@github.com/"):
        remote = "https://github.com/" + remote.removeprefix("ssh://git@github.com/")
    remote = remote.removesuffix(".git").rstrip("/")
    return remote if "github.com/" in remote else ""


def previous_tag(tag: str) -> str | None:
    """Find the newest version tag before the current tag on its reachable history."""
    tags = git(
        "tag",
        "--merged",
        tag,
        "--list",
        "*",
        "--sort=-version:refname",
    ).splitlines()
    candidates = [candidate.strip() for candidate in tags if candidate.strip() != tag]
    if tag.startswith("v"):
        candidates = [candidate for candidate in candidates if candidate.startswith("v")]
    elif tag[0].isdigit():
        candidates = [candidate for candidate in candidates if candidate[0].isdigit()]
    return next((candidate for candidate in candidates if TAG_RE.fullmatch(candidate)), None)


def release_date(tag: str) -> str:
    """Use the annotated tag's UTC date, or the commit date for a lightweight tag."""
    timestamp = git("for-each-ref", "--format=%(taggerdate:unix)", f"refs/tags/{tag}").strip()
    if not timestamp:
        timestamp = git("show", "-s", "--format=%ct", f"{tag}^{{commit}}").strip()
    return dt.datetime.fromtimestamp(int(timestamp), dt.timezone.utc).date().isoformat()


def remove_release_metadata(body: str, version: str) -> str:
    """Remove standalone release metadata before adding the actual tag information."""
    title = re.compile(rf"^(?:\*\*)?Keylo\s+v?{re.escape(version)}(?:\*\*)?\s*$", re.IGNORECASE)
    metadata = re.compile(
        r"^(?:[-*]\s+)?(?:\*\*)?(?:对比范围|比较范围|发布日期|Full Changelog)"
        r"(?:\*\*)?\s*[:：](?:\*\*)?.*$",
        re.IGNORECASE,
    )
    compare_link = re.compile(
        r"^(?:[-*]\s+)?(?:\[[^\]]+\]\(https?://[^\s)]+/compare/[^\s)]+\)"
        r"|https?://\S+/compare/\S+)\s*$",
        re.IGNORECASE,
    )
    legacy_comparison = re.compile(r"^\*\*Full Changelog:?\*\*.*$", re.IGNORECASE)
    preparation = re.compile(
        r"计划版本准备章节|日期为拟定日期|尚未创建\s*Tag|不允许据此创建正式\s*Tag",
        re.IGNORECASE,
    )
    return "\n".join(
        line for line in body.splitlines()
        if not any(
            pattern.search(line.strip())
            for pattern in (title, metadata, compare_link, legacy_comparison, preparation)
        )
    ).strip()


def changelog_section(tag: str) -> str | None:
    """Read the version section from the tag itself, never the working tree."""
    try:
        changelog = git("show", f"{tag}:CHANGELOG.md")
    except subprocess.CalledProcessError:
        return None
    version = re.escape(tag.removeprefix("v"))
    heading = re.compile(rf"(?m)^## \[{version}\](?: - \d{{4}}-\d{{2}}-\d{{2}})?[ \t]*$")
    matches = list(heading.finditer(changelog))
    if len(matches) != 1:
        return None
    remainder = changelog[matches[0].end():]
    body = re.split(r"(?m)^## ", remainder, maxsplit=1)[0].strip()
    # Version preparation may precede the shared bilingual release categories.
    # Start at the first category so planning status cannot appear in a release.
    headings = "|".join(re.escape(label) for label in CATEGORY_LABELS.values())
    category = re.search(rf"(?m)^### (?:{headings})[ \t]*$", body)
    if category:
        body = body[category.start():]
    else:
        # Older changelogs may not use the shared categories.
        preparation = re.compile(
            r"计划版本准备章节|日期为拟定日期|尚未创建\s*Tag|不允许据此创建正式\s*Tag",
            re.IGNORECASE,
        )
        parts = re.split(r"\n[ \t]*\n", body)
        body = "\n\n".join(part for part in parts if not preparation.search(part)).strip()
    # The comparison and date below are always generated from the actual tag.
    body = remove_release_metadata(body, tag.removeprefix("v"))
    body = re.sub(r"(?:\n\s*)?---\s*$", "", body).strip()
    return body or None


def classify(commit_type: str) -> str:
    """Map a conventional commit type into the small set shown in release notes."""
    return TYPE_TO_CATEGORY.get(commit_type.lower(), "other")


def commits_between(tag: str, base: str | None) -> Iterable[tuple[str, str, str]]:
    """Return non-merge commits as (sha, category, subject), newest first."""
    revision = f"{base}..{tag}" if base else tag
    output = git("log", revision, "--no-merges", "--format=%H%x09%s")
    for line in output.splitlines():
        sha, _, subject = line.partition("\t")
        if not sha or not subject:
            continue
        match = COMMIT_RE.match(subject.strip())
        if match:
            commit_type = match.group("type")
            subject = match.group("subject").strip()
        else:
            commit_type = "other"
            subject = subject.strip()
        yield sha, classify(commit_type), subject


def commit_link(repository: str, sha: str, subject: str) -> str:
    """Link a change to its source commit while keeping the release body compact."""
    if repository:
        return f"[{subject}]({repository}/commit/{sha})"
    return subject


def render(
    tag: str,
    base: str | None,
    repository: str,
    release_date: str,
) -> str:
    """Build the stable release layout shared by every maintained repository."""
    version = tag.removeprefix("v")
    metadata = (
        f"对比范围：`{base}..{tag}` 发布日期：{release_date}"
        if base else f"发布日期：{release_date}"
    )
    lines = [f"## [{version}] - {release_date}", "", f"Keylo {version}", "", metadata, ""]
    section = changelog_section(tag)
    if section:
        lines.extend([section, ""])
    else:
        lines.extend(history_sections(tag, base, repository))

    if base and repository:
        lines.extend(
            [
                "---",
                "",
                f"**Full Changelog:** [{base}...{tag}]"
                f"({repository}/compare/{base}...{tag})",
                "",
            ]
        )
    elif repository:
        lines.extend(
            [
                "---",
                "",
                f"**Release commit:** [{tag}]({repository}/releases/tag/{tag})",
                "",
            ]
        )
    return "\n".join(lines)


def history_sections(tag: str, base: str | None, repository: str) -> list[str]:
    """Keep the historical commit-based format for tags without a version section."""
    grouped: OrderedDict[str, list[tuple[str, str]]] = OrderedDict(
        (category, []) for category in CATEGORY_ORDER
    )
    for sha, category, subject in commits_between(tag, base):
        grouped[category].append((sha, subject))
    if not any(grouped.values()):
        grouped["maintenance"].append(("", "No user-visible changes."))
    lines = []
    for category in CATEGORY_ORDER:
        changes = grouped[category]
        if changes:
            lines.extend([f"### {CATEGORY_LABELS[category]}", ""])
            lines.extend(f"- {commit_link(repository, sha, subject)}" for sha, subject in changes)
            lines.append("")
    return lines


def main() -> None:
    """Parse release inputs, generate the body, and write it as UTF-8 Markdown."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--previous-tag")
    parser.add_argument("--repository")
    parser.add_argument("--date")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    if not TAG_RE.fullmatch(args.tag):
        raise SystemExit(f"tag must be a non-empty release tag: {args.tag}")

    base = args.previous_tag or previous_tag(args.tag)
    body = render(
        args.tag,
        base,
        github_repository(args.repository),
        args.date or release_date(args.tag),
    )
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(body, encoding="utf-8")
    print(f"release notes written: {output}")


if __name__ == "__main__":
    main()
