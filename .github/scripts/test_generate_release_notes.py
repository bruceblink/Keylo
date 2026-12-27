#!/usr/bin/env python3
"""Exercise release notes against real, isolated Git tags and history."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_release_notes as notes


class ReleaseNotesTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.original = Path.cwd()
        self.addCleanup(os.chdir, self.original)
        os.chdir(self.directory.name)
        self.run_git("init", "-q")
        self.run_git("config", "user.name", "Release Test")
        self.run_git("config", "user.email", "release@example.test")

    def run_git(self, *args, date="2026-12-20T12:00:00Z"):
        env = {**os.environ, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
        return subprocess.run(
            ["git", *args], check=True, capture_output=True, text=True, env=env
        ).stdout.strip()

    def commit(self, message, contents):
        Path("CHANGELOG.md").write_text(contents, encoding="utf-8")
        self.run_git("add", "CHANGELOG.md")
        self.run_git("commit", "-qm", message)

    def test_tagged_section_is_used_and_preparation_is_removed(self):
        self.commit("feat: initial", "# Changelog\n")
        self.run_git("tag", "v3.0.0-rc.2")
        self.commit("fix: internal preparation", """# Changelog

## [Unreleased]

Future work

## [3.0.0-rc.3] - 2026-12-20

这是计划版本准备章节，日期为拟定日期。当前尚未创建 Tag 或 GitHub Release。

准备流程的内部说明也不能进入公开版本说明。

### 🚀 新功能 / Features

- 消息中心支持收件与星标。

### 🔒 安全 / Security

- 收件权限按当前组织核验。

**Full Changelog:** [wrong](https://example.test/wrong)

## [3.0.0-rc.30] - 2026-12-20

### Other

- Wrong version.
""")
        self.run_git("tag", "-a", "v3.0.0-rc.3", "-m", "release", date="2026-12-22T01:00:00Z")
        Path("CHANGELOG.md").write_text("Uncommitted working tree", encoding="utf-8")
        self.assertEqual(notes.release_date("v3.0.0-rc.3"), "2026-12-22")
        body = notes.render("v3.0.0-rc.3", "v3.0.0-rc.2", "https://github.com/example/keylo", notes.release_date("v3.0.0-rc.3"))
        self.assertIn("## [3.0.0-rc.3] - 2026-12-22", body)
        self.assertIn("### 🚀 新功能 / Features", body)
        self.assertIn("### 🔒 安全 / Security", body)
        self.assertIn("消息中心支持收件与星标", body)
        self.assertNotIn("计划版本准备章节", body)
        self.assertNotIn("准备流程的内部说明", body)
        self.assertNotIn("internal preparation", body)
        self.assertNotIn("Wrong version", body)
        self.assertNotIn("Uncommitted", body)
        self.assertNotIn("example.test/wrong", body)
        self.assertEqual(body.count("Full Changelog"), 1)
        self.assertIn("https://github.com/example/keylo/compare/v3.0.0-rc.2...v3.0.0-rc.3", body)

    def test_missing_section_uses_real_commit_history(self):
        self.commit("feat: first feature", "# Changelog\n")
        self.run_git("tag", "v1.0.0")
        self.commit("fix: correct login", "## [1.0.0] - 2026-12-20\n\nOld release\n")
        self.run_git("tag", "v1.0.1")
        self.assertEqual(notes.previous_tag("v1.0.1"), "v1.0.0")
        self.assertEqual(notes.release_date("v1.0.1"), "2026-12-20")
        body = notes.render("v1.0.1", "v1.0.0", "https://github.com/example/keylo", "2026-12-20")
        self.assertIn("### 🐛 问题修复 / Bug Fixes", body)
        self.assertIn("correct login", body)
        self.assertNotIn("first feature", body)
        self.assertIn("/commit/", body)

    def test_cli_date_and_output_are_compatible_with_release_workflow(self):
        self.commit("feat: initial", "## [1.0.0] - 2020-01-01\n\n### 🚀 新功能 / Features\n\n- Initial release.\n")
        self.run_git("tag", "v1.0.0")
        output = Path("output/release-notes.md")
        subprocess.run([
            sys.executable, str(Path(notes.__file__).resolve()),
            "--tag", "v1.0.0", "--date", "2026-12-23",
            "--repository", "https://github.com/example/keylo", "--output", str(output),
        ], check=True, capture_output=True, text=True)
        body = output.read_text(encoding="utf-8")
        self.assertIn("## [1.0.0] - 2026-12-23", body)
        self.assertIn("Initial release.", body)
        self.assertIn("https://github.com/example/keylo/releases/tag/v1.0.0", body)


if __name__ == "__main__":
    unittest.main()
