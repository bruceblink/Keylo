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

    def test_final_release_uses_actual_previous_tag_and_utc_tagger_date(self):
        self.commit("feat: candidate", "# Changelog\n")
        self.run_git("tag", "-a", "v3.0.0-rc.3", "-m", "candidate")
        self.commit("fix: final preparation", """# Changelog

## [3.0.0] - 2026-12-19

Keylo 3.0.0
对比范围：`v2.2.0..v3.0.0` 发布日期：2026-12-19

这是计划版本准备章节，日期为拟定日期。

### 🚀 新功能 / Features

- 平台管理功能。
  - 保留实现细节。

Keylo 3.0.0
对比范围：`v2.2.0..v3.0.0` 发布日期：2026-12-19
发布日期：2026-12-19
**Full Changelog:** [wrong](https://example.test/compare/old...new)
[Compare](https://example.test/compare/old...new)

---
""")
        self.run_git("tag", "-a", "v3.0.0", "-m", "release",
                     date="2026-12-22T00:30:00+08:00")
        self.assertEqual(notes.previous_tag("v3.0.0"), "v3.0.0-rc.3")
        self.assertEqual(notes.release_date("v3.0.0"), "2026-12-21")
        Path("CHANGELOG.md").write_text("working tree must not be read", encoding="utf-8")
        body = notes.render("v3.0.0", notes.previous_tag("v3.0.0"),
                            "https://github.com/example/keylo", notes.release_date("v3.0.0"))
        self.assertTrue(body.startswith("## [3.0.0] - 2026-12-21\n\nKeylo 3.0.0\n"))
        self.assertIn("对比范围：`v3.0.0-rc.3..v3.0.0` 发布日期：2026-12-21", body)
        self.assertEqual(body.count("Keylo 3.0.0"), 1)
        self.assertEqual(body.count("对比范围："), 1)
        self.assertEqual(body.count("发布日期："), 1)
        self.assertEqual(body.count("Full Changelog"), 1)
        self.assertIn("/compare/v3.0.0-rc.3...v3.0.0", body)
        self.assertNotIn("example.test/compare", body)
        self.assertNotIn("拟定日期", body)
        self.assertNotIn("working tree", body)
        self.assertIn("  - 保留实现细节。", body)

    def test_first_release_has_date_without_comparison(self):
        self.commit("feat: first", "## [1.0.0] - 2026-12-20\n\n### 🚀 新功能 / Features\n\n- First.\n")
        self.run_git("tag", "-a", "v1.0.0", "-m", "first")
        self.assertIsNone(notes.previous_tag("v1.0.0"))
        body = notes.render("v1.0.0", None, "https://github.com/example/keylo",
                            notes.release_date("v1.0.0"))
        self.assertIn("Keylo 1.0.0\n\n发布日期：2026-12-20", body)
        self.assertNotIn("对比范围：", body)
        self.assertNotIn("Full Changelog", body)

    def test_legacy_section_removes_only_release_metadata(self):
        self.commit("feat: first", "# Changelog\n")
        self.run_git("tag", "v1.0.0")
        self.commit("fix: legacy", """## [1.0.1] - 2026-12-20

Keylo 1.0.1
对比范围：`v0.1.0..v1.0.1` 发布日期：2020-01-01

### 修复

- 保留用户可见修复。

**Full Changelog**: [old](https://example.test/compare/old...new)
""")
        self.run_git("tag", "v1.0.1")
        body = notes.render("v1.0.1", "v1.0.0", "https://github.com/example/keylo",
                            notes.release_date("v1.0.1"))
        self.assertIn("### 修复", body)
        self.assertIn("保留用户可见修复", body)
        self.assertEqual(body.count("Keylo 1.0.1"), 1)
        self.assertEqual(body.count("对比范围："), 1)
        self.assertEqual(body.count("Full Changelog"), 1)
        self.assertNotIn("example.test/compare", body)

    def test_removes_standalone_legacy_comparison_without_colon(self):
        self.commit("feat: initial", "# Changelog\n")
        self.run_git("tag", "v3.0.0-rc.3")
        self.commit("feat: final", """## [3.0.0] - 2026-12-20

### 🚀 新功能 / Features

- 用户可查看比较范围和历史变更。
  - 保留分类中的实现细节。

**Full Changelog** · [范围](https://example.test/compare/old...new)
""")
        self.run_git("tag", "-a", "v3.0.0", "-m", "final")
        body = notes.render("v3.0.0", notes.previous_tag("v3.0.0"),
                            "https://github.com/example/keylo", notes.release_date("v3.0.0"))
        self.assertEqual(body.count("Full Changelog"), 1)
        self.assertNotIn("https://example.test/compare/old...new", body)
        self.assertIn("- 用户可查看比较范围和历史变更。", body)
        self.assertIn("  - 保留分类中的实现细节。", body)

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
