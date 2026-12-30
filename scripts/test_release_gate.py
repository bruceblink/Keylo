#!/usr/bin/env python3
"""Offline unit tests for the release gate helpers."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


SCRIPT = Path(__file__).with_name("release_gate.py")
SPEC = importlib.util.spec_from_file_location("release_gate", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("Unable to load release_gate.py")
release_gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release_gate)


SHA = "a" * 40


def workflow_run(
    run_id: int = 1,
    *,
    sha: str = SHA,
    branch: str = "main",
    event: str = "push",
    status: str = "completed",
    conclusion: str = "success",
    attempt: int = 1,
) -> dict[str, object]:
    return {
        "id": run_id,
        "head_sha": sha,
        "head_branch": branch,
        "event": event,
        "status": status,
        "conclusion": conclusion,
        "run_attempt": attempt,
    }


def job(name: str, *, status: str = "completed", conclusion: str = "success") -> dict[str, str]:
    return {"name": name, "status": status, "conclusion": conclusion}


class ReleaseGateTests(unittest.TestCase):
    def test_version_tuple_accepts_stable_and_prerelease_tags(self) -> None:
        self.assertEqual(release_gate.version_tuple("v3.0.0"), ((3, 0, 0), False))
        self.assertEqual(
            release_gate.version_tuple("v3.0.0-rc.1"), ((3, 0, 0), True)
        )
        with self.assertRaisesRegex(ValueError, "Invalid numeric prerelease identifier"):
            release_gate.version_tuple("v3.0.0-rc.01")
        with self.assertRaisesRegex(ValueError, "Invalid release tag"):
            release_gate.version_tuple("3.0.0")

    def test_validate_version_requires_matching_manifest_lock_and_changelog(self) -> None:
        manifest = {"package": {"name": "keylo", "version": "3.0.0-rc.1"}}
        lock = {"package": [{"name": "keylo", "version": "3.0.0-rc.1"}]}
        changelog = """## [Unreleased]

planned

## [3.0.0-rc.1] - 2026-12-20

### 🚀 新功能 / Features

- feature

### 🔒 安全 / Security

- security

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- tests
"""

        release_gate.validate_version("v3.0.0-rc.1", manifest, lock, changelog)

        with self.assertRaisesRegex(ValueError, "Cargo.toml"):
            release_gate.validate_version(
                "v3.0.0-rc.1",
                {"package": {"name": "other", "version": "3.0.0-rc.1"}},
                lock,
                changelog,
            )
        with self.assertRaisesRegex(ValueError, "Cargo.lock"):
            release_gate.validate_version(
                "v3.0.0-rc.1",
                manifest,
                {"package": [{"name": "keylo", "version": "2.0.0"}]},
                changelog,
            )
        with self.assertRaisesRegex(ValueError, "CHANGELOG"):
            release_gate.validate_version("v3.0.0-rc.1", manifest, lock, "## [Unreleased]\n")

    def test_validate_changelog_structure_accepts_required_bilingual_sections(self) -> None:
        changelog = """## [Unreleased]

planned

## [3.0.0-rc.1] - 2026-12-20

### 🚀 新功能 / Features

- feature

### 🔒 安全 / Security

- security

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- tests
"""
        release_gate.validate_changelog_structure(changelog, "3.0.0-rc.1")

    def test_validate_changelog_structure_rejects_missing_feature_section(self) -> None:
        changelog = """## [Unreleased]

planned

## [3.0.0-rc.1] - 2026-12-20

### 🔒 安全 / Security

- security

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- tests
"""
        with self.assertRaisesRegex(ValueError, "Features section"):
            release_gate.validate_changelog_structure(changelog, "3.0.0-rc.1")

    def test_validate_changelog_structure_rejects_empty_security_section(self) -> None:
        changelog = """## [Unreleased]

planned

## [3.0.0-rc.1] - 2026-12-20

### 🚀 新功能 / Features

- feature

### 🔒 安全 / Security

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- tests
"""
        with self.assertRaisesRegex(ValueError, "Security section"):
            release_gate.validate_changelog_structure(changelog, "3.0.0-rc.1")

    def test_validate_changelog_structure_rejects_empty_unreleased(self) -> None:
        changelog = """## [Unreleased]

## [3.0.0-rc.1] - 2026-12-20

### 🚀 新功能 / Features

- feature

### 🔒 安全 / Security

- security

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- tests
"""
        with self.assertRaisesRegex(ValueError, "Unreleased section"):
            release_gate.validate_changelog_structure(changelog, "3.0.0-rc.1")

    def test_validate_changelog_structure_rejects_empty_maintenance_section(self) -> None:
        changelog = """## [Unreleased]

planned

## [3.0.0-rc.1] - 2026-12-20

### 🚀 新功能 / Features

- feature

### 🔒 安全 / Security

- security

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests
"""
        with self.assertRaisesRegex(ValueError, "Maintenance, Docs & Tests section"):
            release_gate.validate_changelog_structure(changelog, "3.0.0-rc.1")

    def test_validate_release_documentation_requires_version_and_policy_links(self) -> None:
        readme = "planned v3.0.0-rc.1 docs/operations/RELEASE_POLICY.md"
        deployment = "planned v3.0.0-rc.1 RELEASE_POLICY.md"
        release_gate.validate_release_documentation("3.0.0-rc.1", readme, deployment)

        with self.assertRaisesRegex(ValueError, "README does not mention"):
            release_gate.validate_release_documentation(
                "3.0.0-rc.1", "docs/operations/RELEASE_POLICY.md", deployment
            )
        with self.assertRaisesRegex(ValueError, "DEPLOYMENT does not mention"):
            release_gate.validate_release_documentation(
                "3.0.0-rc.1", readme, "RELEASE_POLICY.md"
            )
        with self.assertRaisesRegex(ValueError, "README does not link"):
            release_gate.validate_release_documentation(
                "3.0.0-rc.1", "v3.0.0-rc.1", deployment
            )
        with self.assertRaisesRegex(ValueError, "DEPLOYMENT does not link"):
            release_gate.validate_release_documentation(
                "3.0.0-rc.1", readme, "v3.0.0-rc.1"
            )

    def test_validate_stage_status_accepts_active_boundary(self) -> None:
        active = "K" + str(10)
        following = "K" + str(11)
        status = (
            "planned 3.0.0-rc.1\n"
            + "当前线性位置是 **" + active + "**\n"
            + "不启动 " + following + "\n"
        )
        release_gate.validate_stage_status("3.0.0-rc.1", status)

    def test_validate_stage_status_rejects_missing_version_or_boundary(self) -> None:
        active = "K" + str(10)
        following = "K" + str(11)
        valid = (
            "planned 3.0.0-rc.1\n"
            + "当前线性位置是 **" + active + "**\n"
            + "不启动 " + following + "\n"
        )
        with self.assertRaisesRegex(ValueError, "release version"):
            release_gate.validate_stage_status("3.0.0-rc.2", valid)
        with self.assertRaisesRegex(ValueError, "active linear position"):
            release_gate.validate_stage_status(
                "3.0.0-rc.1", valid.replace("当前线性位置是 **" + active + "**", "计划位置未知")
            )
        with self.assertRaisesRegex(ValueError, "next stage inactive"):
            release_gate.validate_stage_status(
                "3.0.0-rc.1", valid.replace("不启动 " + following, "待定 " + following)
            )

    def test_select_run_requires_latest_exact_main_push_success(self) -> None:
        selected = release_gate.select_run(
            [
                workflow_run(1),
                workflow_run(2, branch="feature"),
                workflow_run(3, event="pull_request"),
                workflow_run(4),
            ],
            SHA,
        )
        self.assertEqual(selected["id"], 4)

        with self.assertRaisesRegex(ValueError, "Latest exact main push CI"):
            release_gate.select_run(
                [workflow_run(1), workflow_run(2, status="in_progress")], SHA
            )
        with self.assertRaisesRegex(ValueError, "No exact main push CI run"):
            release_gate.select_run([workflow_run(1, sha="b" * 40)], SHA)

    def test_validate_jobs_requires_exact_successful_job_set(self) -> None:
        jobs = [job(name) for name in sorted(release_gate.REQUIRED_JOBS)]
        release_gate.validate_jobs(jobs)

        with self.assertRaisesRegex(ValueError, "Missing, unexpected or duplicate"):
            release_gate.validate_jobs(jobs[:-1] + [job("Unexpected")])
        with self.assertRaisesRegex(ValueError, "Required CI job not successful"):
            release_gate.validate_jobs(
                jobs[:-1] + [job(sorted(release_gate.REQUIRED_JOBS)[-1], conclusion="failure")]
            )

    def test_select_deployment_requires_latest_exact_main_dispatch(self) -> None:
        runs = [
            workflow_run(1, event="workflow_dispatch"),
            workflow_run(2, event="workflow_dispatch", branch="feature"),
            workflow_run(3, event="workflow_dispatch", sha="b" * 40),
            workflow_run(4),
            workflow_run(5, event="workflow_dispatch", attempt=2),
        ]
        self.assertEqual(release_gate.select_deployment(runs, SHA)["run_attempt"], 2)
        with self.assertRaisesRegex(ValueError, "Latest exact main Fly deployment"):
            release_gate.select_deployment(
                runs + [workflow_run(6, event="workflow_dispatch", conclusion="failure")], SHA
            )
        with self.assertRaisesRegex(ValueError, "No exact main Fly deployment"):
            release_gate.select_deployment(runs[1:4], SHA)
        with self.assertRaisesRegex(ValueError, "valid run attempt"):
            release_gate.select_deployment([workflow_run(1, event="workflow_dispatch", attempt=0)], SHA)

    def test_validate_deployment_jobs_requires_one_successful_named_job(self) -> None:
        acceptance = job(release_gate.DEPLOY_JOB)
        release_gate.validate_deployment_jobs([acceptance])
        for jobs in ([], [job("Deploy")], [acceptance, acceptance]):
            with self.assertRaisesRegex(ValueError, "Missing or unexpected Fly deployment job"):
                release_gate.validate_deployment_jobs(jobs)
        with self.assertRaisesRegex(ValueError, "acceptance job not successful"):
            release_gate.validate_deployment_jobs([job(release_gate.DEPLOY_JOB, conclusion="skipped")])

    def test_validate_releases_rejects_existing_or_nonadvancing_stable_versions(self) -> None:
        release_gate.validate_releases(
            [
                {"tag_name": "v2.2.0", "draft": False, "prerelease": False},
                {"tag_name": "v3.0.0-rc.1", "draft": False, "prerelease": False},
                {"tag_name": "v9.0.0", "draft": True, "prerelease": False},
                {"tag_name": "v8.0.0", "draft": False, "prerelease": True},
            ],
            "v3.0.0",
        )
        with self.assertRaisesRegex(ValueError, "already exists"):
            release_gate.validate_releases(
                [{"tag_name": "v3.0.0", "draft": False, "prerelease": False}],
                "v3.0.0",
            )
        with self.assertRaisesRegex(ValueError, "stable version line"):
            release_gate.validate_releases(
                [{"tag_name": "v3.1.0", "draft": False, "prerelease": False}],
                "v3.0.0",
            )


if __name__ == "__main__":
    unittest.main()
