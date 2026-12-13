import unittest

from release_gate import select_run, validate_jobs, validate_releases, validate_version, version_tuple


class ReleaseGateTests(unittest.TestCase):
    def test_semver(self):
        self.assertEqual(version_tuple("v2.3.0-rc.1"), ((2, 3, 0), True))
        for tag in ("2.3.0", "v02.3.0", "v2.3", "v2.3.0-rc.01", "v2.3.0+build"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                version_tuple(tag)

    def test_version_consistency(self):
        manifest = {"package": {"name": "keylo", "version": "2.3.0"}}
        lock = {"package": [{"name": "keylo", "version": "2.3.0"}]}
        log = "## [Unreleased]\n\n## [2.3.0] - 2026-12-13\n"
        validate_version("v2.3.0", manifest, lock, log)
        for bad in ("v2.3.1", "v2.3.0-rc.1"):
            with self.assertRaises(ValueError):
                validate_version(bad, manifest, lock, log)
        with self.assertRaises(ValueError):
            validate_version("v2.3.0", manifest, {"package": []}, log)
        with self.assertRaises(ValueError):
            validate_version("v2.3.0", manifest, lock, "## [Unreleased]")

    def test_exact_latest_main_push(self):
        run = {"id": 1, "head_sha": "abc", "head_branch": "main", "event": "push",
               "status": "completed", "conclusion": "success"}
        self.assertEqual(select_run([run], "abc"), run)
        for invalid in (dict(run, head_sha="other"), dict(run, event="pull_request"),
                        dict(run, head_branch="dev")):
            with self.assertRaises(ValueError):
                select_run([invalid], "abc")
        for status, conclusion in (("in_progress", None), ("completed", "failure"),
                                   ("completed", "cancelled"), ("completed", "skipped")):
            with self.assertRaises(ValueError):
                select_run([run, dict(run, id=2, status=status, conclusion=conclusion)], "abc")

    def test_all_four_jobs_required(self):
        jobs = [{"name": name, "status": "completed", "conclusion": "success"}
                for name in ("Run Tests", "Production Compose", "Security Audit", "Integration Examples")]
        validate_jobs(jobs)
        for invalid in (jobs[:-1], jobs + [jobs[0]], jobs[:-1] + [dict(jobs[-1], conclusion="skipped")]):
            with self.assertRaises(ValueError):
                validate_jobs(invalid)

    def test_no_republication_or_stable_downgrade(self):
        releases = [{"tag_name": "v2.2.0", "draft": False, "prerelease": False}]
        validate_releases(releases, "v2.2.1")
        validate_releases(releases, "v2.3.0-rc.1")
        for invalid in ("v2.2.0", "v2.1.9", "v2.2.0-rc.1"):
            with self.assertRaises(ValueError):
                validate_releases(releases, invalid)


if __name__ == "__main__":
    unittest.main()
