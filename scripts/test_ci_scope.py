import subprocess
import unittest
from unittest.mock import patch

from ci_scope import JOBS, jobs_for_paths, selected_jobs


class CIScopeTests(unittest.TestCase):
    def test_docs_and_local_hooks(self):
        self.assertEqual(jobs_for_paths(["docs/design/a.md", "README.md", "examples/a/README",
                                         "scripts/install-hooks.sh", "scripts/pre-commit.hook"]), set())

    def test_examples_only(self):
        self.assertEqual(jobs_for_paths(["examples/go-net-http-oidc/main.go"]), {"examples"})

    def test_audit_only(self):
        self.assertEqual(jobs_for_paths(["audit.toml"]), {"security-audit"})

    def test_test_only(self):
        self.assertEqual(jobs_for_paths(["tests/integration_test.rs", "web/tests/account-recovery.spec.ts",
                                         "web/playwright.config.ts"]), {"test"})

    def test_frontend_and_runtime(self):
        self.assertEqual(jobs_for_paths(["web/src/App.tsx"]), {"test", "production"})
        self.assertEqual(jobs_for_paths(["src/main.rs", "migrations/1.sql"]),
                         {"test", "production", "examples"})

    def test_mixed_changes(self):
        self.assertEqual(jobs_for_paths(["tests/a.rs", "examples/a/main.go", "audit.toml", "README.md"]),
                         {"test", "examples", "security-audit"})
        self.assertEqual(jobs_for_paths(["web/src/App.tsx", "Cargo.lock"]), JOBS)

    def test_shared_or_unknown_inputs_are_full(self):
        for path in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".github/workflows/ci.yml",
                     "scripts/ci_scope.py", "scripts/release_gate.py", "Dockerfile", "docker-compose.yml",
                     ".env.example", "new-input"):
            with self.subTest(path=path):
                self.assertEqual(jobs_for_paths([path]), JOBS)

    def test_main_never_uses_diff(self):
        with patch("ci_scope.subprocess.check_output") as git:
            self.assertEqual(selected_jobs("push"), JOBS)
            git.assert_not_called()

    def test_pr_merge_diff_and_fail_safe(self):
        with patch("ci_scope.subprocess.check_output", side_effect=["merge base head", b"tests/a.rs\0"]) as git:
            self.assertEqual(selected_jobs("pull_request"), {"test"})
            self.assertEqual(git.call_args.args[0],
                             ["git", "diff", "--name-only", "-z", "--no-renames", "HEAD^1", "HEAD", "--"])
        for result in (["head"], ["merge base head", b""],
                       subprocess.CalledProcessError(1, "git")):
            with self.subTest(result=result), patch("ci_scope.subprocess.check_output",
                                                     side_effect=result if isinstance(result, list) else result):
                self.assertEqual(selected_jobs("pull_request"), JOBS)


if __name__ == "__main__":
    unittest.main()
