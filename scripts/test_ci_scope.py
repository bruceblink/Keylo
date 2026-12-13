import os
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from ci_scope import JOBS, jobs_for_paths, main, scope_outputs, selected_jobs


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


    def test_dispatch_outputs(self):
        self.assertEqual(scope_outputs({"examples"}),
                         {"test": "false", "production": "false",
                          "security_audit": "false", "examples": "true"})
        self.assertEqual(set(scope_outputs(JOBS).values()), {"true"})

    def test_main_cli_outputs_all_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "github-output"
            with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "push", "GITHUB_OUTPUT": str(output)}):
                main()
            self.assertEqual(dict(line.split("=", 1) for line in output.read_text().splitlines()),
                             scope_outputs(JOBS))

    def test_real_shallow_merge_and_rename(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            origin, shallow = root / "origin", root / "shallow"
            origin.mkdir()

            def git(*args, cwd=origin):
                subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True)

            git("init", "-b", "main")
            git("config", "user.email", "ci@example.test")
            git("config", "user.name", "CI Test")
            (origin / "src").mkdir()
            (origin / "src/lib.rs").write_text("base")
            git("add", ".")
            git("commit", "-m", "base")
            git("switch", "-c", "example")
            (origin / "examples").mkdir()
            (origin / "examples/test.go").write_text("example")
            git("add", ".")
            git("commit", "-m", "example")
            git("switch", "main")
            git("merge", "--no-ff", "example", "-m", "merge")
            subprocess.run(["git", "clone", "--depth=2", "--branch=main", origin.as_uri(), str(shallow)],
                           check=True, capture_output=True)
            previous = Path.cwd()
            try:
                os.chdir(shallow)
                self.assertEqual(selected_jobs("pull_request"), {"examples"})
                git("switch", "-c", "rename")
                (origin / "docs").mkdir()
                git("mv", "src/lib.rs", "docs/lib.md")
                git("commit", "-m", "rename")
                git("switch", "main")
                git("merge", "--no-ff", "rename", "-m", "merge")
                git("fetch", "--depth=2", "origin", "main", cwd=shallow)
                git("reset", "--hard", "FETCH_HEAD", cwd=shallow)
                self.assertEqual(selected_jobs("pull_request"), {"test", "production", "examples"})
            finally:
                os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
