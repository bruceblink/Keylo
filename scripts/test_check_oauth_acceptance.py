"""Unit tests for the fail-closed explicit OAuth acceptance runner."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import check_oauth_acceptance as runner


def completed(output="", status=0):
    return subprocess.CompletedProcess([], status, stdout=output)


def passing(name):
    return completed(
        f"running 1 test\ntest {name} ... ok\n\n"
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
        "0 filtered out; finished in 0.01s\n"
    )


class AcceptanceRunnerTests(unittest.TestCase):
    def setUp(self):
        self.url = runner.parse_local_database_url(
            "postgres://fixture:synthetic-password@127.0.0.1:55432/configured_test_db"
        )
        self.full_name = runner.PREFIX + runner.CASES[0]

    def test_only_explicit_loopback_database_urls_are_accepted(self):
        self.assertEqual(self.url.hostname, "127.0.0.1")
        self.assertEqual(runner.parse_local_database_url(
            "postgresql://fixture:synthetic-password@[::1]:55432/test_db"
        ).hostname, "::1")
        for value in (
            "", "http://127.0.0.1:55432/test",
            "postgres://fixture:synthetic-password@example.test:55432/test",
            "postgres://fixture:synthetic-password@127.0.0.1/test",
            "postgres://fixture@127.0.0.1:55432/test",
            "postgres://fixture:synthetic-password@127.0.0.1:55432/test?application_name=fixture",
            "postgres://fixture:synthetic-password@127.0.0.1:55432/test#fixture",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                runner.parse_local_database_url(value)

    def test_exact_named_success_is_required(self):
        runner.require_exact_test(passing(self.full_name), self.full_name)
        for result in (
            completed("test result: ok. 0 passed; 0 failed; 0 ignored;"),
            completed("test result: ok. 0 passed; 0 failed; 1 ignored;"),
            passing(runner.PREFIX + "different_test"),
            completed(passing(self.full_name).stdout, status=1),
            completed(passing(self.full_name).stdout + passing(self.full_name).stdout),
        ):
            with self.subTest(result=result), self.assertRaises(RuntimeError):
                runner.require_exact_test(result, self.full_name)

    def test_fixture_environment_does_not_inherit_service_credentials(self):
        with patch.dict(os.environ, {
            "JWT_PRIVATE_KEY_PEM": "synthetic-unrelated-key",
            "REDIS_URL": "synthetic-unrelated-url",
            "ENVIRONMENT": "production",
            "DATABASE_URL": "synthetic-unrelated-database",
            "MFA_SECRET_KEY": "synthetic-unrelated-setting",
        }):
            env = runner.fixture_environment(Path("/tmp/fixture"),
                                             "postgres://fixture@127.0.0.1:55432/disposable")
        for key in ("JWT_PRIVATE_KEY_PEM", "REDIS_URL", "MFA_SECRET_KEY"):
            self.assertNotIn(key, env)
        self.assertEqual(env["ENVIRONMENT"], "test")
        self.assertEqual(env["DATABASE_URL"], env["TEST_DATABASE_URL"])
        self.assertEqual(env["JWT_PRIVATE_KEY_PATH"], "/tmp/fixture/private.pem")

    def exercise_lifecycle(self, failure=None):
        commands = []
        targets = []

        def fake_execute(command, *, cwd=runner.ROOT, env=None, sql=None, timeout=180):
            if sql is not None:
                commands.append(sql)
                if sql.startswith("CREATE") and failure == "create":
                    return completed(status=1)
                if sql.startswith("CREATE") and failure == "create-timeout":
                    raise subprocess.TimeoutExpired(command, timeout)
                if sql.startswith("DROP") and failure == "drop":
                    return completed(status=1)
                return completed()
            targets.append(command[-1])
            self.assertEqual(command[1:4], ["--ignored", "--exact", "--test-threads=1"])
            self.assertRegex(urlsplit(env["TEST_DATABASE_URL"]).path.lstrip("/"),
                             runner.DATABASE_NAME)
            self.assertNotEqual(cwd, runner.ROOT)
            if failure == "test":
                return completed("test result: ok. 0 passed; 0 failed; 0 ignored;")
            return passing(command[-1])

        output = io.StringIO()
        with patch.object(runner, "execute", side_effect=fake_execute), redirect_stdout(output):
            if failure:
                with self.assertRaises(RuntimeError):
                    runner.run_acceptance(self.url, Path("/tmp/synthetic-test-binary"))
            else:
                runner.run_acceptance(self.url, Path("/tmp/synthetic-test-binary"))
        self.assertTrue(commands[0].startswith('CREATE DATABASE "keylo_oauth_acceptance_'))
        self.assertNotIn("configured_test_db", "".join(commands))
        if failure in ("create", "create-timeout"):
            self.assertEqual(len(commands), 1)
            self.assertEqual(targets, [])
        else:
            self.assertEqual(len(commands), 2 if failure == "drop" else 3)
            name = commands[0].split('"')[1]
            self.assertEqual(commands[1], f'DROP DATABASE "{name}" WITH (FORCE);')
            if failure != "drop":
                self.assertIn(f"datname IN ('{name}')", commands[2])
        if failure:
            self.assertNotIn("3/3 explicit OAuth tests", output.getvalue())
        else:
            self.assertEqual(targets, [runner.PREFIX + case for case in runner.CASES])
            self.assertIn("3/3 explicit OAuth tests; 1 disposable database(s) removed.", output.getvalue())

    def exercise_restore_lifecycle(self, *, fail_create=None, fail_drop=None,
                                   ambiguous_create=False, drop_unavailable=False, fail_catalog=False):
        creates, drops, catalog_checks, executions = [], [], [], []

        def fake_execute(command, *, cwd=runner.ROOT, env=None, sql=None, timeout=180):
            if sql is None:
                executions.append(env)
                return passing(command[-1])
            if sql.startswith("CREATE"):
                creates.append(sql.split('"')[1])
                if len(creates) == fail_create and ambiguous_create:
                    raise subprocess.TimeoutExpired(command, timeout)
                return completed(status=int(len(creates) == fail_create))
            if sql.startswith("DROP"):
                drops.append(sql.split('"')[1])
                if len(drops) == fail_drop and drop_unavailable:
                    raise FileNotFoundError("synthetic missing psql")
                return completed(status=int(len(drops) == fail_drop))
            catalog_checks.append(sql)
            return completed(status=int(fail_catalog))

        output = io.StringIO()
        with patch.object(runner, "execute", side_effect=fake_execute), redirect_stdout(output):
            args = (self.url, Path("/tmp/synthetic-test-binary"), (self.full_name,))
            if fail_create or fail_drop or fail_catalog:
                with self.assertRaises(RuntimeError):
                    runner.run_acceptance(*args, restore_snapshots=True)
            else:
                runner.run_acceptance(*args, restore_snapshots=True)
        if fail_create or fail_drop or fail_catalog:
            self.assertNotIn("explicit OAuth tests;", output.getvalue())
        owned = creates[:-1] if fail_create else creates
        self.assertEqual(len(set(creates)), len(creates))
        self.assertTrue(all(runner.DATABASE_NAME.fullmatch(name) for name in creates))
        self.assertEqual(drops, list(reversed(owned)))
        self.assertNotIn("configured_test_db", "".join(creates + drops))
        if fail_create:
            self.assertEqual(executions, [])
        else:
            self.assertEqual(len(executions), 1)
            env = executions[0]
            urls = [env["TEST_DATABASE_URL"], env["KEYLO_OAUTH_RESTORE_PRE_URL"],
                    env["KEYLO_OAUTH_RESTORE_POST_URL"]]
            self.assertEqual([urlsplit(value).path.lstrip("/") for value in urls], creates)
        self.assertEqual(len(catalog_checks), int(bool(owned) and not fail_drop))
        if catalog_checks:
            for name in owned:
                self.assertIn(name, catalog_checks[0])

    def test_restore_creates_three_distinct_databases(self):
        self.exercise_restore_lifecycle()

    def test_restore_partial_creation_cleans_only_confirmed_databases(self):
        self.exercise_restore_lifecycle(fail_create=3)

    def test_restore_cleanup_attempts_all_owned_databases(self):
        self.exercise_restore_lifecycle(fail_drop=1)

    def test_restore_ambiguous_creation_does_not_drop_unconfirmed_database(self):
        self.exercise_restore_lifecycle(fail_create=2, ambiguous_create=True)

    def test_restore_missing_cleanup_process_still_attempts_other_databases(self):
        self.exercise_restore_lifecycle(fail_drop=1, drop_unavailable=True)

    def test_restore_catalog_cleanup_failure_is_not_success(self):
        self.exercise_restore_lifecycle(fail_catalog=True)

    def test_restore_rejects_multiple_cases(self):
        with patch.object(runner, "execute") as execute:
            with self.assertRaises(RuntimeError):
                runner.run_acceptance(self.url, Path("/tmp/synthetic-test-binary"),
                                      (self.full_name, self.full_name), restore_snapshots=True)
            execute.assert_not_called()

    def test_success_cleans_only_owned_database(self):
        self.exercise_lifecycle()

    def test_failed_creation_does_not_drop_unknown_database(self):
        self.exercise_lifecycle("create")

    def test_ambiguous_creation_does_not_assume_ownership(self):
        self.exercise_lifecycle("create-timeout")

    def test_zero_test_result_fails_and_cleans_database(self):
        self.exercise_lifecycle("test")

    def test_cleanup_failure_is_not_success(self):
        self.exercise_lifecycle("drop")


if __name__ == "__main__":
    unittest.main()
