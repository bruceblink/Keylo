import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import oauth_credential_inventory as inventory


def env():
    return {"PGHOST": "127.0.0.1", "PGPORT": "5432", "PGUSER": "inventory_reader",
            "PGDATABASE": "snapshot", "PGPASSWORD": "synthetic-password",
            "PGSERVICE": "unsafe", "PGOPTIONS": "-c search_path=unsafe",
            "DATABASE_URL": "synthetic-unrelated-url"}


def payload():
    return {"allowed": True, "counts": {
        "total_accounts": 8, "with_any_token": 6, "access_only": 2,
        "refresh_only": 2, "both_tokens": 2, "neither_token": 2,
        "empty_access_token": 2, "empty_refresh_token": 2, "with_any_empty_token": 3,
        "with_expiry": 4, "expiry_with_token": 3, "expiry_without_token": 1,
    }}


class InventoryTests(unittest.TestCase):
    def test_explicit_connection_ignores_ambient_database_config(self):
        result = inventory.connection_env(env())
        self.assertEqual(result["PGHOST"], "127.0.0.1")
        self.assertEqual(result["PGPASSFILE"], os.devnull)
        for key in ("PGSERVICE", "PGOPTIONS", "DATABASE_URL"):
            self.assertNotIn(key, result)

    def test_reject_ambiguous_or_nonlocal_target(self):
        for key, value in (
            ("PGHOST", "localhost"), ("PGHOST", "remote.example"), ("PGHOST", ""),
            ("PGPORT", "0"), ("PGPORT", "65536"), ("PGPORT", ""),
            ("PGDATABASE", "host=remote"), ("PGUSER", ""), ("PGPASSWORD", ""),
            ("PGPASSFILE", "/tmp/unused"),
        ):
            with self.subTest(key=key, value=value), self.assertRaises(inventory.InventoryError):
                inventory.connection_env(dict(env(), **{key: value}))

    def test_private_passfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "pgpass"
            file.write_text("synthetic")
            file.chmod(0o600)
            source = dict(env(), PGPASSWORD="", PGPASSFILE=str(file))
            self.assertEqual(inventory.connection_env(source)["PGPASSFILE"], str(file))
            file.chmod(0o644)
            with self.assertRaises(inventory.InventoryError):
                inventory.connection_env(source)

    def test_valid_zero_and_mixed_reports(self):
        self.assertEqual(inventory.validate_report(payload())["schema_version"], 1)
        zero = {"allowed": True, "counts": dict.fromkeys(inventory.FIELDS, 0)}
        self.assertEqual(inventory.validate_report(zero)["total_accounts"], 0)

    def test_reject_role_and_invalid_partitions(self):
        for key, value in (("total_accounts", 7), ("with_any_token", 5),
                           ("empty_access_token", 5), ("with_any_empty_token", 1),
                           ("expiry_with_token", 7), ("expiry_without_token", 3),
                           ("both_tokens", True), ("neither_token", -1)):
            data = payload()
            data["counts"][key] = value
            with self.subTest(key=key), self.assertRaises(inventory.InventoryError):
                inventory.validate_report(data)
        for invalid in ({"allowed": False, "counts": None}, {"allowed": True, "counts": {}},
                        dict(payload(), leaked="synthetic")):
            with self.assertRaises(inventory.InventoryError):
                inventory.validate_report(invalid)

    def test_reject_impossible_empty_token_intersection(self):
        data = payload()
        data["counts"].update(access_only=3, refresh_only=3, both_tokens=0,
                              empty_access_token=2, empty_refresh_token=2,
                              with_any_empty_token=3)
        with self.assertRaises(inventory.InventoryError):
            inventory.validate_report(data)

    def test_fixed_sql_and_output_only(self):
        def run(command, **kw):
            self.assertEqual(command, ["psql", "-X", "-q", "-w", "-A", "-t", "-v", "ON_ERROR_STOP=1"])
            self.assertEqual(kw["input"], inventory.SQL)
            self.assertIn("REPEATABLE READ READ ONLY", kw["input"])
            self.assertIn("row_security = off", kw["input"])
            self.assertEqual(kw["timeout"], 30)
            self.assertNotIn("synthetic-password", " ".join(command))
            return subprocess.CompletedProcess(command, 0, json.dumps(payload()), "")
        self.assertEqual(inventory.collect(env(), run)["with_any_token"], 6)

    def test_failed_process_never_exposes_diagnostics(self):
        for code, out in ((1, "synthetic-secret"), (0, "synthetic-secret")):
            def run(command, **kw):
                return subprocess.CompletedProcess(command, code, out, "synthetic-secret")
            with self.assertRaises(inventory.InventoryError) as error:
                inventory.collect(env(), run)
            self.assertNotIn("synthetic-secret", str(error.exception))
        def timeout(command, **kw):
            raise subprocess.TimeoutExpired(command, 30, output="synthetic-secret")
        with self.assertRaises(inventory.InventoryError) as error:
            inventory.collect(env(), timeout)
        self.assertNotIn("synthetic-secret", str(error.exception))


if __name__ == "__main__":
    unittest.main()
