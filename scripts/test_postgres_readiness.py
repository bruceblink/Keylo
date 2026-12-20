"""Offline checks for the PostgreSQL initialization readiness contract."""

from __future__ import annotations

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.yml"
POSTGRES_ONLY = ROOT / "docker-compose.postgres-only.yml"
INIT_SCRIPT = ROOT / "docker" / "postgres-init" / "01-create-runtime-role.sh"
WRAPPER = ROOT / "docker" / "postgres-init" / "keylo-postgres-entrypoint.sh"


class PostgreSQLReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.compose = COMPOSE.read_text(encoding="utf-8")
        self.postgres_only = POSTGRES_ONLY.read_text(encoding="utf-8")
        self.init_script = INIT_SCRIPT.read_text(encoding="utf-8")
        self.wrapper = WRAPPER.read_text(encoding="utf-8")

    def test_healthcheck_waits_for_runtime_role_creation(self) -> None:
        for compose in (self.compose, self.postgres_only):
            match = re.search(
                r"healthcheck:\n(?P<body>.*?)(?=\n    networks:)",
                compose,
                re.DOTALL,
            )
            self.assertIsNotNone(match)
            healthcheck = match.group("body")
            self.assertIn("PGPASSWORD=", healthcheck)
            self.assertIn("/run/postgresql/.keylo-migrator-password", healthcheck)
            self.assertIn("pg_isready -h 127.0.0.1", healthcheck)
            self.assertIn("psql -h 127.0.0.1", healthcheck)
            self.assertIn("pg_roles", healthcheck)
            self.assertIn("POSTGRES_RUNTIME_USER", healthcheck)

    def test_healthcheck_does_not_read_password_files(self) -> None:
        for compose in (self.compose, self.postgres_only):
            match = re.search(
                r"healthcheck:\n(?P<body>.*?)(?=\n    networks:)",
                compose,
                re.DOTALL,
            )
            self.assertIsNotNone(match)
            self.assertNotIn("POSTGRES_PASSWORD", match.group("body"))
            self.assertNotIn("database_runtime_password", match.group("body"))

    def test_init_script_uses_runtime_role_and_wrapper_password_file(self) -> None:
        self.assertIn('runtime_role="${POSTGRES_RUNTIME_USER:-keylo_runtime}"', self.init_script)
        self.assertIn('runtime_password_file="${KEYLO_RUNTIME_PASSWORD_FILE:-/run/secrets/.database_runtime_password}"', self.init_script)
        self.assertIn("CREATE ROLE %I LOGIN PASSWORD %L", self.init_script)

    def test_secret_wrapper_copies_without_logging_secret_material(self) -> None:
        self.assertIn('database_password_source="/run/secrets/.database_password"', self.wrapper)
        self.assertIn('database_password_file="/run/postgresql/.keylo-migrator-password"', self.wrapper)
        self.assertIn('source_password_file="/run/secrets/.database_runtime_password"', self.wrapper)
        self.assertIn('runtime_password_file="/run/postgresql/.keylo-runtime-password"', self.wrapper)
        self.assertGreaterEqual(self.wrapper.count('install -o postgres -g postgres -m 0400'), 2)
        self.assertIn('export KEYLO_RUNTIME_PASSWORD_FILE="$runtime_password_file"', self.wrapper)
        self.assertNotIn("PG_VERSION", self.wrapper)
        self.assertNotIn("printf", self.wrapper)
        self.assertIn('exec /usr/local/bin/docker-entrypoint.sh "$@"', self.wrapper)
        self.assertNotIn("echo", self.wrapper)

    def test_compose_wires_wrapper_and_only_the_role_init_script(self) -> None:
        for compose in (self.compose, self.postgres_only):
            self.assertIn(
                'entrypoint: ["/usr/local/bin/keylo-postgres-entrypoint.sh"]',
                compose,
            )
            self.assertIn('command: ["postgres"]', compose)
            self.assertIn(
                "./docker/postgres-init/01-create-runtime-role.sh:/docker-entrypoint-initdb.d/01-create-runtime-role.sh:ro",
                compose,
            )
            self.assertIn(
                "./docker/postgres-init/keylo-postgres-entrypoint.sh:/usr/local/bin/keylo-postgres-entrypoint.sh:ro",
                compose,
            )
            self.assertNotIn(
                "./docker/postgres-init:/docker-entrypoint-initdb.d:ro",
                compose,
            )


if __name__ == "__main__":
    unittest.main()
