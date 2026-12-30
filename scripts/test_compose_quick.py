"""Validate the local installation template without starting containers."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]


class QuickComposeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("docker"):
            raise unittest.SkipTest("Docker CLI is unavailable")
        version = subprocess.run(
            ["docker", "compose", "version"], capture_output=True, check=False
        )
        if version.returncode:
            raise unittest.SkipTest("Docker Compose is unavailable")

    def render(self, overrides=None):
        env = os.environ.copy()
        for key in list(env):
            if key.startswith(("KEYLO_", "COMPOSE_")) or key == "MFA_REQUIRE_FOR_ADMINS":
                del env[key]
        env.update(overrides or {})
        result = subprocess.run(
            [
                "docker", "compose", "--env-file", os.devnull,
                "-f", "compose.quick.yml", "config", "--format", "json",
            ],
            cwd=ROOT, env=env, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, "Could not render quick Compose")
        return json.loads(result.stdout)

    def test_startup_order_and_secret_access(self):
        config = self.render()
        self.assertEqual(config["name"], "keylo-quick")
        services = config["services"]
        dependencies = (
            ("postgres", "secrets", "service_completed_successfully"),
            ("migrate", "postgres", "service_healthy"),
            ("keylo", "migrate", "service_completed_successfully"),
            ("console", "keylo", "service_started"),
        )
        for service, dependency, condition in dependencies:
            self.assertEqual(services[service]["depends_on"][dependency]["condition"], condition)

        def mounts(name):
            return {
                volume["source"]: volume.get("read_only", False)
                for volume in services[name].get("volumes", [])
            }
        self.assertEqual(
            mounts("keylo"),
            {"backend_secrets": True, "runtime_secrets": True, "install_secrets": True},
        )
        self.assertEqual(mounts("console"), {})
        self.assertEqual(set(mounts("migrate")), {"backend_secrets", "migrator_secrets"})
        for service in ("postgres", "migrate", "keylo", "console"):
            self.assertNotIn("secret_source", mounts(service))

    def test_local_images_origin_and_secret_files(self):
        services = self.render({
            "KEYLO_IMAGE": "keylo-candidate:local",
            "KEYLO_CONSOLE_IMAGE": "console-candidate:local",
            "KEYLO_CONSOLE_PORT": "18080",
        })["services"]
        self.assertEqual(services["keylo"]["image"], "keylo-candidate:local")
        self.assertEqual(services["console"]["image"], "console-candidate:local")
        self.assertEqual(services["keylo"]["pull_policy"], "never")
        self.assertEqual(services["console"]["pull_policy"], "never")
        self.assertEqual(services["console"]["environment"]["KEYLO_DOCKER_DNS"], "true")
        settings = services["keylo"]["environment"]
        self.assertEqual(settings["OIDC_PUBLIC_ISSUER"], "http://localhost:18080")
        self.assertEqual(settings["CORS_ALLOWED_ORIGINS"], settings["OIDC_PUBLIC_ISSUER"])
        self.assertIsNone(urlsplit(settings["DATABASE_URL"]).password)
        for name in ("MFA_SECRET_KEY", "DATABASE_PASSWORD", "KEYLO_INSTALLATION_CREDENTIAL"):
            self.assertNotIn(name, settings)
        self.assertTrue(settings["MFA_SECRET_KEY_FILE"].startswith("/secrets/"))
        self.assertTrue(settings["KEYLO_INSTALLATION_CREDENTIAL_FILE"].startswith("/secrets/"))


if __name__ == "__main__":
    unittest.main()
