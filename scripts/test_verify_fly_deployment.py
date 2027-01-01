#!/usr/bin/env python3
"""Regression checks for Fly deployment acceptance responses."""

import tomllib
import unittest
from pathlib import Path

from verify_fly_deployment import ORIGIN, verify_addresses, verify_machine, verify_responses

INDEX = "sha256:" + "a" * 64
PLATFORM = "sha256:" + "b" * 64


def responses(installed=False):
    health = (200, {"status": "ok", "service": "keylo"})
    checks = {"database": "ok", "setup": {"completed": installed}}
    if installed:
        readiness = (200, {"status": "ok", "service": "keylo", "checks": checks})
    else:
        readiness = (503, {"error_code": "setup_incomplete", "service": "keylo", "checks": checks})
    bootstrap = (200, {
        "mode": "saas-platform", "public_url": ORIGIN,
        "mfa_setup_available": True, "mfa_setup_required": True,
        "installation": "ready" if installed else "setup_required",
    })
    return health, readiness, bootstrap


class FlyDeploymentVerificationTest(unittest.TestCase):
    def test_resend_https_uses_fly_secret_without_smtp_credentials(self):
        with (Path(__file__).resolve().parents[1] / "fly.toml").open("rb") as source:
            config = tomllib.load(source)
        env = config["env"]
        self.assertEqual(env["MAIL_PROVIDER"], "resend")
        self.assertEqual(env["RESEND_FROM"], "Keylo <no-reply@accounts.likanug.top>")
        self.assertEqual(env["RESEND_API_URL"], "https://api.resend.com/emails")
        self.assertNotIn("ACCOUNT_EMAIL_ENABLED", env)
        self.assertNotIn("RESEND_API_KEY", env)
        self.assertFalse(any(name.startswith("SMTP_") for name in env))
        self.assertNotIn("RESEND_API_KEY", [entry["secret_name"] for entry in config["files"]])

    def test_public_ipv6_only(self):
        verify_addresses([{"Address": "2a09:8280:1::27a:6c9f:0"}])
        for addresses in ([], [{"Address": "fd00::1"}], [
            {"Address": "2a09:8280:1::27a:6c9f:0"}, {"Address": "66.241.124.175"},
        ]):
            with self.subTest(addresses=addresses), self.assertRaises(ValueError):
                verify_addresses(addresses)

    def test_machine_requires_matching_digest_and_passing_checks(self):
        machine = {"id": "abc123", "state": "started", "image_ref": {"digest": PLATFORM},
                   "checks": [{"status": "passing"}]}
        self.assertEqual(verify_machine([machine], INDEX, PLATFORM), "abc123")
        machine["image_ref"]["digest"] = INDEX
        self.assertEqual(verify_machine([machine], INDEX, PLATFORM), "abc123")
        machine["image_ref"]["digest"] = "sha256:" + "c" * 64
        with self.assertRaises(ValueError):
            verify_machine([machine], INDEX, PLATFORM)
        machine["image_ref"]["digest"] = PLATFORM
        machine["checks"][0]["status"] = "critical"
        with self.assertRaises(ValueError):
            verify_machine([machine], INDEX, PLATFORM)
        with self.assertRaises(ValueError):
            verify_machine([machine, machine], INDEX, PLATFORM)

    def test_pending_and_completed_installation(self):
        self.assertEqual(verify_responses(*responses()), "pending")
        self.assertEqual(verify_responses(*responses(installed=True)), "completed")

    def test_database_mfa_and_installation_must_agree(self):
        health, readiness, bootstrap = responses()
        readiness[1]["checks"]["database"] = "missing"
        with self.assertRaises(ValueError):
            verify_responses(health, readiness, bootstrap)
        health, readiness, bootstrap = responses()
        bootstrap[1]["mfa_setup_required"] = False
        with self.assertRaises(ValueError):
            verify_responses(health, readiness, bootstrap)
        health, readiness, bootstrap = responses()
        bootstrap[1]["installation"] = "ready"
        with self.assertRaises(ValueError):
            verify_responses(health, readiness, bootstrap)


if __name__ == "__main__":
    unittest.main()
