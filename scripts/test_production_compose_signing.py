"""Regression for credential-version changes in the production signing fixture."""
import unittest
from unittest.mock import patch

import production_compose_checks as signing


class SigningFixture:
    """Model the public token lifecycle without issuing credentials or contacting services."""

    def __init__(self):
        self.enrolled = False
        self.verified = False
        self.rotated = None
        self.calls = []

    def keys(self, _base):
        keys = {"initial": "initial-public-key"}
        if self.rotated:
            keys[self.rotated] = "new-public-key"
        return keys

    def request(self, _base, path, payload=None, token=None, status=200):
        self.calls.append((path, token, status))
        if path == "/v1/admin/token":
            return {"access_token": "machine"}
        if path == "/v1/auth/register":
            return {"success": True}
        if path == "/v1/auth/token":
            if payload["client_id"].startswith("compose-fixture-"):
                return {"access_token": "ordinary"}
            if not self.enrolled:
                return {"access_token": "old"}
            if "totp_code" not in payload:
                assert status == 403
                return {"error": "mfa_required"}
            assert payload["totp_code"] == "login-code"
            return {"access_token": "login", "refresh_token": "refresh-0"}
        if path == "/v1/auth/refresh":
            if payload["refresh_token"] == "refresh-0":
                return {"access_token": "unbound-1", "refresh_token": "refresh-1"}
            assert payload["refresh_token"] == "refresh-1"
            return {"access_token": "unbound-2", "refresh_token": "refresh-2"}
        if path == "/v1/user/mfa/totp/enroll":
            return {"data": {"manual_entry_key": "seed"}}
        if path == "/v1/user/mfa/totp/verify":
            if token == "old":
                self.enrolled = True
            return {"data": {"enabled": True, "recovery_codes": ["code"] * 10}}
        if path == "/v1/user/mfa/verify":
            assert token == "unbound-1" and payload["totp_code"] == "proof-code"
            self.verified = True
            return {"data": {"method": "totp"}}
        if path == "/v1/admin/security/jwt-keys/rotate":
            expected = (403 if token == "machine" else 401 if token == "old" and self.enrolled else
                        200 if token == "unbound-1" and self.verified else 403)
            assert status == expected or isinstance(status, tuple) and expected in status
            if expected == 401:
                return {"error": "invalid_token"}
            if expected == 403:
                return {"error": "mfa_required" if self.enrolled else "mfa_enrollment_required"}
            self.rotated = payload["key_id"]
            return {"data": {"active_key_id": self.rotated}}
        raise AssertionError("Unexpected endpoint")


class ProductionSigningTests(unittest.TestCase):
    def test_enrollment_revokes_old_token_and_refresh_requires_bound_proof(self):
        fixture = SigningFixture()
        with patch.object(signing, "request", fixture.request), \
             patch.object(signing, "keys", fixture.keys), \
             patch.object(signing, "current_totp", return_value=(10, "enrollment-code")), \
             patch.object(signing, "next_totp", side_effect=[(11, "login-code"), (12, "proof-code")]), \
             patch.object(signing.uuid, "uuid4", return_value=__import__("uuid").UUID(int=1)):
            result = signing.verify_signing("unused", "machine-secret", "admin", "password", "user-password")
        self.assertEqual(result["human"], "unbound-1")
        self.assertTrue(fixture.verified)
        self.assertIsNotNone(fixture.rotated)
        self.assertIn(("/v1/admin/security/jwt-keys/rotate", "old", 401), fixture.calls)
        self.assertIn(("/v1/admin/security/jwt-keys/rotate", "unbound-2", 403), fixture.calls)


if __name__ == "__main__":
    unittest.main()
