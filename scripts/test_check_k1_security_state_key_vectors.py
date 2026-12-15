"""Offline regression tests for the K1.1 encoding evidence checker."""
import copy
import json
from pathlib import Path
import unittest

from check_k1_security_state_key_vectors import key_digest, verify

FIXTURE = Path(__file__).with_name("K1_SECURITY_STATE_KEY_VECTORS.json")
if not FIXTURE.exists():
    FIXTURE = Path(__file__).resolve().parent.parent / "docs/design/fixtures/K1_SECURITY_STATE_KEY_VECTORS.json"

class KeyContractTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def test_complete_fixture(self):
        self.assertEqual(verify(self.data), {
            "offline_valid_vectors": 15, "offline_invalid_vectors": 4,
            "backend_vectors_not_executed": 10, "backend_acceptance": False,
        })

    def test_digest_tamper_rejected(self):
        self.data["valid_vectors"][0]["expected_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            verify(self.data)

    def test_missing_or_duplicate_rejected(self):
        for mutate in ("remove", "duplicate"):
            with self.subTest(mutate=mutate):
                data = copy.deepcopy(self.data)
                if mutate == "remove":
                    data["invalid_vectors"].pop()
                else:
                    data["valid_vectors"][1] = data["valid_vectors"][0]
                with self.assertRaisesRegex(ValueError, "vector id"):
                    verify(data)

    def test_unexecuted_status_cannot_be_promoted(self):
        self.data["backend_acceptance"][0]["status"] = "passed"
        with self.assertRaisesRegex(ValueError, "backend acceptance"):
            verify(self.data)

    def test_wrong_source_or_encoding_rejected(self):
        for field, value in (("source_sha", "0"*40), ("encoding", {})):
            with self.subTest(field=field):
                data = copy.deepcopy(self.data)
                data[field] = value
                with self.assertRaises(ValueError):
                    verify(data)

    def test_invalid_oauth_and_type_rejected(self):
        for bad in ("not-a-uuid", "00000000-0000-4000-8000-00000000000A", "00000000-0000-1000-8000-000000000001"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                key_digest("oauth", "keylo", bad)
        with self.assertRaises(ValueError):
            key_digest("rate", "keylo", 1)

    def test_preserve_bytes_and_domain_separation(self):
        self.assertNotEqual(key_digest("rate", "a:b", "c"), key_digest("rate", "a", "b:c"))
        self.assertNotEqual(key_digest("rate", "keylo", "alice"), key_digest("lock", "keylo", "alice"))
        self.assertNotEqual(key_digest("lock", "keylo", "alice"), key_digest("lock", "keylo", "Alice"))
        self.assertNotEqual(key_digest("lock", "keylo", "\u00e9"), key_digest("lock", "keylo", "e\u0301"))
        self.assertEqual(key_digest("rate", "keylo", "global:192.0.2.10"), self.data["valid_vectors"][0]["expected_sha256"])

if __name__ == "__main__":
    unittest.main()
