"""Offline regression tests for the K1.1 encoding evidence checker."""
import copy
import json
from pathlib import Path
import unittest

from check_k1_security_state_key_vectors import (
    CONTRACT_FIXTURE, EVIDENCE_MATRIX, key_digest, verify, verify_original_contract,
)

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

class OriginalContractTests(unittest.TestCase):
    def setUp(self):
        self.raw = CONTRACT_FIXTURE.read_bytes()
        self.matrix = EVIDENCE_MATRIX.read_text(encoding="utf-8")

    def test_all_25_vectors_classified_without_backend_claim(self):
        self.assertEqual(verify_original_contract(self.raw, self.matrix), {
            "original_contract_vectors": 25,
            "original_contract_vectors_not_executed": 25,
            "evidence_pending": 6,
            "evidence_target_difference": 4,
            "evidence_partial_only": 15,
            "original_backend_acceptance": False,
        })

    def test_frozen_expectation_mutation_rejected(self):
        data = json.loads(self.raw)
        data["cases"][0]["steps"][0]["expect"]["outcome"] = "Exhausted"
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            verify_original_contract(json.dumps(data).encode(), self.matrix)

    def test_candidate_cannot_be_promoted(self):
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            verify_original_contract(self.raw.replace(b"candidate_unexecuted", b"passed"), self.matrix)

    def test_missing_duplicate_and_unknown_evidence_rejected(self):
        row = next(line for line in self.matrix.splitlines() if line.startswith("- RATE-01："))
        for matrix in (self.matrix.replace(row, ""), self.matrix + "\n" + row,
                       self.matrix + "\n" + row.replace("RATE-01", "RATE-99")):
            with self.subTest(matrix=matrix[-100:]), self.assertRaisesRegex(ValueError, "classification"):
                verify_original_contract(self.raw, matrix)

    def test_no_evidence_promotion_or_target_difference_erasure(self):
        for old, new in (("- RATE-01：待验证", "- RATE-01：通过"),
                         ("- RATE-05：目标差异，部分实际证据 B/P", "- RATE-05：部分实际证据 P")):
            with self.subTest(old=old), self.assertRaisesRegex(ValueError, "classification"):
                verify_original_contract(self.raw, self.matrix.replace(old, new))


if __name__ == "__main__":
    unittest.main()
