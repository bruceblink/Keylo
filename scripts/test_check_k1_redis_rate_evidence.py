"""Regression tests for the K1.1 per-vector execution evidence checker."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from check_k1_redis_rate_evidence import (
    ALL_IDS,
    LOCK_IDS,
    OAUTH_IDS,
    RATE_IDS,
    _OAUTH_TEST_NAMES,
    _oauth_arguments,
    parse_integration_log,
    parse_oauth_log,
    verify_files,
)


def integration_log(vector_ids: tuple[str, ...] = (*RATE_IDS, *LOCK_IDS)) -> str:
    starts = []
    for vector_id in vector_ids:
        family, index = vector_id.split("-")
        starts.append(f"test {family.lower()}{index}_baseline ...")
    return "\n".join(
        (
            "running 17 tests",
            *starts,
            "test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; "
            "0 filtered out; finished in 0.01s",
        )
    )


def oauth_log(vector_id: str) -> str:
    return "\n".join(
        (
            "running 1 test",
            f"test {_OAUTH_TEST_NAMES[vector_id]} ...",
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
            "223 filtered out; finished in 0.01s",
        )
    )


class IntegrationEvidenceTests(unittest.TestCase):
    def test_all_rate_and_lock_vectors_are_required_once(self):
        result = parse_integration_log(integration_log())
        self.assertEqual(result["tests"], 17)
        self.assertEqual(set(result["vector_ids"]), set((*RATE_IDS, *LOCK_IDS)))

    def test_missing_vector_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "expected 17 integration test starts"):
            parse_integration_log(integration_log((*RATE_IDS, *LOCK_IDS[:-1])))

    def test_duplicate_vector_is_rejected(self):
        ids = (*RATE_IDS, *LOCK_IDS[:-1], "LOCK-07")
        with self.assertRaisesRegex(ValueError, "duplicate integration vector"):
            parse_integration_log(integration_log(ids))

    def test_unknown_vector_is_rejected(self):
        ids = (*RATE_IDS[:-1], "RATE-10", *LOCK_IDS)
        with self.assertRaisesRegex(ValueError, "integration vector mismatch"):
            parse_integration_log(integration_log(ids))

    def test_nonzero_result_is_rejected(self):
        text = integration_log().replace("17 passed; 0 failed", "16 passed; 1 failed")
        with self.assertRaisesRegex(ValueError, "unexpected test result"):
            parse_integration_log(text)

    def test_ansi_output_is_accepted(self):
        result = parse_integration_log(integration_log().replace("test rate", "\x1b[32mtest rate"))
        self.assertEqual(result["tests"], 17)


class OAuthEvidenceTests(unittest.TestCase):
    def test_each_exact_oauth_filter_is_required(self):
        for vector_id in OAUTH_IDS:
            result = parse_oauth_log(oauth_log(vector_id), vector_id)
            self.assertEqual(result["vector_ids"], [vector_id])

    def test_wrong_oauth_filter_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "expected one test"):
            parse_oauth_log(oauth_log("OAUTH-02"), "OAUTH-01")

    def test_oauth_result_failure_is_rejected(self):
        text = oauth_log("OAUTH-01").replace("1 passed; 0 failed", "0 passed; 1 failed")
        with self.assertRaisesRegex(ValueError, "unexpected test result"):
            parse_oauth_log(text, "OAUTH-01")

    def test_oauth_argument_set_is_exact(self):
        values = [f"{vector_id}=/tmp/{vector_id}.log" for vector_id in OAUTH_IDS]
        self.assertEqual(set(_oauth_arguments(values)), set(OAUTH_IDS))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            _oauth_arguments(values + [values[0]])
        with self.assertRaisesRegex(ValueError, "set mismatch"):
            _oauth_arguments(values[:-1])


class CompleteEvidenceTests(unittest.TestCase):
    def test_complete_file_set_reports_all_25_vectors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            integration = root / "integration.log"
            integration.write_text(integration_log(), encoding="utf-8")
            oauth_paths = {}
            for vector_id in OAUTH_IDS:
                path = root / f"{vector_id}.log"
                path.write_text(oauth_log(vector_id), encoding="utf-8")
                oauth_paths[vector_id] = path
            result = verify_files(integration, oauth_paths)
            self.assertEqual(result["executed_legacy_vectors"], 25)
            self.assertEqual(result["integration_tests"], 17)
            self.assertEqual(result["oauth_tests"], 8)
            self.assertEqual(set(result["vector_ids"]), ALL_IDS)


if __name__ == "__main__":
    unittest.main()
