from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import oauth_disposition_preflight as preflight
import oauth_disposition_reconcile as reconcile
from test_oauth_disposition_preflight import fixture


def encoded(value):
    return json.dumps(value, sort_keys=True).encode("utf-8")


def cleared(total):
    report = {"schema_version": 1, **dict.fromkeys(preflight.FIELDS, 0)}
    report.update(total_accounts=total, neither_token=total)
    return report


class DispositionReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.before, self.report, self.manifest = fixture()
        # These are synthetic references, never actual approvals.
        self.manifest["evidence_sha256"] = dict.fromkeys(preflight.EVIDENCE, "b" * 64)
        self.after = cleared(8)

    def compare(self):
        return reconcile.reconcile(self.before, encoded(self.manifest), encoded(self.after))

    def test_exact_aggregate_match_never_claims_disposition(self):
        result = self.compare()
        self.assertTrue(result["aggregate_match"])
        self.assertEqual(result["status"], "aggregate_match_manual_review_required")
        self.assertFalse(result["execution_authorized"])
        self.assertFalse(result["disposition_verified"])
        self.assertEqual(result["before_potentially_affected_accounts"], 7)
        self.assertEqual(result["differences"], {})
        self.assertEqual(result["after_inventory_sha256"],
                         hashlib.sha256(encoded(self.after)).hexdigest())

    def test_missing_references_block_even_when_aggregates_match(self):
        self.manifest["evidence_sha256"][preflight.EVIDENCE[0]] = None
        result = self.compare()
        self.assertTrue(result["aggregate_match"])
        self.assertEqual(result["status"], "blocked_missing_references")

    def test_account_count_changes_are_not_accepted(self):
        for total in (0, 7, 9):
            self.after = cleared(total)
            with self.subTest(total=total):
                result = self.compare()
                self.assertEqual(result["status"], "blocked_aggregate_mismatch")
                self.assertEqual(result["differences"]["total_accounts"],
                                 {"expected": 8, "observed": total})

    def test_expiry_only_retention_blocks(self):
        self.after.update(with_expiry=1, expiry_without_token=1)
        result = self.compare()
        self.assertFalse(result["aggregate_match"])
        self.assertEqual(set(result["differences"]), {"with_expiry", "expiry_without_token"})

    def test_remaining_empty_token_is_not_cleared(self):
        self.after.update(access_only=1, neither_token=7, with_any_token=1,
                          empty_access_token=1, with_any_empty_token=1)
        result = self.compare()
        self.assertFalse(result["aggregate_match"])
        self.assertIn("empty_access_token", result["differences"])

    def test_unchanged_mixed_report_does_not_match(self):
        self.after = self.report
        self.assertEqual(self.compare()["status"], "blocked_aggregate_mismatch")

    def test_invalid_report_or_before_digest_is_rejected(self):
        self.after["unknown"] = "synthetic-invalid"
        with self.assertRaises(preflight.PreflightError):
            self.compare()
        self.after = cleared(8)
        self.before += b" "
        with self.assertRaises(preflight.PreflightError):
            self.compare()

    def test_zero_baseline_does_not_prove_any_operation(self):
        self.before = encoded(cleared(0))
        self.manifest["snapshot"]["inventory_sha256"] = hashlib.sha256(self.before).hexdigest()
        self.after = cleared(0)
        result = self.compare()
        self.assertTrue(result["aggregate_match"])
        self.assertFalse(result["disposition_verified"])
        self.assertFalse(result["execution_authorized"])

    def test_mismatch_and_missing_references_are_both_visible(self):
        self.manifest["evidence_sha256"][preflight.EVIDENCE[0]] = None
        self.after = cleared(7)
        result = self.compare()
        self.assertEqual(result["status"], "blocked_aggregate_mismatch")
        self.assertEqual(result["missing_evidence_references"], [preflight.EVIDENCE[0]])
        self.assertIn("total_accounts", result["differences"])

    def test_after_digest_binds_exact_input_bytes(self):
        first = encoded(self.after)
        second = first + b" "
        a = reconcile.reconcile(self.before, encoded(self.manifest), first)
        b = reconcile.reconcile(self.before, encoded(self.manifest), second)
        self.assertTrue(a["aggregate_match"])
        self.assertTrue(b["aggregate_match"])
        self.assertNotEqual(a["after_inventory_sha256"], b["after_inventory_sha256"])

    def test_cli_exit_and_output_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before, manifest, after = (root / name for name in
                                        ("before.json", "manifest.json", "after.json"))
            before.write_bytes(self.before)
            manifest.write_bytes(encoded(self.manifest))
            args = ["--before", str(before), "--evidence", str(manifest),
                    "--after", str(after)]
            for expected, raw in ((0, encoded(cleared(8))),
                                  (2, encoded(cleared(7))),
                                  (1, b"invalid JSON")):
                after.write_bytes(raw)
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(reconcile.main(args), expected)
                if expected != 1:
                    self.assertFalse(json.loads(out.getvalue())["disposition_verified"])
                    self.assertEqual(err.getvalue(), "")
                else:
                    self.assertEqual(out.getvalue(), "")
                    self.assertNotIn(str(root), err.getvalue())


if __name__ == "__main__":
    unittest.main()
