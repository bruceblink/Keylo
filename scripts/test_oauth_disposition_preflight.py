from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import oauth_disposition_preflight as preflight
from test_oauth_credential_inventory import payload


def fixture():
    report = {"schema_version": 1, **payload()["counts"]}
    raw = json.dumps(report, sort_keys=True).encode("utf-8")
    manifest = {
        "schema_version": 1,
        "snapshot": {
            "id": "synthetic-snapshot",
            "captured_at_utc": "2026-12-13T00:00:00Z",
            "code_revision": "a" * 40,
            "inventory_sha256": hashlib.sha256(raw).hexdigest(),
        },
        "evidence_sha256": dict.fromkeys(preflight.EVIDENCE),
    }
    return raw, report, manifest


class DispositionPreflightTests(unittest.TestCase):
    def test_impact_counts_include_expiry_only_without_double_counting(self):
        raw, report, manifest = fixture()
        result = preflight.preflight(raw, json.dumps(manifest).encode("utf-8"))
        self.assertEqual(result["potentially_affected_accounts"], 7)
        self.assertEqual(result["token_value_accounts"], 6)
        self.assertEqual(result["expiry_metadata_accounts"], 4)
        self.assertEqual(result["expiry_only_accounts"], 1)
        self.assertEqual(result["missing_evidence_references"], list(preflight.EVIDENCE))
        self.assertFalse(result["execution_authorized"])

    def test_all_references_never_authorize_cleanup(self):
        raw, report, manifest = fixture()
        manifest["evidence_sha256"] = dict.fromkeys(preflight.EVIDENCE, "b" * 64)
        result = preflight.preflight(raw, json.dumps(manifest).encode("utf-8"))
        self.assertEqual(result["status"], "references_present_manual_review_required")
        self.assertEqual(result["missing_evidence_references"], [])
        self.assertFalse(result["execution_authorized"])
        self.assertNotIn("evidence_sha256", result)
        self.assertNotIn("id", result)

    def test_manifest_digest_binds_exact_bytes(self):
        raw, _, manifest = fixture()
        first = json.dumps(manifest).encode("utf-8")
        second = first + b" "
        result = preflight.preflight(raw, first)
        self.assertEqual(result["evidence_manifest_sha256"], hashlib.sha256(first).hexdigest())
        self.assertNotEqual(result["evidence_manifest_sha256"],
                            preflight.preflight(raw, second)["evidence_manifest_sha256"])

    def test_partial_references_are_not_complete(self):
        raw, _, manifest = fixture()
        manifest["evidence_sha256"][preflight.EVIDENCE[0]] = "b" * 64
        result = preflight.preflight(raw, json.dumps(manifest).encode("utf-8"))
        self.assertEqual(result["missing_evidence_references"], list(preflight.EVIDENCE[1:]))
        self.assertFalse(result["execution_authorized"])

    def test_zero_inventory_is_still_blocked_without_evidence(self):
        _, report, manifest = fixture()
        report.update(dict.fromkeys(preflight.FIELDS, 0))
        raw = json.dumps(report).encode()
        manifest["snapshot"]["inventory_sha256"] = hashlib.sha256(raw).hexdigest()
        result = preflight.preflight(raw, json.dumps(manifest).encode("utf-8"))
        self.assertEqual(result["potentially_affected_accounts"], 0)
        self.assertEqual(result["status"], "blocked_missing_references")

    def test_inventory_digest_binds_exact_bytes(self):
        raw, report, manifest = fixture()
        with self.assertRaisesRegex(preflight.PreflightError, "digest does not match"):
            preflight.preflight(raw + b" ", json.dumps(manifest).encode("utf-8"))

    def test_reject_invalid_inventory_and_schema(self):
        for field, value in (("schema_version", True), ("schema_version", 2),
                             ("total_accounts", 9), ("with_expiry", -1),
                             ("unexpected_field", "synthetic-secret")):
            raw, report, manifest = fixture()
            report[field] = value
            raw = json.dumps(report).encode()
            manifest["snapshot"]["inventory_sha256"] = hashlib.sha256(raw).hexdigest()
            with self.subTest(field=field, value=value), self.assertRaises(preflight.PreflightError) as error:
                preflight.preflight(raw, json.dumps(manifest).encode("utf-8"))
            self.assertNotIn("synthetic-secret", str(error.exception))

    def test_reject_invalid_snapshot_metadata(self):
        for field, value in (("captured_at_utc", "2026-02-30T00:00:00Z"),
                             ("captured_at_utc", "2026-12-13"),
                             ("code_revision", "main"), ("id", "../snapshot"),
                             ("inventory_sha256", "x" * 64)):
            raw, report, manifest = fixture()
            manifest["snapshot"][field] = value
            with self.subTest(field=field), self.assertRaises(preflight.PreflightError):
                preflight.preflight(raw, json.dumps(manifest).encode("utf-8"))

    def test_reject_missing_or_unknown_evidence_keys_and_bad_digests(self):
        for mutation in ("missing", "extra", "invalid"):
            raw, report, manifest = fixture()
            evidence = manifest["evidence_sha256"]
            if mutation == "missing":
                evidence.pop(preflight.EVIDENCE[0])
            elif mutation == "extra":
                evidence["unrelated"] = "a" * 64
            else:
                evidence[preflight.EVIDENCE[0]] = "synthetic-secret"
            with self.subTest(mutation=mutation), self.assertRaises(preflight.PreflightError):
                preflight.preflight(raw, json.dumps(manifest).encode("utf-8"))

    def test_cli_exit_and_output_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw, report, manifest = fixture()
            inventory_path, manifest_path = root / "inventory.json", root / "manifest.json"
            inventory_path.write_bytes(raw)
            args = ["--inventory", str(inventory_path), "--evidence", str(manifest_path)]
            for complete, expected in ((False, 2), (True, 0)):
                if complete:
                    manifest["evidence_sha256"] = dict.fromkeys(preflight.EVIDENCE, "b" * 64)
                manifest_path.write_text(json.dumps(manifest))
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(preflight.main(args), expected)
                self.assertFalse(json.loads(out.getvalue())["execution_authorized"])
                self.assertEqual(err.getvalue(), "")
            manifest_path.write_text('{"schema_version":1,"schema_version":1}')
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(preflight.main(args), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn(str(manifest_path), err.getvalue())

    def test_non_file_input_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            for path in (Path(tmp), Path(tmp) / "missing"):
                with self.subTest(path=path), self.assertRaises(preflight.PreflightError):
                    preflight.load_bytes(path)

    def test_read_rejects_nonstandard_or_oversized_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data.json"
            for raw in (b'{"value":NaN}', b'\xff', b" " * (preflight.MAX_INPUT_BYTES + 1)):
                path.write_bytes(raw)
                with self.subTest(size=len(raw)), self.assertRaises(preflight.PreflightError):
                    preflight.decode_json(preflight.load_bytes(path))


if __name__ == "__main__":
    unittest.main()
