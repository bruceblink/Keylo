#!/usr/bin/env python3
"""Offline review packet for legacy upstream OAuth retention; never authorizes cleanup."""

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sys

from oauth_credential_inventory import FIELDS, InventoryError, validate_report

MAX_INPUT_BYTES = 64 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
GIT_SHA = re.compile(r"[0-9a-f]{40}", re.ASCII)
SNAPSHOT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", re.ASCII)
UTC_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", re.ASCII)
EVIDENCE = (
    "authorized_snapshot",
    "external_consumers_and_expiry_compatibility",
    "upstream_revocation_scope",
    "retention_backup_wal_and_logs",
    "restore_rehearsal",
    "scope_window_write_freeze_rollback_and_acceptance_approval",
)


class PreflightError(Exception):
    """Fixed diagnostic; never echo input values or file paths."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PreflightError("Duplicate JSON key")
        result[key] = value
    return result


def reject_constant(_):
    raise PreflightError("Nonstandard JSON constant")


def load_bytes(path):
    try:
        source = Path(path)
        if not source.is_file():
            raise PreflightError("Input must be a regular file")
        with source.open("rb") as handle:
            raw = handle.read(MAX_INPUT_BYTES + 1)
    except OSError:
        raise PreflightError("Input could not be read") from None
    if len(raw) > MAX_INPUT_BYTES:
        raise PreflightError("Input exceeds size limit")
    return raw


def decode_json(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_INPUT_BYTES:
        raise PreflightError("Invalid input size or type")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise PreflightError("Invalid input JSON") from None


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def check_inventory(raw, report):
    if (not isinstance(report, dict) or set(report) != FIELDS | {"schema_version"}
            or type(report["schema_version"]) is not int or report["schema_version"] != 1):
        raise PreflightError("Unsupported inventory schema")
    try:
        counts = {key: report[key] for key in FIELDS}
        checked = validate_report({"allowed": True, "counts": counts})
    except InventoryError:
        raise PreflightError("Inventory count invariants failed") from None
    return hashlib.sha256(raw).hexdigest(), checked


def preflight(raw_inventory, raw_manifest):
    report = decode_json(raw_inventory)
    manifest = decode_json(raw_manifest)
    digest, counts = check_inventory(raw_inventory, report)
    if (not isinstance(manifest, dict)
            or set(manifest) != {"schema_version", "snapshot", "evidence_sha256"}
            or type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1):
        raise PreflightError("Unsupported evidence manifest schema")
    snapshot = manifest["snapshot"]
    if (not isinstance(snapshot, dict)
            or set(snapshot) != {"id", "captured_at_utc", "code_revision", "inventory_sha256"}
            or not matches(SNAPSHOT_ID, snapshot["id"])
            or not matches(UTC_TIMESTAMP, snapshot["captured_at_utc"])
            or not matches(GIT_SHA, snapshot["code_revision"])
            or not matches(SHA256, snapshot["inventory_sha256"])):
        raise PreflightError("Invalid snapshot reference")
    try:
        datetime.strptime(snapshot["captured_at_utc"], "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise PreflightError("Invalid snapshot timestamp") from None
    if snapshot["inventory_sha256"] != digest:
        raise PreflightError("Inventory digest does not match snapshot reference")
    evidence = manifest["evidence_sha256"]
    if (not isinstance(evidence, dict) or set(evidence) != set(EVIDENCE)
            or any(value is not None and not matches(SHA256, value)
                   for value in evidence.values())):
        raise PreflightError("Invalid evidence reference set")
    missing = [name for name in EVIDENCE if evidence[name] is None]
    # The union of token-bearing rows and expiry-only rows. This is an
    # impact estimate on the supplied snapshot, not a current production count.
    impacted = counts["with_any_token"] + counts["expiry_without_token"]
    return {
        "schema_version": 1,
        "scope": "legacy_upstream_user_oauth_retention",
        "status": ("blocked_missing_references" if missing
                   else "references_present_manual_review_required"),
        "execution_authorized": False,
        "inventory_sha256": digest,
        "evidence_manifest_sha256": hashlib.sha256(raw_manifest).hexdigest(),
        "code_revision": snapshot["code_revision"],
        "total_accounts": counts["total_accounts"],
        "token_value_accounts": counts["with_any_token"],
        "expiry_metadata_accounts": counts["with_expiry"],
        "expiry_only_accounts": counts["expiry_without_token"],
        "potentially_affected_accounts": impacted,
        "missing_evidence_references": missing,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True, help="Existing aggregate inventory JSON")
    parser.add_argument("--evidence", required=True, help="Local evidence reference manifest JSON")
    args = parser.parse_args(argv)
    try:
        result = preflight(load_bytes(args.inventory), load_bytes(args.evidence))
    except PreflightError as error:
        print(f"OAuth disposition preflight failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 2 if result["missing_evidence_references"] else 0


if __name__ == "__main__":
    sys.exit(main())
