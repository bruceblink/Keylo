#!/usr/bin/env python3
"""Compare aggregate inventory reports against the documented logical-clear outcome."""

import argparse
import json
import sys

import oauth_disposition_preflight as preflight


def reconcile(raw_before, raw_manifest, raw_after):
    review = preflight.preflight(raw_before, raw_manifest)
    after_digest, observed = preflight.check_inventory(
        raw_after, preflight.decode_json(raw_after)
    )
    # Only model the existing documented three-column logical-clear scope.
    # This does not imply that any clearing operation occurred or was approved.
    total = review["total_accounts"]
    expected = dict.fromkeys(preflight.FIELDS, 0)
    expected.update(total_accounts=total, neither_token=total)
    differences = {
        key: {"expected": expected[key], "observed": observed[key]}
        for key in sorted(preflight.FIELDS)
        if expected[key] != observed[key]
    }
    if differences:
        status = "blocked_aggregate_mismatch"
    elif review["missing_evidence_references"]:
        status = "blocked_missing_references"
    else:
        status = "aggregate_match_manual_review_required"
    return {
        "schema_version": 1,
        "scope": "legacy_upstream_user_oauth_retention",
        "comparison": "documented_three_column_logical_clear",
        "status": status,
        "execution_authorized": False,
        "disposition_verified": False,
        "aggregate_match": not differences,
        "before_inventory_sha256": review["inventory_sha256"],
        "before_evidence_manifest_sha256": review["evidence_manifest_sha256"],
        "after_inventory_sha256": after_digest,
        "before_code_revision": review["code_revision"],
        "before_potentially_affected_accounts": review["potentially_affected_accounts"],
        "missing_evidence_references": review["missing_evidence_references"],
        "differences": differences,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True, help="Original aggregate inventory JSON")
    parser.add_argument("--evidence", required=True, help="Original evidence reference manifest")
    parser.add_argument("--after", required=True, help="Aggregate inventory for comparison")
    args = parser.parse_args(argv)
    try:
        result = reconcile(preflight.load_bytes(args.before),
                           preflight.load_bytes(args.evidence),
                           preflight.load_bytes(args.after))
    except preflight.PreflightError as error:
        print(f"OAuth disposition reconciliation failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "aggregate_match_manual_review_required" else 2


if __name__ == "__main__":
    sys.exit(main())
