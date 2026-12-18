#!/usr/bin/env python3
"""Validate the repository's external-consumer inventory boundary."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "docs/design/fixtures/KEYLO_EXTERNAL_CONSUMER_MANIFEST.json"
ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]+[a-z0-9]$")
KINDS = {
    "first_party_web",
    "reference_external_rp",
    "external_admin_web",
    "external_parallel_backend",
    "external_active_consumer",
    "external_inventory_gap",
}
STATUSES = {
    "tracked_source_reviewed",
    "external_repo_reference",
    "unresolved_external_inventory",
}
EVIDENCE_LEVELS = {
    "source_static",
    "source_static_and_local_runtime",
    "external_source_reference",
    "unknown",
}


def fail(message: str) -> None:
    raise ValueError(message)


def validate_string_list(value: object, label: str, *, allow_empty: bool = False) -> list[str]:
    if not isinstance(value, list) or (not allow_empty and not value):
        fail(f"{label} must be a non-empty list")
    if any(not isinstance(item, str) or not item.strip() for item in value):
        fail(f"{label} must contain non-empty strings")
    return value


def validate_consumer(consumer: object, seen: set[str]) -> dict[str, object]:
    if not isinstance(consumer, dict):
        fail("consumer entries must be objects")
    required = {"id", "kind", "stage", "status", "evidence_level", "source_paths",
                "contracts", "unverified_boundaries", "requires_approval"}
    missing = sorted(required - consumer.keys())
    if missing:
        fail(f"consumer is missing fields: {','.join(missing)}")
    identifier = consumer["id"]
    if not isinstance(identifier, str) or not ID_PATTERN.fullmatch(identifier):
        fail("consumer id is not a stable kebab-case identifier")
    if identifier in seen:
        fail(f"duplicate consumer id: {identifier}")
    seen.add(identifier)

    kind = consumer["kind"]
    if kind not in KINDS:
        fail(f"unsupported consumer kind: {kind}")
    status = consumer["status"]
    if status not in STATUSES:
        fail(f"unsupported consumer status: {status}")
    evidence_level = consumer["evidence_level"]
    if evidence_level not in EVIDENCE_LEVELS:
        fail(f"unsupported evidence level: {evidence_level}")
    stages = validate_string_list(consumer["stage"], f"{identifier}.stage")
    if any(not re.fullmatch(r"K(?:[0-9]|10|11|1\.[1-5])", stage) for stage in stages):
        fail(f"{identifier}.stage contains an invalid stage")
    source_paths = validate_string_list(
        consumer["source_paths"], f"{identifier}.source_paths", allow_empty=True
    )
    validate_string_list(consumer["contracts"], f"{identifier}.contracts", allow_empty=True)
    validate_string_list(consumer["unverified_boundaries"], f"{identifier}.unverified_boundaries")
    requires_approval = consumer["requires_approval"]
    if not isinstance(requires_approval, bool):
        fail(f"{identifier}.requires_approval must be boolean")

    if status == "tracked_source_reviewed":
        for source_path in source_paths:
            if not (ROOT / source_path).exists():
                fail(f"{identifier} tracked source path does not exist: {source_path}")
        if evidence_level not in {"source_static", "source_static_and_local_runtime"}:
            fail(f"{identifier} tracked source has an external evidence level")
        if requires_approval:
            fail(f"{identifier} tracked source cannot require production approval")
    elif status == "external_repo_reference":
        if not consumer.get("repository") or not consumer.get("source_commit"):
            fail(f"{identifier} external reference requires repository and source_commit")
        if evidence_level != "external_source_reference":
            fail(f"{identifier} external reference has an invalid evidence level")
    elif status == "unresolved_external_inventory":
        if source_paths or evidence_level != "unknown" or not requires_approval:
            fail(f"{identifier} unresolved inventory must remain explicitly unverified")
    return consumer


def load_manifest(path: Path) -> dict[str, object]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read manifest: {error}")
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        fail("manifest schema_version must be 1")
    if data.get("repository") != "bruceblink/Keylo":
        fail("manifest repository must identify bruceblink/Keylo")
    consumers = data.get("consumers")
    if not isinstance(consumers, list) or not consumers:
        fail("manifest consumers must be a non-empty list")
    seen: set[str] = set()
    for consumer in consumers:
        validate_consumer(consumer, seen)
    if "unknown-production-consumers" not in seen:
        fail("manifest must retain the unresolved production inventory entry")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = parser.parse_args()
    data = load_manifest(args.manifest)
    consumers = data["consumers"]
    summary = {
        "passed": True,
        "consumer_count": len(consumers),
        "tracked_source_count": sum(item["status"] == "tracked_source_reviewed" for item in consumers),
        "external_reference_count": sum(item["status"] == "external_repo_reference" for item in consumers),
        "unresolved_inventory_count": sum(item["status"] == "unresolved_external_inventory" for item in consumers),
    }
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ValueError as error:
        print(f"K1 external consumer audit failed: {error}")
        raise SystemExit(1) from None
