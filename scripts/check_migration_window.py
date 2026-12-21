#!/usr/bin/env python3
"""Validate a controlled migration window without executing a migration."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence


UTC = timezone.utc
TAG_PATTERN = re.compile(
    r"^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
IMAGE_PATTERN = re.compile(r"^ghcr\.io/bruceblink/keylo@sha256:[0-9a-f]{64}$")
TIMESTAMP_PATTERN = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{2,127}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")

APPROVED_RELEASES = {
    "v3.0.0-rc.2": "ghcr.io/bruceblink/keylo@sha256:6396a7a5c95893b6369000491ce08ee5260d66ba659abea6312d1f09bdf033cb",
}
REQUIRED_BACKUP_KINDS = frozenset({"postgres", "redis", "secrets", "config"})
APPROVAL_SCOPE = "keylo-production-migration"
MANIFEST_KEYS = frozenset({"schema", "backup_set_id", "created_at", "verified_at", "items"})
BACKUP_ITEM_KEYS = frozenset(
    {"name", "kind", "sha256", "size_bytes", "created_at", "verified_at", "encrypted"}
)
APPROVAL_KEYS = frozenset(
    {
        "schema",
        "approval_id",
        "approved_by",
        "approved_at",
        "expires_at",
        "scope",
        "target_id",
        "tag",
        "image",
        "backup_manifest_sha256",
        "intent",
        "execute_authorized",
    }
)


class GateError(ValueError):
    """A stable, non-sensitive migration gate failure."""


def _require_mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise GateError(f"{label} must be an object")
    return value


def _require_exact_keys(value: Mapping[str, Any], expected: frozenset[str], label: str) -> None:
    if set(value) != expected:
        raise GateError(f"{label} has an invalid field set")


def _identifier(value: Any, label: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER_PATTERN.fullmatch(value):
        raise GateError(f"{label} is invalid")
    return value


def parse_utc(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not TIMESTAMP_PATTERN.fullmatch(value):
        raise GateError(f"{label} must be an ISO-8601 UTC timestamp ending in Z")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as error:
        raise GateError(f"{label} is not a valid UTC timestamp") from error


def format_utc(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256(value: Any, label: str) -> str:
    if not isinstance(value, str) or not SHA256_PATTERN.fullmatch(value):
        raise GateError(f"{label} must be a lowercase SHA-256 value")
    return value


def _load_json(path: str, label: str) -> Any:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as error:
        raise GateError(f"{label} is unavailable") from error
    try:
        return json.loads(text)
    except json.JSONDecodeError as error:
        raise GateError(f"{label} is invalid JSON") from error


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def _manifest_digest(manifest: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(manifest)).hexdigest()


def validate_release(tag: str, image: str) -> tuple[str, str]:
    if not isinstance(tag, str) or not TAG_PATTERN.fullmatch(tag):
        raise GateError("tag is not a valid release tag")
    if not isinstance(image, str) or not IMAGE_PATTERN.fullmatch(image):
        raise GateError("image must be a lower-case digest-pinned GHCR reference")
    expected = APPROVED_RELEASES.get(tag)
    if expected is None or expected != image:
        raise GateError("tag and image do not match the approved release digest")
    return tag, image


def validate_backup_manifest(
    value: Any, *, window_start: datetime
) -> tuple[dict[str, Any], str]:
    manifest = _require_mapping(value, "backup manifest")
    _require_exact_keys(manifest, MANIFEST_KEYS, "backup manifest")
    if manifest["schema"] != 1:
        raise GateError("backup manifest schema is unsupported")
    backup_set_id = _identifier(manifest["backup_set_id"], "backup set id")
    created_at = parse_utc(manifest["created_at"], "backup manifest created_at")
    verified_at = parse_utc(manifest["verified_at"], "backup manifest verified_at")
    if created_at > verified_at or verified_at > window_start:
        raise GateError("backup manifest timestamps are outside the migration window")
    items = manifest["items"]
    if not isinstance(items, list) or not items:
        raise GateError("backup manifest items must be a non-empty list")
    normalized_items: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    seen_kinds: set[str] = set()
    for index, raw_item in enumerate(items):
        item = _require_mapping(raw_item, f"backup item {index}")
        _require_exact_keys(item, BACKUP_ITEM_KEYS, f"backup item {index}")
        name = _identifier(item["name"], f"backup item {index} name")
        kind = _identifier(item["kind"], f"backup item {index} kind")
        if name in seen_names:
            raise GateError("backup manifest contains duplicate item names")
        seen_names.add(name)
        seen_kinds.add(kind)
        digest = _sha256(item["sha256"], f"backup item {index} sha256")
        size_bytes = item["size_bytes"]
        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes <= 0:
            raise GateError(f"backup item {index} size_bytes is invalid")
        item_created = parse_utc(item["created_at"], f"backup item {index} created_at")
        item_verified = parse_utc(item["verified_at"], f"backup item {index} verified_at")
        if item_created > item_verified or item_verified > window_start:
            raise GateError(f"backup item {index} timestamps are outside the migration window")
        if item_verified > verified_at or not isinstance(item["encrypted"], bool):
            raise GateError(f"backup item {index} verification metadata is invalid")
        if not item["encrypted"]:
            raise GateError(f"backup item {index} must be encrypted")
        normalized_items.append(
            {
                "name": name,
                "kind": kind,
                "sha256": digest,
                "size_bytes": size_bytes,
                "created_at": format_utc(item_created),
                "verified_at": format_utc(item_verified),
                "encrypted": True,
            }
        )
    if missing := REQUIRED_BACKUP_KINDS - seen_kinds:
        raise GateError("backup manifest is missing a required backup kind")
    normalized = {
        "schema": 1,
        "backup_set_id": backup_set_id,
        "created_at": format_utc(created_at),
        "verified_at": format_utc(verified_at),
        "items": sorted(normalized_items, key=lambda item: item["name"]),
    }
    return normalized, _manifest_digest(normalized)


def validate_approval(
    value: Any,
    *,
    tag: str,
    image: str,
    target_id: str,
    manifest_digest: str,
    intent: str,
    window_start: datetime,
    window_end: datetime,
    now: datetime,
) -> dict[str, Any]:
    approval = _require_mapping(value, "approval record")
    _require_exact_keys(approval, APPROVAL_KEYS, "approval record")
    if approval["schema"] != 1:
        raise GateError("approval record schema is unsupported")
    approval_id = _identifier(approval["approval_id"], "approval id")
    approved_by = _identifier(approval["approved_by"], "approved by")
    if approval["scope"] != APPROVAL_SCOPE:
        raise GateError("approval scope is invalid")
    if approval["target_id"] != target_id or approval["tag"] != tag or approval["image"] != image:
        raise GateError("approval record does not match the migration target or release")
    if _sha256(approval["backup_manifest_sha256"], "approval backup manifest sha256") != manifest_digest:
        raise GateError("approval record does not match the backup manifest")
    approval_intent = approval["intent"]
    if approval_intent not in {"dry-run", "execute"} or approval_intent != intent:
        raise GateError("approval intent does not match the requested intent")
    if not isinstance(approval["execute_authorized"], bool):
        raise GateError("approval execute authorization is invalid")
    if approval_intent == "execute" and not approval["execute_authorized"]:
        raise GateError("execute intent requires explicit authorization")
    if approval_intent == "dry-run" and approval["execute_authorized"]:
        raise GateError("dry-run cannot carry execute authorization")
    approved_at = parse_utc(approval["approved_at"], "approval approved_at")
    expires_at = parse_utc(approval["expires_at"], "approval expires_at")
    if approved_at > now or approved_at > window_start or expires_at < window_end:
        raise GateError("approval record is outside the migration window")
    return {
        "schema": 1,
        "approval_id": approval_id,
        "approved_by": approved_by,
        "approved_at": format_utc(approved_at),
        "expires_at": format_utc(expires_at),
        "scope": APPROVAL_SCOPE,
        "intent": approval_intent,
        "execute_authorized": approval["execute_authorized"],
    }


def run_gate(
    *,
    tag: str,
    image: str,
    target_id: str,
    window_start: str,
    window_end: str,
    backup_manifest_path: str,
    recovery_point: str,
    rollback_target: str,
    approval_path: str,
    intent: str = "dry-run",
    now: str | None = None,
) -> dict[str, Any]:
    validate_release(tag, image)
    target_id = _identifier(target_id, "migration target id")
    recovery_point = _identifier(recovery_point, "recovery point")
    rollback_target = _identifier(rollback_target, "rollback target")
    if intent not in {"dry-run", "execute"}:
        raise GateError("intent must be dry-run or execute")
    start = parse_utc(window_start, "window start")
    end = parse_utc(window_end, "window end")
    if start >= end:
        raise GateError("migration window start must be before window end")
    current = (
        parse_utc(now, "evaluation time")
        if now is not None
        else datetime.now(UTC).replace(microsecond=0)
    )
    if current > end:
        raise GateError("migration window has expired")
    manifest, manifest_digest = validate_backup_manifest(
        _load_json(backup_manifest_path, "backup manifest"), window_start=start
    )
    approval = validate_approval(
        _load_json(approval_path, "approval record"),
        tag=tag,
        image=image,
        target_id=target_id,
        manifest_digest=manifest_digest,
        intent=intent,
        window_start=start,
        window_end=end,
        now=current,
    )
    return {
        "result": "passed",
        "scope": "controlled-migration-window-gate",
        "intent": intent,
        "execution_authorized": intent == "execute",
        "execution_performed": False,
        "tag": tag,
        "image": image,
        "target_id": target_id,
        "window": {"start": format_utc(start), "end": format_utc(end)},
        "backup": {
            "set_id": manifest["backup_set_id"],
            "manifest_sha256": manifest_digest,
            "items": manifest["items"],
        },
        "recovery_point": recovery_point,
        "rollback_target": rollback_target,
        "approval": approval,
        "boundary": "gate report only; no production connection, deployment or data migration",
    }


def _write_report(path: str | None, report: Mapping[str, Any]) -> None:
    if path is None:
        return
    try:
        with open(path, "x", encoding="utf-8") as output:
            json.dump(report, output, ensure_ascii=False, sort_keys=True, indent=2)
            output.write("\n")
    except OSError as error:
        raise GateError(f"cannot write migration gate report: {type(error).__name__}") from error


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--target-id", required=True)
    parser.add_argument("--window-start", required=True)
    parser.add_argument("--window-end", required=True)
    parser.add_argument("--backup-manifest", required=True)
    parser.add_argument("--recovery-point", required=True)
    parser.add_argument("--rollback-target", required=True)
    parser.add_argument("--approval-record", required=True)
    parser.add_argument("--intent", choices=("dry-run", "execute"), default="dry-run")
    parser.add_argument("--now")
    parser.add_argument("--json", dest="report_path")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = run_gate(
            tag=args.tag,
            image=args.image,
            target_id=args.target_id,
            window_start=args.window_start,
            window_end=args.window_end,
            backup_manifest_path=args.backup_manifest,
            recovery_point=args.recovery_point,
            rollback_target=args.rollback_target,
            approval_path=args.approval_record,
            intent=args.intent,
            now=args.now,
        )
        _write_report(args.report_path, report)
    except (GateError, ValueError) as error:
        print(f"migration window gate failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
