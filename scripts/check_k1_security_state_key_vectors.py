#!/usr/bin/env python3
"""Offline K1.1 key-codec vector validator; never a real backend acceptance test."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import re
import uuid

TAG = b"keylo/security-state-key/v1\0"
FAMILY_TAG = {"rate": 1, "lock": 2, "oauth": 3}
SOURCE = "43b96131ae185ec8b3124c9529afe6575217e568"
DEFAULT = Path(__file__).resolve().parent.parent / "docs/design/fixtures/K1_SECURITY_STATE_KEY_VECTORS.json"

def key_digest(family: str, namespace: str, logical_key: str) -> str:
    if not isinstance(family, str) or family not in FAMILY_TAG:
        raise ValueError("unknown family")
    if not isinstance(namespace, str) or not isinstance(logical_key, str):
        raise ValueError("key inputs must be strings")
    if family == "oauth":
        try:
            state = uuid.UUID(logical_key)
        except ValueError as exc:
            raise ValueError("invalid OAuth state") from exc
        # Match the canonical spelling and version nibble; the existing Rust
        # canonical_oauth_state validator remains authoritative at the adapter.
        if state.hex[12] != "4" or str(state) != logical_key:
            raise ValueError("noncanonical OAuth state")
    digest = hashlib.sha256(TAG + bytes([FAMILY_TAG[family]]))
    for value in (namespace, logical_key):
        encoded = value.encode("utf-8", errors="strict")
        if len(encoded) > 0xFFFFFFFF:
            raise ValueError("key input length exceeds encoding")
        digest.update(struct.pack(">I", len(encoded)))
        digest.update(encoded)
    return digest.hexdigest()

def verify(data: dict) -> dict:
    if data.get("schema_version") != 1 or data.get("status") != "candidate_offline_encoding_only" or data.get("source_sha") != SOURCE:
        raise ValueError("unexpected vector identity or evidence status")
    if data.get("encoding") != {
        "tag_ascii": "keylo/security-state-key/v1",
        "tag_terminator_hex": "00",
        "family_tags": FAMILY_TAG,
        "length": "unsigned_32_bit_big_endian_UTF8_byte_count",
        "output": "32_byte_SHA_256",
    }:
        raise ValueError("encoding declaration mismatch")
    valid, invalid, backend = (data[name] for name in ("valid_vectors", "invalid_vectors", "backend_acceptance"))
    expected_ids = {f"KEY-{index:02}" for index in range(1, 16)}
    invalid_ids = {f"KEY-I{index:02}" for index in range(1, 5)}
    backend_ids = {"BUDGET-01", "BUDGET-02", "ROLE-01", "ROLE-02", "CLEAN-01", "CLEAN-02", "CLEAN-03", "CLEAN-04", "MIGRATE-01", "POLICY-01"}
    for cases, ids in ((valid, expected_ids), (invalid, invalid_ids), (backend, backend_ids)):
        if len(cases) != len(ids) or {case["id"] for case in cases} != ids:
            raise ValueError("missing, duplicated or unexpected vector id")
    observed = set()
    for case in valid:
        result = key_digest(case["family"], case["namespace"], case["logical_key"])
        if result != case["expected_sha256"]:
            raise ValueError(f"{case['id']}: digest mismatch")
        if result in observed:
            raise ValueError(f"{case['id']}: distinct fixture unexpectedly aliases")
        observed.add(result)
    for case in invalid:
        try:
            key_digest(case["family"], case["namespace"], case["logical_key"])
        except (ValueError, UnicodeError):
            continue
        raise ValueError(f"{case['id']}: invalid input accepted")
    for case in backend:
        if case["status"] != "not_executed" or case["stage"] not in {"K1.2", "K1.3", "K1.5"} or not case["scenario"] or not case["expect"]:
            raise ValueError(f"{case['id']}: real backend acceptance not established")
    return {"offline_valid_vectors": len(valid), "offline_invalid_vectors": len(invalid),
            "backend_vectors_not_executed": len(backend), "backend_acceptance": False}


# Pin the accepted historical contract bytes, not a freshly generated digest.
# A deliberate fixture revision requires a separate contract review.
CONTRACT_FIXTURE = DEFAULT.with_name("K1_SECURITY_STATE_VECTORS.json")
EVIDENCE_MATRIX = DEFAULT.parent.parent / "KEYLO_K1_REDIS_EVIDENCE_MATRIX.md"
CONTRACT_SHA256 = "3d62c2a5e4b47037588d8f08146fa0c0c63f313464071eb0532bf44369af75d7"
CONTRACT_BASELINE = "55b7ea758d1892a84533fc4485d16e11a7ebec2f"
CONTRACT_IDS = {
    f"{family}-{index:02d}"
    for family, count in (("RATE", 9), ("LOCK", 8), ("OAUTH", 8))
    for index in range(1, count + 1)
}
PENDING = {"RATE-01", "RATE-02", "RATE-03", "RATE-04", "RATE-07", "RATE-09"}
TARGET_DIFFERENCE = {"RATE-05", "RATE-06", "LOCK-05", "OAUTH-07"}


def verify_original_contract(raw: bytes, matrix: str) -> dict:
    """Validate frozen input and evidence coverage, never backend execution."""
    if hashlib.sha256(raw).hexdigest() != CONTRACT_SHA256:
        raise ValueError("original contract digest mismatch; separate review required")
    data = json.loads(raw)
    if (data.get("schema_version") != 1 or data.get("status") != "candidate_unexecuted"
            or data.get("baseline_sha") != CONTRACT_BASELINE or data.get("time_unit") != "unix_seconds"):
        raise ValueError("original contract identity or status mismatch")
    ids = [case["id"] for case in data["cases"]]
    if len(ids) != len(CONTRACT_IDS) or set(ids) != CONTRACT_IDS:
        raise ValueError("original contract ids mismatch")
    observed = {}
    for line in matrix.splitlines():
        # Only classification entries, not arbitrary mentions in prose.
        match = re.match(r"^- ((?:RATE|LOCK|OAUTH)-[0-9]+)：([^。]+)。", line)
        if not match:
            continue
        case_id, label = match.groups()
        if case_id not in CONTRACT_IDS or case_id in observed:
            raise ValueError(f"{case_id}: unexpected or duplicate evidence classification")
        if case_id in PENDING:
            expected = "待验证"
        elif case_id == "RATE-05":
            expected = "目标差异，部分实际证据 B/P"
        elif case_id in TARGET_DIFFERENCE:
            expected = "目标差异"
        elif case_id in {"RATE-08", "LOCK-01"}:
            expected = "部分实际证据 P/B"
        else:
            expected = "部分实际证据 P"
        if label != expected:
            raise ValueError(f"{case_id}: unexpected evidence classification")
        observed[case_id] = label
    if set(observed) != CONTRACT_IDS:
        raise ValueError("missing evidence classification")
    return {
        "original_contract_vectors": len(ids),
        "original_contract_vectors_not_executed": len(ids),
        "evidence_pending": len(PENDING),
        "evidence_target_difference": len(TARGET_DIFFERENCE),
        "evidence_partial_only": len(ids) - len(PENDING) - len(TARGET_DIFFERENCE),
        "original_backend_acceptance": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", nargs="?", type=Path, default=DEFAULT)
    args = parser.parse_args()
    result = verify(json.loads(args.fixture.read_text(encoding="utf-8")))
    result.update(verify_original_contract(CONTRACT_FIXTURE.read_bytes(), EVIDENCE_MATRIX.read_text(encoding="utf-8")))
    print(json.dumps(result, sort_keys=True))

if __name__ == "__main__":
    main()
