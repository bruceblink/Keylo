#!/usr/bin/env python3
"""Offline K1.1 key-codec vector validator; never a real backend acceptance test."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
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

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", nargs="?", type=Path, default=DEFAULT)
    args = parser.parse_args()
    print(json.dumps(verify(json.loads(args.fixture.read_text(encoding="utf-8"))), sort_keys=True))

if __name__ == "__main__":
    main()
