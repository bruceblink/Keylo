#!/usr/bin/env python3
"""Validate an immutable release artifact manifest without network access."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 1
EXPECTED_ARTIFACTS = {
    "sbom": "keylo-sbom.json",
    "provenance": "keylo-provenance.json",
    "signature": "keylo-signature.json",
}
SIGNATURE_ISSUER = "https://token.actions.githubusercontent.com"
TAG_PATTERN = re.compile(
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
HEX_SHA_PATTERN = re.compile(r"^[a-f0-9]{40}$")
IMAGE_DIGEST_PATTERN = re.compile(r"^sha256:[a-f0-9]{64}$")
FILE_DIGEST_PATTERN = re.compile(r"^[a-f0-9]{64}$")
IMAGE_REFERENCE_PATTERN = re.compile(r"^ghcr\.io/[a-z0-9][a-z0-9._/-]*[a-z0-9]$")
IDENTITY_PATTERN = re.compile(
    r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"
    r"/\.github/workflows/release\.yml@refs/tags/(?P<tag>[^/]+)$"
)


def _fail(message: str) -> None:
    raise ValueError(message)


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{label} must be an object")
    return value


def _require_exact_keys(value: dict[str, Any], expected: set[str], label: str) -> None:
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        unexpected = sorted(actual - expected)
        details = []
        if missing:
            details.append(f"missing={','.join(missing)}")
        if unexpected:
            details.append(f"unexpected={','.join(unexpected)}")
        _fail(f"{label} has an invalid field set ({'; '.join(details)})")


def _require_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        _fail(f"{label} must be a non-empty string")
    return value


def _version_for_tag(tag: str) -> str:
    match = TAG_PATTERN.fullmatch(tag)
    if not match:
        _fail("tag must use the vMAJOR.MINOR.PATCH[-PRERELEASE] form")
    prerelease = match.group(4)
    if prerelease and any(
        part.isdigit() and len(part) > 1 and part.startswith("0")
        for part in prerelease.split(".")
    ):
        _fail("tag contains a numeric prerelease identifier with a leading zero")
    return tag[1:]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_json(path: Path, label: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"{label} file does not exist: {path}") from exc
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label} file is not valid UTF-8 JSON: {path}") from exc


def _signature_values(mapping: dict[str, Any], *names: str) -> list[Any]:
    """Return values for the named fields, ignoring JSON key capitalization."""
    normalized_names = {name.casefold() for name in names}
    return [
        value
        for key, value in mapping.items()
        if isinstance(key, str) and key.casefold() in normalized_names
    ]


def _signature_mapping(value: Any, name: str) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    values = _signature_values(value, name)
    if not values:
        return None
    mapping = values[0]
    return mapping if isinstance(mapping, dict) else None


def _signature_digests(value: Any) -> list[str]:
    if not isinstance(value, dict):
        return []
    critical = _signature_mapping(value, "critical")
    if not isinstance(critical, dict):
        return []
    found: list[str] = []
    for section_name in ("identity", "image"):
        section = _signature_mapping(critical, section_name)
        if isinstance(section, dict):
            for digest in _signature_values(section, "docker-manifest-digest"):
                if isinstance(digest, str):
                    found.append(digest)
    return found


def _validate_signature_document(
    document: Any,
    *,
    image_digest: str,
    issuer: str,
    identity: str,
) -> None:
    if not isinstance(document, list) or not document:
        _fail("signature artifact must be a non-empty JSON array")
    digest_found = False
    digest_match = False
    for index, record in enumerate(document):
        record_mapping = _require_mapping(record, f"signature[{index}]")
        digests = _signature_digests(record_mapping)
        if digests:
            digest_found = True
        for digest in digests:
            if digest != image_digest:
                _fail("signature artifact references a different image digest")
            digest_match = True

        optional = _signature_mapping(record_mapping, "optional")
        if not optional:
            continue
        issuer_values = _signature_values(optional, "issuer")
        identity_values = _signature_values(optional, "subject", "identity")
        for value in issuer_values:
            if value != issuer:
                _fail("signature artifact contains an unexpected issuer")
        for value in identity_values:
            if value != identity:
                _fail("signature artifact contains an unexpected workflow identity")
    if not digest_found:
        _fail("signature artifact lacks a docker-manifest-digest")
    if not digest_match:
        _fail("signature artifact does not reference the image digest")


def validate_manifest(manifest: Any) -> dict[str, Any]:
    """Validate the canonical manifest shape and return it unchanged."""
    root = _require_mapping(manifest, "manifest")
    _require_exact_keys(
        root,
        {"schema_version", "tag", "version", "source_sha", "image", "signature", "artifacts"},
        "manifest",
    )
    if root["schema_version"] != SCHEMA_VERSION:
        _fail(f"manifest schema_version must be {SCHEMA_VERSION}")
    tag = _require_text(root["tag"], "manifest.tag")
    version = _version_for_tag(tag)
    if root["version"] != version:
        _fail("manifest.version does not match manifest.tag")
    source_sha = _require_text(root["source_sha"], "manifest.source_sha")
    if not HEX_SHA_PATTERN.fullmatch(source_sha):
        _fail("manifest.source_sha must be a lowercase 40-character commit SHA")

    image = _require_mapping(root["image"], "manifest.image")
    _require_exact_keys(image, {"reference", "digest", "platform"}, "manifest.image")
    reference = _require_text(image["reference"], "manifest.image.reference")
    if not IMAGE_REFERENCE_PATTERN.fullmatch(reference):
        _fail("manifest.image.reference must be a lowercase GHCR repository reference")
    image_digest = _require_text(image["digest"], "manifest.image.digest")
    if not IMAGE_DIGEST_PATTERN.fullmatch(image_digest):
        _fail("manifest.image.digest must be a lowercase sha256 image digest")
    if image["platform"] != "linux/amd64":
        _fail("manifest.image.platform must be linux/amd64")

    signature = _require_mapping(root["signature"], "manifest.signature")
    _require_exact_keys(
        signature,
        {"issuer", "identity", "subject_digest", "artifact_sha256"},
        "manifest.signature",
    )
    issuer = _require_text(signature["issuer"], "manifest.signature.issuer")
    if issuer != SIGNATURE_ISSUER:
        _fail("manifest.signature.issuer is not the GitHub Actions OIDC issuer")
    identity = _require_text(signature["identity"], "manifest.signature.identity")
    identity_match = IDENTITY_PATTERN.fullmatch(identity)
    if not identity_match or identity_match.group("tag") != tag:
        _fail("manifest.signature.identity must name release.yml for the manifest tag")
    if signature["subject_digest"] != image_digest:
        _fail("manifest.signature.subject_digest does not match manifest.image.digest")
    signature_sha = _require_text(signature["artifact_sha256"], "manifest.signature.artifact_sha256")
    if not FILE_DIGEST_PATTERN.fullmatch(signature_sha):
        _fail("manifest.signature.artifact_sha256 must be a lowercase SHA-256 value")

    artifacts = root["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) != len(EXPECTED_ARTIFACTS):
        _fail("manifest.artifacts must contain exactly the SBOM, provenance and signature artifacts")
    seen: set[str] = set()
    artifact_by_name: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(artifacts):
        artifact = _require_mapping(item, f"manifest.artifacts[{index}]")
        _require_exact_keys(
            artifact,
            {"name", "sha256", "subject_digest"},
            f"manifest.artifacts[{index}]",
        )
        name = _require_text(artifact["name"], f"manifest.artifacts[{index}].name")
        if name in seen:
            _fail(f"manifest.artifacts contains duplicate name: {name}")
        seen.add(name)
        if name not in EXPECTED_ARTIFACTS.values():
            _fail(f"manifest.artifacts contains an unexpected file: {name}")
        if artifact["subject_digest"] != image_digest:
            _fail(f"manifest artifact {name} references a different image digest")
        artifact_sha = _require_text(artifact["sha256"], f"manifest artifact {name}.sha256")
        if not FILE_DIGEST_PATTERN.fullmatch(artifact_sha):
            _fail(f"manifest artifact {name}.sha256 must be a lowercase SHA-256 value")
        artifact_by_name[name] = artifact
    if set(artifact_by_name) != set(EXPECTED_ARTIFACTS.values()):
        _fail("manifest.artifacts is missing one or more required release artifacts")
    if artifact_by_name[EXPECTED_ARTIFACTS["signature"]]["sha256"] != signature_sha:
        _fail("manifest.signature.artifact_sha256 does not match the signature artifact")
    return root


def validate_artifact_files(manifest: Any, artifact_directory: Path) -> dict[str, Any]:
    """Validate manifest hashes and the JSON documents referenced by the manifest."""
    root = validate_manifest(manifest)
    image = root["image"]
    signature = root["signature"]
    artifact_by_name = {item["name"]: item for item in root["artifacts"]}
    for kind, name in EXPECTED_ARTIFACTS.items():
        path = artifact_directory / name
        if not path.is_file():
            _fail(f"artifact file does not exist: {path}")
        if _sha256_file(path) != artifact_by_name[name]["sha256"]:
            _fail(f"artifact file hash does not match the manifest: {name}")
        document = _read_json(path, name)
        if kind in {"sbom", "provenance"}:
            if not isinstance(document, dict) or not document:
                _fail(f"{name} must be a non-empty JSON object")
        else:
            _validate_signature_document(
                document,
                image_digest=image["digest"],
                issuer=signature["issuer"],
                identity=signature["identity"],
            )
    return root


def build_manifest(
    *,
    tag: str,
    source_sha: str,
    image_reference: str,
    image_digest: str,
    platform: str,
    signature_issuer: str,
    signature_identity: str,
    sbom_path: Path,
    provenance_path: Path,
    signature_path: Path,
) -> dict[str, Any]:
    """Build and validate a deterministic manifest from local artifact files."""
    paths = {
        "sbom": sbom_path,
        "provenance": provenance_path,
        "signature": signature_path,
    }
    signature_document = _read_json(signature_path, EXPECTED_ARTIFACTS["signature"])
    _validate_signature_document(
        signature_document,
        image_digest=image_digest,
        issuer=signature_issuer,
        identity=signature_identity,
    )
    for kind in ("sbom", "provenance"):
        document = _read_json(paths[kind], EXPECTED_ARTIFACTS[kind])
        if not isinstance(document, dict) or not document:
            _fail(f"{EXPECTED_ARTIFACTS[kind]} must be a non-empty JSON object")
    artifacts = [
        {
            "name": EXPECTED_ARTIFACTS[kind],
            "sha256": _sha256_file(paths[kind]),
            "subject_digest": image_digest,
        }
        for kind in ("sbom", "provenance", "signature")
    ]
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "tag": tag,
        "version": _version_for_tag(tag),
        "source_sha": source_sha,
        "image": {
            "reference": image_reference,
            "digest": image_digest,
            "platform": platform,
        },
        "signature": {
            "issuer": signature_issuer,
            "identity": signature_identity,
            "subject_digest": image_digest,
            "artifact_sha256": artifacts[-1]["sha256"],
        },
        "artifacts": artifacts,
    }
    validate_manifest(manifest)
    return manifest


def _write_manifest(path: Path, manifest: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _build_command(args: argparse.Namespace) -> None:
    manifest = build_manifest(
        tag=args.tag,
        source_sha=args.source_sha,
        image_reference=args.image,
        image_digest=args.image_digest,
        platform=args.platform,
        signature_issuer=args.signature_issuer,
        signature_identity=args.signature_identity,
        sbom_path=args.sbom,
        provenance_path=args.provenance,
        signature_path=args.signature,
    )
    _write_manifest(args.output, manifest)
    print(f"release artifact manifest validated: {args.output}")


def _verify_command(args: argparse.Namespace) -> None:
    manifest = _read_json(args.manifest, "manifest")
    validate_artifact_files(manifest, args.artifact_directory)
    print(f"release artifact files validated: {args.manifest}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    build = subparsers.add_parser("build", help="build and validate a manifest from local files")
    build.add_argument("--tag", required=True)
    build.add_argument("--source-sha", required=True)
    build.add_argument("--image", required=True)
    build.add_argument("--image-digest", required=True)
    build.add_argument("--platform", required=True)
    build.add_argument("--signature-issuer", required=True)
    build.add_argument("--signature-identity", required=True)
    build.add_argument("--sbom", type=Path, required=True)
    build.add_argument("--provenance", type=Path, required=True)
    build.add_argument("--signature", type=Path, required=True)
    build.add_argument("--output", type=Path, required=True)
    build.set_defaults(handler=_build_command)
    verify = subparsers.add_parser("verify", help="verify an existing manifest and its local files")
    verify.add_argument("--manifest", type=Path, required=True)
    verify.add_argument("--artifact-directory", type=Path, required=True)
    verify.set_defaults(handler=_verify_command)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        args.handler(args)
    except (OSError, ValueError) as exc:
        print(f"release artifact gate: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
